import {
    type Address,
    address,
    type ClientWithGetMinimumBalance,
    type ClientWithPayer,
    type ClientWithRpc,
    type ClientWithTransactionPlanning,
    type ClientWithTransactionSending,
    extendClient,
    getBase64Encoder,
    type GetMultipleAccountsApi,
    type Instruction,
    type Lamports,
    lamports,
} from '@solana/kit';
import { addSelfPlanAndSendFunctions, type SelfPlanAndSendFunctions } from '@solana/kit/program-client-core';

import {
    agent,
    CLOCK,
    deposit,
    encodeRequest,
    ERRORS,
    type GuardVault,
    keyFrom,
    limits,
    parseClock,
    parseRecipient,
    parseVault,
    recipientAddress,
    requestAddress,
    VAULT_LEN,
} from './guard.mjs';

/** The vault program on Devnet. Nobody can change it: it has no upgrade key. */
export const PQ_GUARD_DEVNET_PROGRAM: Address = address('BUitht4fFnCCGZHDghWmmKHuSqmU6tu6c2ZTgqbk9DaX');

/** The genesis hash of Devnet. It is part of every signature, so a signature works on one network only. */
export const PQ_GUARD_DEVNET_GENESIS: Address = address('EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG');

/** Configuration for {@link pqGuardAgent}. */
export type PqGuardAgentConfig = {
    /** The agent's Falcon-512 key pair. It can pay only within the owner's limits. */
    agentKey: { publicKey: Uint8Array; secretKey: Uint8Array };
    /** The network's genesis hash. Defaults to {@link PQ_GUARD_DEVNET_GENESIS}. */
    genesis?: Address;
    /** The vault program. Defaults to {@link PQ_GUARD_DEVNET_PROGRAM}. */
    program?: Address;
    /** For how many seconds of Solana's clock a payment's signature is valid. Defaults to 60. At most two days. */
    signatureLifetime?: bigint;
    /** The address of the vault. */
    vault: Address;
};

/** What a vault holds and what its agent can still pay. All amounts are in lamports. */
export type PqGuardStatus = {
    /** What the vault account holds, including the rent minimum that has to stay. */
    balance: Lamports;
    /** The last second in which the agent can pay, in Unix time. */
    endsAt: bigint;
    /** What is left of the limit for 24 hours. */
    leftToday: Lamports;
    /** Whether the agent can pay only recipients that the owner listed. */
    listedOnly: boolean;
    /**
     * The largest payment that fits the limits now: to the recipient that was asked about, or else
     * to one that the owner has not listed. Zero if none fits.
     */
    maxPayment: Lamports;
    /** `false` while the owner has stopped the vault. */
    running: boolean;
};

/** An instruction that is still being built, and can be planned or sent directly. */
export type PqGuardInstruction = Promise<Instruction> & SelfPlanAndSendFunctions;

/** What {@link pqGuardAgent} adds to a client. */
export type PqGuardAgent = {
    /** Puts SOL from the client's payer into the vault. */
    deposit(input: { amount: bigint }): PqGuardInstruction;
    /** Reads the vault's balance and limits, and what is left for `recipient` if one is given. */
    getStatus(recipient?: Address): Promise<PqGuardStatus>;
    /**
     * Pays from the vault, signed with the agent's Falcon-512 key. The program refuses a payment outside the limits.
     *
     * Each signature is for the vault's next payment only, so confirm one payment before you build the next.
     * If sending fails without a clear answer, the payment can still arrive until its signature runs out.
     * Look it up before you pay again. `reference`, 32 bytes of your choice, helps to find it.
     */
    pay(input: { amount: bigint; recipient: Address; reference?: Uint8Array }): PqGuardInstruction;
    /**
     * Files a request for a payment that the limits do not allow. It moves no SOL: the owner has to approve it with their own key.
     * Resolves to the request's address and the instruction that files it.
     */
    requestApproval(input: {
        amount: bigint;
        /** 32 bytes of your choice, for example the hash of what is being bought. Defaults to zeros. */
        reason?: Uint8Array;
        recipient: Address;
        /** For how many seconds the owner can approve it. Defaults to 1,800. */
        validFor?: bigint;
    }): Promise<{ address: Address; instruction: Instruction & SelfPlanAndSendFunctions }>;
    /** The address of the vault. */
    vault: Address;
};

type Requirements = ClientWithGetMinimumBalance &
    ClientWithPayer &
    ClientWithRpc<GetMultipleAccountsApi> &
    ClientWithTransactionPlanning &
    ClientWithTransactionSending;

/**
 * Lets an AI agent, or any other program, pay from a PQ Guard vault with a Falcon-512 key and within the owner's limits.
 *
 * The vault's money moves only with a Falcon-512 signature. The client's payer, an ordinary Ed25519 signer, pays the network fees
 * and has no power over the vault.
 *
 * This is an unaudited prototype for test SOL.
 *
 * @param config - The vault and the agent's key.
 * @returns A plugin that adds `client.pqGuard`.
 *
 * @example
 * ```ts
 * import { createClient } from '@solana/kit';
 * import { solanaDevnetRpc } from '@solana/kit-plugin-rpc';
 * import { payer } from '@solana/kit-plugin-signer';
 *
 * const client = createClient()
 *     .use(payer(feePayer))
 *     .use(solanaDevnetRpc())
 *     .use(pqGuardAgent({ agentKey, vault }));
 *
 * await client.pqGuard.pay({ amount: 5_000_000n, recipient }).sendTransaction();
 * ```
 */
export function pqGuardAgent(config: PqGuardAgentConfig) {
    const { vault, program = PQ_GUARD_DEVNET_PROGRAM, genesis = PQ_GUARD_DEVNET_GENESIS, signatureLifetime = 60n } = config;
    const key = keyFrom(config.agentKey.publicKey, config.agentKey.secretKey);

    return <T extends Requirements>(client: T) => {
        // One call, so that the vault, the clock and the recipient are from the same slot.
        const read = async (recipient?: Address) => {
            const addresses = [vault, CLOCK, ...(recipient ? [await recipientAddress(program, vault, recipient)] : [])];
            const { value } = await client.rpc.getMultipleAccounts(addresses, { encoding: 'base64' }).send();
            const data = value.map(account => (account ? new Uint8Array(getBase64Encoder().encode(account.data[0])) : null));
            const [vaultAccount, , recipientAccount] = value;
            const state = vaultAccount?.owner === program && data[0] ? parseVault(data[0]) : null;
            if (!vaultAccount || !state) throw new Error(`${vault} is not a vault of the program ${program}`);
            if (!data[1]) throw new Error("The RPC server did not return Solana's clock");
            return {
                balance: vaultAccount.lamports,
                clock: parseClock(data[1]),
                recipient: recipientAccount?.owner === program && data[2] ? parseRecipient(data[2]) : null,
                state,
            };
        };
        const where = (state: GuardVault) => {
            if (state.rules.agent.some((byte, i) => byte !== key.hash[i])) throw new Error(`The owner of ${vault} has not named this key as the agent's`);
            return { genesis, origin: state.origin, program, vault };
        };
        // Kit takes the signer from the account, so that the payer signs even where another wallet pays the fee.
        const withPayer = (instruction: Instruction): Instruction => ({
            ...instruction,
            accounts: (instruction.accounts ?? []).map(account => (account.address === client.payer.address ? { ...account, signer: client.payer } : account)),
        });
        const sendable = (instruction: Promise<Instruction>) => addSelfPlanAndSendFunctions(client, instruction);

        const pqGuard: PqGuardAgent = {
            deposit: ({ amount }) => sendable((async () => withPayer(deposit(program, client.payer.address, vault, amount)))()),
            async getStatus(recipient) {
                const [now, rent] = await Promise.all([read(recipient), client.getMinimumBalance(VAULT_LEN)]);
                const { rules } = now.state;
                const { left, next, running } = limits(now.state, now.recipient, now.clock, now.balance, rent);
                return {
                    balance: now.balance,
                    endsAt: rules.end,
                    leftToday: lamports(left),
                    listedOnly: rules.listedOnly,
                    maxPayment: lamports(next),
                    running,
                };
            },
            pay: ({ amount, recipient, reference }) =>
                sendable(
                    (async () => {
                        const { clock, state } = await read();
                        const at = { counter: state.agentCounter, until: clock + signatureLifetime };
                        return withPayer(await agent.pay(key, where(state), at, client.payer.address, recipient, amount, reference));
                    })(),
                ),
            async requestApproval({ amount, reason = new Uint8Array(32), recipient, validFor = 1_800n }) {
                const { clock, state } = await read();
                const id = crypto.getRandomValues(new BigUint64Array(1))[0]!;
                const body = encodeRequest({ amount, id, reason, recipient, until: clock + validFor });
                const instruction = withPayer(await agent.request(key, where(state), client.payer.address, body));
                return { address: await requestAddress(program, vault, body), instruction: addSelfPlanAndSendFunctions(client, instruction) };
            },
            vault,
        };
        return extendClient(client, { pqGuard });
    };
}

/**
 * Says in words why the vault program refused a transaction.
 *
 * @param error - What `sendTransaction` threw.
 * @returns The program's reason, or `undefined` if the error is not one of the vault program's.
 *
 * @example
 * ```ts
 * try {
 *     await client.pqGuard.pay({ amount, recipient }).sendTransaction();
 * } catch (error) {
 *     console.log(getPqGuardRefusal(error) ?? error);
 * }
 * ```
 */
export function getPqGuardRefusal(error: unknown): string | undefined {
    for (let e = error, depth = 0; e instanceof Error && depth < 10; e = e.cause, depth++) {
        const code = (e as { context?: { code?: unknown } }).context?.code;
        if (typeof code === 'number' && Object.hasOwn(ERRORS, code)) return ERRORS[code];
    }
    return undefined;
}
