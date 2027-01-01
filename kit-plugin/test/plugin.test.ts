// Runs the plugin against the vault program's file from Devnet, in LiteSVM, with Anza's own plugins.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { gunzipSync } from 'node:zlib';

import {
    type Address, appendTransactionMessageInstruction, createClient, createTransactionMessage, generateKeyPairSigner, type Instruction, lamports, pipe,
    setTransactionMessageFeePayerSigner,
} from '@solana/kit';
import { litesvm } from '@solana/kit-plugin-litesvm';
import { payer } from '@solana/kit-plugin-signer';

import { addKey, approve, create, type GuardRules, newKey, owner, parseRequest, parseVault, SYSTEM, vaultAddress } from '../src/guard.mjs';
import { getPqGuardRefusal, PQ_GUARD_DEVNET_GENESIS as genesis, PQ_GUARD_DEVNET_PROGRAM as program, pqGuardAgent } from '../src/index.ts';

const code = gunzipSync(readFileSync(new URL('devnet-program.gz', import.meta.url)));
const SOL = 1_000_000_000n, NOW = 1_800_000_000n, DAY = 86_400n;

async function setup(change: Partial<GuardRules> = {}) {
    const ownerKey = newKey(), agentKey = newKey(), feePayer = await generateKeyPairSigner();
    const base = createClient().use(payer(feePayer)).use(litesvm());
    base.svm.addProgram(program, code);
    await base.airdrop(feePayer.address, lamports(100n * SOL));
    const setTime = (time: bigint) => {
        const clock = base.svm.getClock();
        clock.unixTimestamp = time;
        base.svm.setClock(clock);
    };
    setTime(NOW);
    const send = (instruction: Instruction) => base.sendTransaction([instruction]);
    await send(await addKey(program, feePayer.address, ownerKey.publicKey));
    await send(await addKey(program, feePayer.address, agentKey.publicKey));
    await send(await create(program, feePayer.address, genesis, ownerKey.hash));
    const vault = await vaultAddress(program, ownerKey.hash);
    const state = () => parseVault(new Uint8Array((base.svm.getAccount(vault) as unknown as { data: Uint8Array }).data))!;
    const where = { genesis, origin: state().origin, program, vault };
    const at = () => ({ counter: state().counter, until: NOW + 3600n });
    const rules: GuardRules = {
        agent: agentKey.hash, end: NOW + 30n * DAY, listedOnly: false, maxDay: 50_000_000n, maxPayment: 20_000_000n, maxRecipientDay: 50_000_000n,
        minPayment: 1n, running: true, stopHash: new Uint8Array(32), ...change,
    };
    await send(await owner.setRules(ownerKey, where, at(), rules));
    const client = base.use(pqGuardAgent({ agentKey, vault }));
    await client.pqGuard.deposit({ amount: SOL }).sendTransaction();
    const shop = (await generateKeyPairSigner()).address;
    const balance = (a: Address) => base.svm.getBalance(a) ?? 0n;
    return { agentKey, at, balance, base, client, feePayer, ownerKey, rules, send, setTime, shop, state, vault, where };
}
const refused = (pattern: RegExp) => (error: unknown) => {
    assert.match(getPqGuardRefusal(error) ?? `not a refusal: ${String(error)}`, pattern);
    return true;
};

test('pays the exact amount from the vault, and the fee from the payer', async () => {
    const { balance, client, feePayer, shop, vault } = await setup();
    const before = [balance(vault), balance(feePayer.address)];
    await client.pqGuard.pay({ amount: 5_000_000n, recipient: shop }).sendTransaction();
    assert.equal(balance(shop), 5_000_000n);
    assert.equal(balance(vault), before[0]! - 5_000_000n);
    assert.ok(balance(feePayer.address) < before[1]!);
    await client.pqGuard.pay({ amount: 5_000_000n, recipient: shop }).sendTransaction();
    assert.equal(balance(shop), 10_000_000n);
});

test('shows the balance and what is left, before and after a payment', async () => {
    const { balance, client, shop, vault } = await setup();
    const first = await client.pqGuard.getStatus(shop);
    assert.deepEqual(first, { balance: balance(vault), endsAt: NOW + 30n * DAY, leftToday: 50_000_000n, listedOnly: false, maxPayment: 20_000_000n, running: true });
    await client.pqGuard.pay({ amount: 20_000_000n, recipient: shop }).sendTransaction();
    await client.pqGuard.pay({ amount: 20_000_000n, recipient: shop }).sendTransaction();
    const { leftToday, maxPayment } = await client.pqGuard.getStatus(shop);
    assert.deepEqual([leftToday, maxPayment], [10_000_000n, 10_000_000n]);
});

test('the program refuses more than one payment or one day may take, and pays again a day later', async () => {
    const { balance, client, setTime, shop } = await setup();
    await assert.rejects(client.pqGuard.pay({ amount: 20_000_001n, recipient: shop }).sendTransaction(), refused(/limit per payment/));
    await client.pqGuard.pay({ amount: 20_000_000n, recipient: shop }).sendTransaction();
    await client.pqGuard.pay({ amount: 20_000_000n, recipient: shop }).sendTransaction();
    await assert.rejects(client.pqGuard.pay({ amount: 10_000_001n, recipient: shop }).sendTransaction(), refused(/limit for 24 hours/));
    assert.equal(balance(shop), 40_000_000n);
    setTime(NOW + 25n * 3600n);
    await client.pqGuard.pay({ amount: 20_000_000n, recipient: shop }).sendTransaction();
    assert.equal(balance(shop), 60_000_000n);
});

test('the program refuses a payment that is sent again, changed or too old', async () => {
    const { balance, base, client, send, setTime, shop } = await setup();
    const signed: Instruction = await client.pqGuard.pay({ amount: 5_000_000n, recipient: shop });
    const changed = new Uint8Array(signed.data!);
    new DataView(changed.buffer).setBigUint64(1, 6_000_000n, true);
    await assert.rejects(send({ ...signed, data: changed }), refused(/not by the right key for exactly this action/));
    await send(signed);
    base.svm.expireBlockhash();
    await assert.rejects(send(signed), refused(/used already/));
    const late: Instruction = await client.pqGuard.pay({ amount: 5_000_000n, recipient: shop });
    setTime(NOW + 61n);
    await assert.rejects(send(late), refused(/out of date/));
    assert.equal(balance(shop), 5_000_000n);
});

test('does not sign with a key that the owner has not named', async () => {
    const { base, shop, vault } = await setup();
    const stranger = base.use(pqGuardAgent({ agentKey: newKey(), vault }));
    await assert.rejects(stranger.pqGuard.pay({ amount: 1_000_000n, recipient: shop }).sendTransaction(), /has not named this key/);
});

test('says so if the address is not a vault', async () => {
    const { agentKey, base, shop } = await setup();
    await assert.rejects(base.use(pqGuardAgent({ agentKey, vault: shop })).pqGuard.getStatus(), /is not a vault/);
});

test('does not believe a copy of a vault that belongs to another program', async () => {
    const { agentKey, base, shop, vault } = await setup();
    const real = base.svm.getAccount(vault) as unknown as Record<string, unknown>;
    base.svm.setAccount({ ...real, address: shop, programAddress: SYSTEM } as never);
    await assert.rejects(base.use(pqGuardAgent({ agentKey, vault: shop })).pqGuard.getStatus(), /is not a vault/);
});

test('the largest payment follows the limit for one recipient, and what has to stay in the vault', async () => {
    const { client, shop } = await setup({ maxRecipientDay: 12_000_000n });
    await client.pqGuard.pay({ amount: 5_000_000n, recipient: shop }).sendTransaction();
    assert.equal((await client.pqGuard.getStatus(shop)).maxPayment, 7_000_000n);
    assert.equal((await client.pqGuard.getStatus()).maxPayment, 12_000_000n);
    await client.pqGuard.pay({ amount: 7_000_000n, recipient: shop }).sendTransaction();
    await assert.rejects(client.pqGuard.pay({ amount: 1_000_000n, recipient: shop }).sendTransaction(), refused(/limit for this recipient/));

    const rich = await setup({ maxDay: 10n * SOL, maxPayment: 10n * SOL, maxRecipientDay: 10n * SOL });
    const { maxPayment } = await rich.client.pqGuard.getStatus(rich.shop);
    assert.ok(maxPayment < rich.balance(rich.vault));
    await assert.rejects(rich.client.pqGuard.pay({ amount: maxPayment + 1n, recipient: rich.shop }).sendTransaction(), refused(/does not hold that much/));
    await rich.client.pqGuard.pay({ amount: maxPayment, recipient: rich.shop }).sendTransaction();
    assert.equal(rich.balance(rich.shop), maxPayment);
});

test('the program refuses an unlisted recipient, a stopped vault and a payment after the end', async () => {
    const listed = await setup({ listedOnly: true });
    assert.equal((await listed.client.pqGuard.getStatus(listed.shop)).maxPayment, 0n);
    await assert.rejects(listed.client.pqGuard.pay({ amount: 1_000_000n, recipient: listed.shop }).sendTransaction(), refused(/has not listed/));

    const stopped = await setup();
    await stopped.send(await owner.stop(stopped.ownerKey, stopped.where, stopped.at()));
    assert.equal((await stopped.client.pqGuard.getStatus()).running, false);
    await assert.rejects(stopped.client.pqGuard.pay({ amount: 1_000_000n, recipient: stopped.shop }).sendTransaction(), refused(/is stopped/));

    const ended = await setup();
    ended.setTime(NOW + 30n * DAY + 1n);
    await assert.rejects(ended.client.pqGuard.pay({ amount: 1_000_000n, recipient: ended.shop }).sendTransaction(), refused(/end date has passed/));
});

test('a request moves nothing until the owner approves it, and is paid once', async () => {
    const { balance, base, client, feePayer, ownerKey, send, shop, state, where } = await setup();
    const before = balance(where.vault);
    const request = await client.pqGuard.requestApproval({ amount: 200_000_000n, recipient: shop });
    await request.instruction.sendTransaction();
    assert.deepEqual([balance(shop), balance(where.vault)], [0n, before]);
    const filed = parseRequest(new Uint8Array((base.svm.getAccount(request.address) as unknown as { data: Uint8Array }).data))!;
    assert.deepEqual([filed.amount, filed.recipient, filed.payer, filed.paid], [200_000_000n, shop, feePayer.address, false]);
    const counter = state().counter, signature = await owner.signApproval(ownerKey, where, counter, filed.body);
    await send(await approve(where, ownerKey.hash, counter, filed.body, signature));
    assert.equal(balance(shop), 200_000_000n);
    const next = state().counter;
    await assert.rejects(send(await approve(where, ownerKey.hash, next, filed.body, await owner.signApproval(ownerKey, where, next, filed.body))), refused(/paid already/));
});

test('the payer signs as `payer` even where another wallet pays the fee', async () => {
    const { balance, base, client, feePayer, shop } = await setup();
    const sponsor = await generateKeyPairSigner();
    await base.airdrop(sponsor.address, lamports(SOL));
    const instruction: Instruction = await client.pqGuard.pay({ amount: 5_000_000n, recipient: shop });
    const before = [balance(sponsor.address), balance(feePayer.address)];
    await base.sendTransaction(
        pipe(
            createTransactionMessage({ version: 0 }),
            message => setTransactionMessageFeePayerSigner(sponsor, message),
            message => appendTransactionMessageInstruction(instruction, message),
        ),
    );
    assert.equal(balance(shop), 5_000_000n);
    assert.equal(balance(sponsor.address), before[0]! - 10_000n); // two signatures
    assert.ok(balance(feePayer.address) < before[1]!); // the space for a new recipient
});

test('guard.mjs is the same file as the client of this repository', () => {
    const read = (path: string) => readFileSync(new URL(path, import.meta.url), 'utf8');
    assert.equal(read('../src/guard.mjs'), read('../../client/guard.mjs'));
});

test('leaves errors that are not from the vault program alone', () => {
    assert.equal(getPqGuardRefusal(new Error('no connection')), undefined);
    assert.equal(getPqGuardRefusal(undefined), undefined);
});
