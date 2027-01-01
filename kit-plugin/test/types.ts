// Only checked by `npm run test:types`, never run.
import { type Address, createClient, type TransactionSigner } from '@solana/kit';
import { solanaDevnetRpc } from '@solana/kit-plugin-rpc';
import { payer } from '@solana/kit-plugin-signer';

import { pqGuardAgent } from '../src/index.ts';

declare const agentKey: { publicKey: Uint8Array; secretKey: Uint8Array }, feePayer: TransactionSigner, recipient: Address, vault: Address;

const client = createClient().use(payer(feePayer)).use(solanaDevnetRpc()).use(pqGuardAgent({ agentKey, vault }));
void client.pqGuard.pay({ amount: 1n, recipient }).sendTransaction();
void client.rpc.getBalance(vault);

// @ts-expect-error It needs a client that can read accounts and send transactions.
createClient().use(pqGuardAgent({ agentKey, vault }));
// @ts-expect-error An amount is a bigint, in lamports.
void client.pqGuard.pay({ amount: 1, recipient });
