# kit-plugin-pq-guard

Lets an AI agent pay from a vault on Solana with a Falcon-512 key, within limits that the vault's owner sets. A plugin for [Solana Kit](https://github.com/anza-xyz/kit).

Falcon-512 is a post-quantum signature. The [PQ Guard program](../README.md) checks it on chain before any SOL leaves the vault.

**This is a prototype. Nobody outside the project has audited it, and it is for test SOL only.** The program is on Devnet. The client's payer, which pays the network fees, is an ordinary Ed25519 wallet, and so is Solana around it.

## Installation

It is not on npm yet. Clone this repository and import `kit-plugin/src/index.ts`, or copy `kit-plugin/src` into your project. It is TypeScript without a build step, so it needs Node.js 24 or a bundler.

```sh
npm install @solana/kit @solana/kit-plugin-rpc @solana/kit-plugin-signer @noble/post-quantum@0.7.1 @noble/hashes@2.4.0
```

## Usage

```ts
import { createClient } from '@solana/kit';
import { solanaDevnetRpc } from '@solana/kit-plugin-rpc';
import { payer } from '@solana/kit-plugin-signer';
import { pqGuardAgent } from './kit-plugin/src/index.ts';

const client = createClient()
    .use(payer(feePayer)) // pays the fees, and has no power over the vault
    .use(solanaDevnetRpc())
    .use(pqGuardAgent({ agentKey, vault })); // `agentKey` is { publicKey, secretKey }, Falcon-512

await client.pqGuard.pay({ amount: 5_000_000n, recipient }).sendTransaction();
```

The plugin is for the agent. The owner makes the vault and sets its limits with a key of their own, kept somewhere else. [pq-guard-kit](https://github.com/pq402/pq-guard-kit) does that on Devnet.

## What is left to spend

```ts
const { balance, endsAt, leftToday, listedOnly, maxPayment, running } = await client.pqGuard.getStatus(recipient);
```

`maxPayment` is the largest payment to `recipient` that fits the limits now. Amounts are in lamports.

## When the program refuses

The limits are in the program, not in the plugin. So the plugin sends what you ask for, and the program decides.

```ts
import { getPqGuardRefusal } from './kit-plugin/src/index.ts';

try {
    await client.pqGuard.pay({ amount, recipient }).sendTransaction();
} catch (error) {
    console.log(getPqGuardRefusal(error) ?? error); // "The payment is over the owner's limit per payment."
}
```

## Asking the owner

A payment outside the limits needs the owner. A request moves no SOL, and waits for the owner's own Falcon-512 signature.

```ts
const { address, instruction } = await client.pqGuard.requestApproval({ amount: 200_000_000n, recipient });
await instruction.sendTransaction();
```

## Good to know

- **One payment at a time.** Each signature is for the vault's next payment, so confirm one before you build the next.
- **No clear answer is not a no.** If sending fails without a refusal, the payment can still arrive until its signature runs out, 60 seconds by default. Look it up before you pay again.
- **A stolen agent key can spend what the limits allow** until the owner stops the vault and names a new key.
- **The Falcon-512 signer is `@noble/post-quantum`.** It has not been independently audited, and its signing is not constant-time.

## Tests

`npm test` runs the plugin in LiteSVM against the vault program's file from Devnet. `npm run test:types` checks the types.
