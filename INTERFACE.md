# pq-guard: the interface

**Prototype, unaudited, for test SOL only.** The program is on Solana Devnet at `BUitht4fFnCCGZHDghWmmKHuSqmU6tu6c2ZTgqbk9DaX`, built from this source, without an upgrade key:
nobody can change it. `README.md` says how to check that.

It was made for a public game on Devnet in which the key of one agent, "the leaked agent", is published on purpose. A second agent, "the talking agent",
keeps its key. Advice below about a page, a server and visitors is about that game.

`client/guard.mjs` implements everything here (derive, encode, sign, decode, read limits, read attempts). Import or copy it.
Integers are little-endian. Times are Unix seconds. Amounts are lamports. SOL only, no tokens. "Hash" is SHA-256.

## Who can do what

| Holder | Power over the vault |
|---|---|
| Owner's Falcon-512 key | everything: rules, listed recipients, withdraw, close, stop, resume, approve one request |
| Agent's Falcon-512 key | pay within the rules, file a request |
| Stop code (32 secret bytes) | stop the vault, once |
| Any Ed25519 key: fee payer, creator, funder, recipient | none |
| The deployer's Ed25519 key | none for the program on Devnet, which is final. For a copy that you deploy: **everything, until you make it final,** because it can replace the program |

**Two agents, two vaults.** The leaked agent and the talking agent each get a vault of their own (index 0 and 1 of the same owner key, or two owner
keys), their own Falcon key and their own allowance. Nothing is shared, so visitors cannot use up the talking agent's budget. Never give the
talking agent's key to the page.

**The fee wallet.** It signs as fee payer and as `payer` where an instruction has one. It has no power over any vault. But a program that it signs for
can spend its SOL, so the fee service must follow all of this:
- **Best: the fee wallet is only the fee payer and is named in no instruction.** Then no program can reach it, and it can lose only the fee. `payer` in `pay` and `set_recipient` is then
  another signer without SOL: if rent were due, the transaction fails.
- If the fee wallet is `payer` itself, sponsor only `pay`, once per transaction, with **the configured leaked vault and the configured agent key account**, and only while that vault has
  "only listed" on. A visitor can make a vault of their own that allows unlisted recipients, and then every payment makes the payer fund a recipient account that never closes. On
  Devnet that was 1,071,200 lamports each on 30 December 2026, 214 times the fee.
- Never sponsor `deposit` (moves SOL out of its signer), `add_key`, `create` or `request` (charge the payer rent) for visitors.
- Build the transaction yourself, or accept only a message that is byte for byte what you would have built from its fields: one instruction, this program, this vault, no spare account, your own
  compute limit (300,000) and priority fee.
- Limit it: per visitor, per minute, and a total per day. A failed transaction costs the fee too, 5,000 lamports per signature, and nothing on chain bounds how many there are.

**The owner's fee payer.** The owner's instructions need some funded wallet to carry them. Do not use a published one: anybody can empty it. Never withdraw to a
published wallet either.

## Program id and network

- Devnet: program `BUitht4fFnCCGZHDghWmmKHuSqmU6tu6c2ZTgqbk9DaX`, genesis hash `EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG`.
- The program does not know its own id in advance. Take it from configuration, never hard-code it. Local: `.local/chain.json` (below).
- The network's genesis hash is compiled in and is part of every signature. The default build is for Devnet. A local validator needs its own build,
  which `demo/chain.mjs` makes. A Mainnet build does not compile.

## Accounts

All are program-derived addresses, owned by the program. Seeds in order. `u32`, `u64`, `i64` as little-endian bytes.

| Account | Seeds | Bytes | Deleted? |
|---|---|---:|---|
| Key | `"key"`, hash of the public key | 5,168 | never |
| Vault | `"guard"`, hash of the owner's public key, index u32 | 432 | never |
| Recipient | `"to"`, vault address, recipient address | 288 | never |
| Request | `"request"`, vault address, hash of the 88-byte body | 176 | by anyone after its last second |

Whoever makes an account pays its rent minimum. On Devnet on 30 December 2026 that was 13,637,200 lamports for a key, 1,442,000 for a vault, 1,071,200 for a recipient and 782,800 for a request.
It differs between networks and can change, so ask the network: `getMinimumBalanceForRentExemption`. Only a request gives it back.

**Vault** (check the account's owner is the program, length 432, and the first 8 bytes)

| Offset | Size | Field |
|---:|---:|---|
| 0 | 8 | `PQGUARD1` |
| 8 | 8 | owner counter (u64) |
| 16 | 8 | agent counter (u64) |
| 24 | 32 | hash of the owner's public key |
| 56 | 32 | origin, part of every signature |
| 88 | 106 | rules |
| 194 | 6 | zero |
| 200 | 8 | time of the latest `pay` (i64). `approve` does not change it |
| 208 | 208 | spending window |
| 416 | 4 | index (u32) |
| 420 | 12 | zero |

**Rules**, 106 bytes (offset inside the rules; add 88 inside the vault)

| Offset | Size | Field |
|---:|---:|---|
| 0 | 32 | hash of the agent's public key, zero for none |
| 32 | 32 | stop-code hash, zero for none |
| 64 | 8 | least per payment |
| 72 | 8 | most per payment |
| 80 | 8 | most in any 24 hours |
| 88 | 8 | most per recipient in any 24 hours |
| 96 | 8 | last second in which the agent can pay (i64) |
| 104 | 1 | 1: only listed recipients |
| 105 | 1 | 1: running, 0: stopped |

**Recipient:** 0 `PQGTO__1` 8, 8 status 1 (0 not listed, 1 listed, 2 blocked), 9 zero 7, 16 vault 32, 48 recipient 32, 80 spending window 208.

**Request:** 0 `PQGREQ_1` 8, 8 paid 1 (0 or 1), 9 zero 7, 16 vault 32, 48 who paid the rent 32, 80 body 88, 168 zero 8.
Body: recipient 32, amount u64, last second i64, reason 32 (free: a hash or short text), id u64 (free: a random number).

**Key:** 0 `PQGKEY_1` 8, 8 zero 8, 16 hash of the public key 32, 48 prepared key 5,120.

**Spending window**, 208 bytes: 0 newest hour (i64, Unix time / 3600), then 25 u64. The amount for hour `h` is at `8 + 8 * (h mod 25)`.

### What is left today

```
now     = max(chain clock, vault.latest)      // chain clock: the Clock sysvar, not the visitor's clock
hour    = floor(now / 3600)
spent   = sum of the 25 amounts, leaving out those whose hour is below hour - 24
left    = max(0, max per 24 hours - spent)    // the same for the recipient's window and limit
can pay = min(most per payment, left, left for this recipient, vault balance - rent minimum for 432 bytes)
          0 if stopped, if now is after the end date, if the recipient is blocked or not listed while "only listed" is on,
          or if the result is below the least per payment
```

The bucket at position `p` belongs to the largest hour `h <= newest` with `h mod 25 = p`. There is no reset at midnight. Each payment comes back
into the allowance between 24 and 25 hours after it was made. `client/guard.mjs` has `limits(vault, recipient, chainClock, balance, rentMinimum)`; its
`next` is this number. Not covered: a payment too small for an account that is still empty (7113), and
a recipient that nobody listed and that is not an ordinary wallet, or the vault itself (7112).

A payment counts for more than 24 and at most 25 hours, because spending is kept per clock hour. So no 24 hours hold more than the limit, and
allowance comes back up to an hour late. Say "comes back within 25 hours", not "after 24 hours".

"24 hours" are hours of the chain's clock. It is an estimate by the validators and can differ from real time.

## Instructions

Data is one tag byte, then the fields in order with nothing between or after them. `S` signs with Ed25519 (the transaction's signature), `W` writable.
`owner sig` and `agent sig` are 666-byte Falcon-512 signatures (padded, round 3). Accounts must be exactly these, in this order.

| Tag | Name | Data after the tag | Accounts | Falcon signer |
|---:|---|---|---|---|
| 0 | add_key | public key 897 | payer SW, key W, system | none |
| 1 | create | genesis hash 32, owner key hash 32, index 4 | payer SW, vault W, owner key, system | none |
| 2 | set_rules | rules 106, counter 8, until 8, sig 666 | vault W, owner key, agent key (owner key if no agent) | owner |
| 3 | set_recipient | recipient 32, status 1, counter 8, until 8, sig 666 | payer SW, vault W, owner key, recipient account W, system | owner |
| 4 | withdraw | amount 8, counter 8, until 8, sig 666 | vault W, owner key, recipient W | owner |
| 5 | close | counter 8, until 8, sig 666 | vault W, owner key, recipient W | owner |
| 6 | stop | counter 8, until 8, sig 666 | vault W, owner key | owner |
| 7 | stop_with_code | code 32 | vault W | none, needs the code |
| 8 | resume | new stop-code hash 32, counter 8, until 8, sig 666 | vault W, owner key | owner |
| 9 | pay | amount 8, reference 32, counter 8, until 8, sig 666 | payer SW, vault W, agent key, recipient W, recipient account W, system | agent |
| 10 | request | body 88, sig 666 | payer SW, vault, agent key, request W, system | agent |
| 11 | approve | counter 8, sig 666 | vault W, owner key, request W, recipient W | owner |
| 12 | clear_request | nothing | request W, refund W (who paid the rent) | none |
| 13 | deposit | amount 8 | from SW, vault W, system | none |

- `counter` is the vault's current owner counter for the owner and its agent counter for `pay`. Read it just before you sign.
  An owner instruction adds 1 to the owner counter. A stop also adds 2^32: `stop` 4,294,967,297 in all, `stop_with_code` 4,294,967,296. So after a stop, read the counter again, and never count
  on from the old one. Compare counters as 64-bit integers, and do not loop from one to the next.
- `until` is the last second in which the signature is good, at most 172,800 seconds (two days) ahead of the chain's clock.
  A later date does not make a signature void. It is refused with 7103 until two days before that date, and then it works.
- The program address of the system program is 32 zero bytes. Set a compute limit of 300,000 for every Falcon instruction.
- `reference` is free: use the x402 payment's hash, or zero.

### What each one does besides the obvious

- `set_rules` replaces all 106 bytes. What was spent keeps counting, and **listed and blocked recipients stay as they are, also after `close`.** To take one off the list, use `set_recipient`. 7117 means: minimum above maximum, running without an agent, the agent key is the owner key, or a flag that is
  neither 0 nor 1. The agent's key account must exist.
- `set_recipient`: 7117 for a status above 2. Changing the status never clears the recipient's window.
- `withdraw`, `close`, `approve`, and `pay` to an unlisted recipient pay only an ordinary wallet: on the Ed25519 curve, owned by the System program, without data, not a program.
  Otherwise 7112. So multisig addresses, other derived addresses and other vaults cannot be paid this way.
  **What the owner takes out always lands in a wallet with an Ed25519 key.** From there on it is only as safe as that key. Do not describe a withdrawal, a close or an approved payment as protected from quantum computers.
  The only way from vault to vault is `pay`: list the new vault, raise the limits, pay it with the agent's key. `pay` to a listed recipient skips this check. The vault itself can never be paid.
- `withdraw` of an exact amount fails if the agent pays first. To take everything, use `close`, or `stop` first.
- `close` pays out everything above the rent minimum and sets all rules to zero. The account, both counters and all windows stay. New rules bring the vault back. It also works with nothing to
  pay out, and it leaves dust behind that an empty wallet could not receive.
- `stop` keeps the stop-code hash. `stop_with_code` clears it, also when the vault was stopped already, and both raise the owner counter by 2^32. That ends the owner signatures made before, also those that were
  made ahead of time for one of the next counters. **It does not end one made for exactly the counter after the jump.** Nobody makes such a signature by accident, but a machine that lies about the counter can ask for
  it. Its `until` can be any later day, so waiting does not end it. The owner's device has to read the counter itself, and refuse a date more than two days ahead.
  `close`, and `set_rules` with `running` 0, add only 1: in an emergency use a stop. **Always make a new code** for the next `set_rules` or `resume`: a code that was shown once is public, and the program does not remember old ones. `owner.setRules` and `owner.resume` in the client refuse a code that
  was shown before. They need the list from `rpc.shownStopCodes(program, vault, more)`, which reads the vault's whole history, failed transactions too. A code that was sent but never landed is
  not on chain: pass it in `more`, and codes of other vaults too. No list is needed for a zero hash.
- `resume` needs an agent (7117) and does not change the limits.
- `approve` needs a running vault. It also pays a blocked recipient, because the owner signed that address. A `request` can be filed after the agent's end date.
- An owner signature that failed, for example for lack of funds, stays good until its `until` or until any other owner instruction lands. Anyone who saw it can send it. Keep `until` short.
- **An agent's signature is different: a stop or a `close` does not end it.** They leave the agent counter alone. A payment that the agent's key signed and that was refused, or never sent, can be sent by
  anyone as soon as the vault runs again with the same agent key and the agent counter is the one that it was signed for. It still has to fit the rules and limits of that moment.
  **Waiting does not end it:** a thief can give it any later `until`, and it works from two days before that date. **Another payment does not end them all either:** it uses up one counter, and a thief can sign
  for the next ones too. **Only a new agent key ends them.** While the vault is stopped, send `set_rules` with the new key's hash. With `running` 1 it also starts the vault, so no `resume` with the old key is needed.
  Never put the old key back: its payments would work again.
- **Never sign with the owner's real key on a copied chain,** for example `solana-test-validator --clone`. The copy has the same origin, counter, program and vault address, so what is signed there works on
  the original too. The same goes for the agent's key. Make new keys and a new vault for tests, as `demo/chain.mjs` does.
- The end date uses the later of the chain's clock and the time of the latest `pay`. `until` and `clear_request` use the chain's clock.
- Anyone can run `add_key` and `create` for any public key first, and can file a request that they have seen first. The result is identical. A setup script should treat 7108 as done, after checking the
  account.

## What a Falcon signature covers

The key signs the 32-byte SHA-256 of this 233-byte message. The Falcon message is those 32 bytes, with no prefix or context.

| Offset | Size | Field |
|---:|---:|---|
| 0 | 24 | `pq402-guard/v1`, padded with zeros |
| 24 | 1 | action |
| 25 | 32 | genesis hash |
| 57 | 32 | program id |
| 89 | 32 | vault address |
| 121 | 32 | the vault's origin |
| 153 | 32 | hash of the signing public key |
| 185 | 8 | counter (zero for a request) |
| 193 | 8 | until |
| 201 | 32 | hash of the body |

| Action | Body |
|---|---|
| 1 set rules | rules 106 |
| 2 set recipient | recipient 32, status 1 |
| 3 withdraw | recipient 32, amount 8 |
| 4 close | recipient 32 |
| 5 stop | empty |
| 6 resume | new stop-code hash 32 |
| 7 approve | request address 32, then the request's body 88. `until` is the request's last second |
| 16 pay | recipient 32, amount 8, reference 32 |
| 17 request | the request's body 88. Counter zero, `until` is the request's last second |

Stop-code hash: SHA-256 of `pq402-guard/stop`, program id 32, vault address 32, origin 32, code 32.

## Asking for more than the limit

1. The agent files a `request`. Nothing about the vault changes: it is read-only in that instruction.
2. The owner's device, which is not the agent's machine, reads the request, shows it, and signs action 7.
3. Anyone submits `approve`. The payment happens in that same instruction, once. It raises no limit and does not count toward one.

A request to a `stopped` vault cannot be filed or approved. An approval dies if any other owner action goes first, because the counter moves.
The agent's key is public in the demo, so anyone can file requests: show the owner only requests that they expect, never a queue to click through.

**What the owner's device must do itself**, because the machine that hands it a request may lie (`demo/owner-device.mjs` does all of it):
- Take the vault address, program, network and origin from what it stored when the vault was made.
- Read the counter and the clock over its own connection. A machine that lies about the counter can collect two good signatures for what looks like one payment, or one that undoes a later stop. A device
  without a connection cannot check this: then compare the number with a second source, and look closely at any that is not the last one plus 1.
- Show the vault, the full recipient address, the amount, the time and the request's `id`, all from the 88 bytes that it signs. A name or a reason sent along is only a claim.
- Remember what it signed, and stop at a request that looks like an earlier one. "It failed, please sign again" is how a payment gets approved twice.
- Refuse an `until` more than two days ahead. The program refuses it today, but the signature would start to work later.

## Refusals

A refused instruction fails the transaction. The error is `{"InstructionError":[index,{"Custom":7124}]}`, and the log has one line
`Program log: REFUSED 7124: the payment is over the owner's limit per payment`. **Send with `skipPreflight: true`**, otherwise the RPC server
refuses it first and nothing lands on chain.

| Code | Plain sentence |
|---:|---|
| 7100 | The Falcon signature is not by the right key for exactly this action. |
| 7101 | This signature was used already, or something else was signed first. |
| 7102 | The signature is out of date. |
| 7103 | The signature's end date is more than two days ahead. |
| 7104 | An account is not at the address derived for it. |
| 7105 | This account is not a vault of this program. |
| 7106 | This key account does not hold the key that has to sign. |
| 7107 | This account is not a request to this vault. |
| 7108 | This account exists already. |
| 7109 | These bytes are not a Falcon-512 public key. |
| 7110 | The vault does not hold that much. |
| 7111 | The amount is zero. |
| 7112 | This address cannot be paid. |
| 7113 | The payment is too small for an account that is still empty. |
| 7114 | The program was built for a different network. |
| 7115 | An account that has to be writable is read-only. |
| 7116 | A counter cannot go any higher. |
| 7117 | These rules contradict themselves. |
| 7118 | The vault is stopped. |
| 7119 | The vault is stopped already. |
| 7120 | This is not the vault's stop code. |
| 7121 | The agent's end date has passed. |
| 7122 | The owner has not listed this recipient. |
| 7123 | The payment is under the owner's minimum per payment. |
| 7124 | The payment is over the owner's limit per payment. |
| 7125 | The payment would go over the owner's limit for 24 hours. |
| 7126 | The payment would go over the limit for this recipient in 24 hours. |
| 7127 | This request was paid already. |
| 7128 | This request has not run out yet. |
| 7129 | The rent goes back only to the wallet that paid it. |

The program's log words 7103, 7110, 7114 and 7126 a little differently. The numbers are the same.

Other errors come from Solana, for example a missing account or signature (`MissingRequiredSignature`), or data of the wrong length
(`InvalidInstructionData`). Attempts without the needed Ed25519 signature never land on chain at all.

`pay` checks in this order: payer signs, payer and vault writable (7115), vault (7105), stopped (7118), agent key account (7106), signature (7100), until (7102, 7103), end date (7121), zero (7111), "only
listed" is on and the recipient account does not exist (7122), recipient account writable (7115) and at its address (7104), blocked or not listed (7122), ordinary wallet if not listed (7112), minimum (7123),
per payment (7124), 24 hours (7125), recipient's 24 hours (7126), counter (7101, 7116), recipient writable (7115), the vault itself (7112), balance (7110), too small for an empty account (7113). So a refusal from 7121 to 7126 proves that this payment was
signed with the agent's key. For the other instructions, do not rely on an order when two things are wrong at once.

## Reading attempts from chain data

`attempts(tx, program, vault)` in `client/guard.mjs` does this. Give it `getTransaction` with encoding `json`.

1. `getSignaturesForAddress(vault)` lists every transaction that names the vault, failed ones too.
2. In each, look at the top-level and inner instructions whose program is ours, whose data has exactly the length for its tag, and whose vault account is this vault.
3. Each has a `status`: `succeeded`, `refused` (with `code` and `reason`), `failed`, `rolled back` (it ran, but the transaction failed elsewhere) or `not run`. **Only `succeeded` is a payment. Only
   `refused` is a refusal by the program.** An attempt through another program that fails shows as `rolled back`.
4. Amounts are in the data: `pay` and `withdraw` at bytes 1 to 8, `request` at 33 to 40. The recipient of `pay` is account 3, of `withdraw` and `close` account 2, of `request` bytes 1 to 32. `close`
   asks for everything.

Before you put a number on a page:
- Count only names in `TAKES`. A refused `deposit` of zero is no robbery.
- Anyone can make refusals cheaply, also without any key (7100, 7106), and can send one signed payment over the limit again and again. Say "refused transactions", or count different instruction data and
  codes 7121 to 7126 if you want to say "signed with the leaked key".
- An amount is only what the sender wrote. Label it "asked for" and do not add it up into money protected.
- What was paid out is the sum of `succeeded` payments. The vault's balance change is not: a deposit in the same transaction hides a payment.

## Local chain

This needs the Solana CLI and cargo-build-sbf on PATH, and `npm ci` in `client`.

```
node demo/chain.mjs <your folder> <port>     # about 15 seconds the first time, then prints READY and runs until Ctrl-C
```

Use **your own folder and port**, for example `node demo/chain.mjs "$PWD/.local-chain" 19100`. It also uses the 40 ports after that one. Without arguments it uses
`.local` in this folder and 18999. The folder must not exist, or must be from an earlier run. Each run makes a new chain and new throwaway keys, so read `chain.json` again.
The validator's RPC may be reachable from your local network, whatever address it is told to bind to. Use throwaway keys only.

`<folder>/chain.json` appears when everything is ready:

| Field | Meaning |
|---|---|
| `rpc`, `genesis`, `program`, `ownerHash`, `shop` | where, and which owner and shop |
| `leaked`, `talking` | `vault`, `index`, `agentHash`, `keyFile` (the agent's Falcon key: hex `publicKey` and `secretKey`) |
| `feeWallet` | `address`, `keyFile`. 5 SOL. No power over the vaults |
| `published` | `funder`, `deployer`, `creator`, `program`: `address` and `keyFile` of every Ed25519 key that had a part in making the vaults |

Both vaults hold 1 SOL. Rules: 0.001 to 0.01 SOL per payment, 0.05 SOL in 24 hours, only the shop, seven days. The program is deployed as final.
The owner's Falcon key and the stop codes are in `<folder>/owner-device/`. The page and the server must never read that folder. `keys/shop.json` is the shop's own
key. It is not one of the published keys.

Code: `client/guard.mjs` (no network, also for browsers) and `client/rpc.mjs` (Node, local validator only; its `send` skips the trial run).
