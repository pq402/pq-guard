# pq-guard: a spending limit that the agent cannot raise

A vault for an AI agent on Solana. The agent can pay from it, but only within limits that its owner has signed, and the program on the chain enforces them.
Someone who steals the agent's key gets no more than those limits allow.

**This is a beta for Solana Devnet and test SOL, which has no value. It has had no independent audit. It checks Falcon-512 signatures as in the round 3 submission to
NIST. That standard (FN-DSA) is not final and may differ.** Do not put real money behind this code. A build for Mainnet does not compile, but
nothing stops anybody from deploying the Devnet build elsewhere.

| Who holds | can |
|---|---|
| the owner's Falcon-512 key | set the rules, withdraw, close, stop, resume, approve one payment over the limits |
| the agent's Falcon-512 key | pay within the rules, ask the owner for more |
| the stop code, 32 secret bytes | stop the vault, once |
| any ordinary Solana key (fee payer, creator, deployer) | nothing in the vault. While a program still has an upgrade key, that key can replace the program |

## What it refuses

- a payment below the minimum or above the maximum per payment
- a payment that takes any 24 hours over the limit, for the vault or for one recipient. The window rolls and never resets. Spending counts for 24 to 25 hours
- a recipient who is blocked, or not on the owner's list while the list is on
- anything by the agent after the end date or while the vault is stopped
- a signature that was used before, is out of date, or is for another vault, program, network, amount or recipient
- an owner's action without the owner's Falcon signature, whoever sends it

`INTERFACE.md` has every account, instruction, message and error code.

## Build it and compare it with the chain

You need [Rust](https://rustup.rs) and Solana's build tool in exactly this version, which fetches platform tools v1.57 by itself:

```sh
cargo install cargo-build-sbf --version 4.5.0 --locked
program/build.sh
```

The last line that it prints has to start with:

```
01a7ada99be21bfabf37e94f4af1e541859a40d38d98a0099fdf9cd6eac7b624
```

That is the SHA-256 of `program/target/deploy/pq_guard.so`, 377,016 bytes. We have built it on one Mac with Apple silicon only. If you get another hash, on Linux for example,
please tell us your system and versions.

Then compare your file with the chain. This needs the [Solana CLI](https://docs.anza.xyz/cli/install). The program's address on Devnet is `BUitht4fFnCCGZHDghWmmKHuSqmU6tu6c2ZTgqbk9DaX`.

```sh
ID=BUitht4fFnCCGZHDghWmmKHuSqmU6tu6c2ZTgqbk9DaX
solana program dump -u devnet $ID chain.so
SIZE=$(wc -c < program/target/deploy/pq_guard.so)
head -c $SIZE chain.so | shasum -a 256                      # has to be the hash above
tail -c +$((SIZE + 1)) chain.so | tr -d '\0' | wc -c        # has to be 0: only padding follows
solana program show -u devnet $ID --buffer-authority 11111111111111111111111111111111
```

The last command shows the program's upgrade key. "Authority: none" means that no key can change it any more. The option at the end changes nothing in the
answer. Without it, some versions ask for a wallet of yours.

## Run the tests

They run on your computer, without a network, once the packages are there. You also need a C compiler and, for the client, Node 24 or later.

```sh
program/build.sh && tests/proxy/build.sh                         # the program, and an attacker's program that calls it
(cd tests && cargo test --locked)                                # rules, attacks, random actions against a model
(cd tests/second-model && cargo test --release --locked)         # a second model, see its README for longer runs
(cd falcon512 && cargo test --locked)                            # the plain Rust version of the verifier
(cd client && npm ci && npm test)                                # after the tests above, which write a file that this one reads
```

`node demo/rob.mjs` plays a robbery on a chain on your own computer. Run `program/build.sh` first. It also needs the Solana CLI with `solana-test-validator`, and `npm ci` in `client`.
`python3 tests/mutants.py` removes one check at a time and expects the tests to notice. It takes a few minutes. On 29 December 2026
they noticed 65 of 67. The other two checks are backed up by a later check or by Solana itself.

## What could go wrong

- **A bug.** Nobody outside the project has reviewed the program or the Falcon verifier. Once no key can change the program, a bug cannot be repaired. All that a vault holds is at risk.
- **The assembly.** On Solana the verifier is 38,000 generated lines. The generator is not in this repository.
- **The owner's key.** Whoever has it has the vault. It cannot be changed. If it is lost, the money stays locked in.
- **Persuasion.** The program stops forged approvals. It cannot stop an owner who is talked into signing.
- **Money that has left.** Recipients are ordinary wallets with Ed25519 keys. Solana's transactions use Ed25519 too. The vault's rules do not protect either.
- **Old signatures.** A stop makes void what the owner signed before it, unless somebody got the owner to sign for a counter that lies exactly 2^32 ahead. What the agent signed before a stop works again after a resume, until its date and within the limits.
  Only a new agent key in the rules ends it. On a copied chain (`solana-test-validator --clone`) signatures are good for the original too: never sign there with a real key.
- **A stolen agent key** can use up the whole limit every day, if only by paying the listed recipients.
- **Busy or wrong network.** Others can crowd out transactions to a vault. The 24 hours follow the network's clock, which is an estimate. Devnet can be halted or reset.
- **Signing.** The client signs with `@noble/post-quantum`, which has had no outside audit and is not constant-time.

## Report a problem

Write to **dev@pq402.com**. Please say what you did, what you expected and what happened, with the transaction or the test if there is one.

## License

MIT, see `LICENSE`. Other people's work: `THIRD_PARTY_NOTICES.md` and `falcon512/PROVENANCE.md`.
