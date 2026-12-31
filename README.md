# pq-guard: a spending limit that the agent cannot raise

A vault for an AI agent on Solana. The agent can pay from it, but only within limits that its owner has signed, and the program on the chain enforces them.
Someone who steals the agent's key gets no more than those limits allow, but gets it again every day until you stop the vault.

**This is a prototype for Solana Devnet and test SOL, which has no value. It is unaudited: nobody outside the project has reviewed it. It checks Falcon-512 signatures as in the round 3 submission to
NIST. That standard (FN-DSA) is not final and may differ.** Do not put real money behind this code. A build for Mainnet does not compile, but
nothing stops anybody from deploying the Devnet build elsewhere.

The program is on Devnet at `BUitht4fFnCCGZHDghWmmKHuSqmU6tu6c2ZTgqbk9DaX`. It has no upgrade key any more, so nobody can change it, and nobody can repair a bug in it.
"Build it and compare it with the chain" below shows how to check both.

| Who holds | can |
|---|---|
| the owner's Falcon-512 key | set the rules, withdraw, close, stop, resume, approve one payment over the limits |
| the agent's Falcon-512 key | pay within the rules, ask the owner for more |
| the stop code, 32 secret bytes | stop the vault, once |
| any ordinary Solana key (fee payer, creator, deployer) | nothing in the vault. The program on Devnet has no upgrade key. If you deploy your own copy, its upgrade key can replace the program until you remove it |

To try it with a wallet for an agent and a page for the owner, see the [wallet kit](https://github.com/pq402/pq-guard-kit). It is a prototype too, for test SOL only.

## What it refuses

- a payment below the minimum or above the maximum per payment
- a payment that takes any 24 hours over the limit, for the vault or for one recipient. The window rolls and never resets. Spending counts for 24 to 25 hours
- a recipient who is blocked, or not on the owner's list while the list is on
- a payment by the agent after the end date, and anything by the agent while the vault is stopped
- a signature that was used before, is out of date, or is for another vault, program, network, amount or recipient
- an owner's action without the owner's Falcon signature, whoever sends it. The one exception is a stop with the stop code

A payment that the owner approves is outside the limits, the list and the end date. The agent can still ask for one after the end date.

`INTERFACE.md` has every account, instruction, message and error code.

## What a stop does not end

**A payment that the agent's key signed before the stop can still go through after you start the vault again with the same agent key.** Until then it is refused.

- **Waiting does not help.** Whoever has the key can date a payment for any later day. The program refuses it until two days before its date, and then takes it.
- **A payment in between does not help either.** It ends only the signatures made for the same place in the count. A thief can sign for the next ones too.
- Each of these payments still has to fit the rules and what is left of the limits when it arrives.
- `close` does not end them, if the vault is used again with the same agent key.

**Only a new agent key ends them.** If the agent's key may have leaked: stop the vault, make a new agent key, and sign new rules that name it (`set_rules`). Those rules can start the vault again in the same step.
Don't use `resume` before that, and never put the old key back: its payments would work again.

## Build it and compare it with the chain

You need Rust from [rustup.rs](https://rustup.rs), because the build tool uses `rustup`, and Solana's build tool in exactly this version. It fetches platform tools v1.57 by itself:

```sh
cargo install cargo-build-sbf --version 4.5.0 --locked
cargo-build-sbf --version        # has to say 4.5.0. The Solana CLI brings its own, which may be another version and come first on your PATH
program/build.sh
```

The last line that it prints has to start with:

```
01a7ada99be21bfabf37e94f4af1e541859a40d38d98a0099fdf9cd6eac7b624
```

That is the SHA-256 of `program/target/deploy/pq_guard.so`, 377,016 bytes. We have built it on one Mac with Apple silicon only. If you get another hash, on Linux for example,
please tell us your system and versions.

Then compare your file with the chain. This needs the [Solana CLI](https://docs.anza.xyz/cli/install). On Linux, `sha256sum` does the same as `shasum -a 256`.

```sh
ID=BUitht4fFnCCGZHDghWmmKHuSqmU6tu6c2ZTgqbk9DaX
solana program dump -u devnet $ID chain.so
SIZE=$(wc -c < program/target/deploy/pq_guard.so)
head -c $SIZE chain.so | shasum -a 256                      # has to be the hash above
tail -c +$((SIZE + 1)) chain.so | tr -d '\0' | wc -c        # has to be 0: only padding follows
solana program show -u devnet $ID --buffer-authority 11111111111111111111111111111111
```

The last command shows the program's upgrade key. "Authority: none" means that no key can change it any more. On 30 December 2026 the hash was the one above, no bytes followed, and the authority was none.
The option at the end changes nothing in the answer. Without it, some versions ask for a wallet of yours.

## Run the tests

They run on your computer, without a network, once the packages are there. You also need a C compiler and, for the client, Node 24 or later.

```sh
program/build.sh && tests/proxy/build.sh                         # the program, and an attacker's program that calls it
(cd tests && cargo test --locked)                                # rules, attacks, random actions against a model
(cd tests/second-model && cargo test --release --locked)         # a second model, see its README for longer runs
(cd falcon512 && cargo test --locked)                            # the plain Rust version of the verifier
(cd client && npm ci && npm test)                                # after the tests above, which write a file that this one reads
```

The client in `client/` makes and reads everything, but `client/rpc.mjs` talks only to a validator on your own computer. For Devnet, bring your own connection.

`node demo/rob.mjs` plays a robbery on a chain on your own computer. Run `program/build.sh` first. It also needs the Solana CLI with `solana-test-validator`, and `npm ci` in `client`.
`python3 tests/mutants.py` removes one check at a time and expects the tests to notice. It takes a few minutes. On 29 December 2026
they noticed 65 of 67. The other two checks are backed up by a later check or by Solana itself.

## What could go wrong

- **A bug.** Nobody outside the project has reviewed the program or the Falcon verifier. No key can change the program on Devnet, so a bug in it cannot be repaired. All that a vault holds is at risk.
- **The assembly.** On Solana the verifier is 38,000 generated lines. The generator is not in this repository.
- **The owner's key.** Whoever has it has the vault. It cannot be changed. If it is lost, the money stays locked in.
- **Persuasion.** The program stops forged approvals. It cannot stop an owner who is talked into signing.
- **Money that has left.** Recipients are ordinary wallets with Ed25519 keys. Solana's transactions use Ed25519 too. The vault's rules do not protect either.
- **Old signatures.** A stop makes void what the owner signed before it, unless somebody got the owner to sign for exactly the counter after the stop, which lies 2^32 ahead. What the agent's key signed before a stop is not void: see "What a stop does not end".
  On a copied chain (`solana-test-validator --clone`) signatures are good for the original too: never sign there with a real key.
- **A stolen agent key** can use up the whole limit every day until you stop the vault or its end date passes, if only by paying the listed recipients. Then give the vault a new agent key.
- **Busy or wrong network.** Others can crowd out transactions to a vault. The 24 hours follow the network's clock, which is an estimate. Devnet can be halted or reset.
- **Signing.** The client signs with `@noble/post-quantum`, which has had no outside audit and is not constant-time.

## Report a problem

For a security problem, please don't open a public issue. Write to **dev@pq402.com**. `SECURITY.md` says what to put in. For anything else, an issue on GitHub is fine: say what you did, what you
expected and what happened, with the transaction or the test if there is one.

## License

MIT, see `LICENSE`. Other people's work: `THIRD_PARTY_NOTICES.md` and `falcon512/PROVENANCE.md`.
