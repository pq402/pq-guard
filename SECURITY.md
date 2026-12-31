# Security

**This is a prototype. It is unaudited. Use it with test SOL on Devnet only,** which has no value.

## Report a problem privately

Please don't open a public issue for a security problem. Write to **dev@pq402.com**.

Please say:

- what somebody could do with it, and what they need for that: the agent's key, the stop code, any wallet, or nothing
- how to repeat it, with a test, or with a transaction on Devnet or on a validator on your own computer
- which commit you used, and which program address if it is about a program on a network

Leave out secret keys and stop codes, also those for test money. Please try things only on vaults that you made yourself.

We can't promise an answer within a certain time, and there is no reward.

## What belongs here

Problems in the vault program, the Falcon-512 verifier, the client and the tests in this repository.

**The program on Devnet can't be changed,** so a problem in it can't be repaired there. A repair would be a new program at another address, and vaults would have to move.

"What a stop does not end" and "What could go wrong" in `README.md`, and `INTERFACE.md`, list the limits that we know. A way past something that the README says the program refuses is a security problem.

## Versions

Only the newest commit on the main branch gets fixes.
