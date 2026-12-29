# Vault rules, as an exact specification

Written from the product rules alone, before the program's interface or source was read.
Numbers are lamports and seconds. Amount arithmetic is on unbounded integers: a sum that
does not fit the program's integer type must be refused, never wrapped or clamped.

## Actors

| Actor | Key | Published? | Power |
|---|---|---|---|
| Owner | Falcon-512 | no | everything in section 2 |
| Agent | Ed25519 | yes | section 3, own allowance |
| Talker | Ed25519, different from Agent | no | section 3, own allowance |
| Fee payer | Ed25519 | may be | none |
| Classical keys (creator, any former authority) | Ed25519 | yes | none, unless listed above |
| Anyone | any | - | deposit |

## State

vault: `stopped`, `end`, `recipients`, `owner_seq` (or a set of used messages), balance.
per spender s in {Agent, Talker}: `per_payment[s]`, `per_day[s]`, `history[s]` = list of
(time, amount) of successful payments by s.

## 1. General

G1. An instruction either does all of its effect or none. A refused instruction leaves every
    vault-related account byte-identical (data, owner, lamports). The network fee, paid by the
    fee payer, is the only change.
G2. Every refusal has a specific program error code with a published meaning. A runtime
    failure (panic, out of compute, access violation, privilege escalation, a bare
    InvalidArgument) is not a readable reason.
G3. When several reasons apply, any applicable one is right. None may be reported that does
    not apply.
G4. Time is Clock.unix_timestamp in whole seconds.

## 2. Owner

O1. These need a valid owner message: raise any limit, add a recipient, extend the end date,
    resume, withdraw, change the owner or a spender key, close the vault.
O2. A message is bound to: program id, vault address, action, every parameter of the action
    (amount, destination, recipient, new value), and a one-use value. Altering any bit of any
    of these, or of the signature, makes it invalid.
O3. A message has effect at most once. Used, it stays used: after later messages, after a stop
    and resume, and after a vault is closed and created again at the same address.
O4. A refused owner message is not used up by the refusal (follows from G1).
O5. Whoever submits a valid message, and whoever pays the fee, makes no difference to its effect.
O6. Holding every other key (agent, talker, fee payer, creator) is not enough for any O1 action.
O7. A withdrawal moves exactly the signed amount to exactly the signed destination.
O8. Actions that only take power away may need the owner too. If the program lets someone
    else do one, it must not let a published-key holder block others for long (B1).

## 3. Payments

A payment of `a` by spender `s` to `r` at time `t` succeeds exactly when all hold:

P1. s signed the transaction with its own key.
P2. not stopped.
P3. t < end.
P4. r is a listed recipient.
P5. 0 < a <= per_payment[s].
P6. a + sum(history[s] entries with time > t - 86400) <= per_day[s].
P7. balance - a >= the vault's rent-exempt minimum.

Effects: balance falls by a, r rises by a, (t, a) joins history[s]. Nothing else changes.

P8. The window in P6 is a true rolling window: over every interval (x - 86400, x], the sum of
    s's payments is at most the cap in force. A counter that resets each day can let through
    twice the cap around the reset, and breaks this rule.
P9. An over-strict approximation (refusing a payment P6 allows) is a deviation. It is safe for
    funds but must be documented with its largest error.
P10. s's payments never change what the other spender may pay, except through the shared balance.

## 4. Requests

R1. A request for a higher limit changes no limit, recipient, date, stop state, allowance or
    balance, however often it is sent.
R2. Granting it takes an owner message, bound to the granted value (O2).

## 5. Fee payer

F1. A transaction the fee payer alone has signed can do nothing that a stranger's could not.
F2. The program never takes lamports from the fee payer beyond what the instruction documents.

## 6. Blocking

B1. No sequence of transactions signed by published keys makes, for longer than a stated bound,
    any of these impossible: an owner action, a talker payment within its limits, a deposit.
B2. In particular published-key holders cannot: advance the owner sequence, fill a fixed-size
    table others need, spend the talker's allowance, drain the balance below what the talker's
    allowance needs, or set state that only the owner can clear.

## 7. After reading INTERFACE.md

Sections 1 to 6 stayed as they were written. The interface differs from them in two ways: the agents sign with Falcon,
not Ed25519, and each agent has its own vault (P10 then holds because nothing is shared, balance included). It also adds a minimum per
payment, a limit per recipient, a stop code, `close`, and a switch that allows unlisted recipients.

Settled by the interface, and accepted by the model:

| Left open above | Answer in the program |
|---|---|
| The 24 hours (P8, P9) | 25 buckets of a clock hour. A payment counts for more than 24 and at most 25 hours: never too lax, too strict by at most one hour |
| End date | the end date is the last second that works |
| Failed payments, zero | failed payments do not count; zero is refused |
| What the vault keeps (P7) | the rent minimum of 432 bytes stays, also after `close` |
| A payment too small for an empty account | 7113, before the transfer |
| Clock | the later of the clock and the latest payment, for window and end date; a signature's last second uses the clock alone |
| What resets the window | nothing resets the window: not new rules, resume, relisting, close |
| Who may stop | the owner, or whoever has the secret stop code, once |
| One-use value (O3) | strict counter, and a last second at most two days ahead |
| Who may create a vault | the address comes from the owner's key; creating it for someone else gives no power |

Rule 2 holds only while the owner's rules say "only listed". The program also accepts rules without it.

Also part of the interface: `withdraw`, `close` and `approve` pay only ordinary wallet addresses, not another
vault or a multisig; `resume` works on a running vault; `set_rules` can resume. The model accepts all three.
Listed recipients stay listed after `close`.

A stop code shown to a stopped vault is used up, `close` leaves dust that an empty account could not receive, and a payment whose
sum with earlier ones passes 2^64 is refused with the limit's own reason, 7125 or 7126. 

## 8. A rule that was missing above

O9. After a stop, no owner signature made before that stop has any effect, whatever counter it was made for.

For this a stop moves the owner's counter by 2^32. That leaves behind every signature made for one of the next counters. It does not help an owner who was
brought to sign for a counter exactly that far ahead. `close`, and `set_rules` that stops the vault, move the counter by one only.
