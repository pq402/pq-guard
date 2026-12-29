//! What random steps cannot reach. GUARD_SO names the build under test.
use guard_spec::{model::*, sim::*, wire::*, world::*};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_signer::Signer;
use Op::*;

fn so() -> Vec<u8> {
    std::fs::read(std::env::var("GUARD_SO").unwrap_or(concat!(env!("CARGO_MANIFEST_DIR"), "/../../program/target/deploy/pq_guard.so").into())).expect("GUARD_SO")
}
fn ready() -> Sim {
    let mut s = Sim::new(&so(), 0);
    for (i, st) in prelude().iter().enumerate() { s.step(i as u32, st).unwrap() }
    s
}
fn go(s: &mut Sim, by: usize, op: Op) -> Out {
    let i = s.build(by, &op, &Twist::None).unwrap();
    s.w.send(by, &[i])
}
fn sync(s: &mut Sim, op: Op) {
    // earlier raw sends cost fees that the model did not see
    for k in s.w.wallets.iter().map(|w| w.pubkey()).collect::<Vec<_>>() { let b = s.w.bal(&k); s.m.bal.insert(k, b); }
    s.step(9999, &Step::Tx(2, vec![(op, Twist::None)])).unwrap()
}
fn state(s: &Sim) -> Vec<(Address, u64, Vec<u8>)> {
    let mut v: Vec<_> = s.w.svm.get_program_accounts(&s.w.program).into_iter().map(|(a, x)| (a, x.lamports, x.data)).collect();
    v.sort();
    v
}
const PAY: Op = Pay { v: 0, to: 0, amt: Amt::N(100), by: 1 };

/// Every bit of the fields, and every bit of the signature, of every signed instruction.
#[test]
fn no_bit_of_a_signed_instruction_can_change() {
    let mut s = ready();
    sync(&mut s, Request { v: 0, to: 0, amt: Amt::N(5000), last: 100, id: 1, by: 1 });
    let ops = [
        Op::Rules { v: 0, agent: 1, min: 1, max: 2000, day: 9000, per_to: 9000, end: 9 * DAY, only: 1, run: 1, code: 2 },
        Recipient { v: 0, to: 2, st: 1 }, Withdraw { v: 0, to: 0, amt: Amt::N(777) }, Close { v: 0, to: 0 }, Stop(0), Resume { v: 0, code: 2 }, PAY,
        Request { v: 0, to: 0, amt: Amt::N(5000), last: 100, id: 2, by: 1 }, Approve { v: 0, nth: 0 },
    ];
    let (mut n, before) = (0, state(&s));
    for op in ops {
        let good = s.build(2, &op, &Twist::None).unwrap();
        let bits = good.data.len() * 8;
        let sig_at = bits - SIG * 8;
        for b in 8..bits {
            // all bits of the fields and of the signature's header, salt and padding; every 5th of the packed middle
            if b > sig_at + 41 * 8 && b < bits - 60 * 8 && b % 5 != 0 { continue }
            let mut i = good.clone();
            i.data[b / 8] ^= 1 << (b % 8);
            let o = s.w.send(2, &[i]);
            assert!(matches!(o, Out::Refused(..)), "{op:?} bit {b}: {o:?}");
            n += 1;
        }
        assert_eq!(before, state(&s));
        let o = s.w.svm.clone_check(&good, 2, &s.w.wallets);
        assert!(o, "{op:?} must work unchanged");
    }
    println!("{n} changed bits refused");
}
trait CloneCheck { fn clone_check(&self, i: &Instruction, by: usize, w: &[solana_keypair::Keypair]) -> bool; }
impl CloneCheck for litesvm::LiteSVM {
    fn clone_check(&self, i: &Instruction, by: usize, w: &[solana_keypair::Keypair]) -> bool {
        let mut c = self.clone();
        c.expire_blockhash();
        let k = w[by].pubkey();
        let m = solana_message::Message::new(&[compute_limit(1_400_000), i.clone()], Some(&k));
        c.send_transaction(solana_transaction::Transaction::new(&[&w[by]], m, c.latest_blockhash())).is_ok()
    }
}

/// Accounts with perfect contents that some other program owns must count for nothing.
#[test]
fn forged_accounts_are_worth_nothing() {
    let mut s = ready();
    let other = Address::new_from_array([77; 32]);
    let p = s.w.program;
    let k = |s: &Sim, i: usize| key_pda(&p, &s.w.fkeys[i].hash);
    // The owner's key account, but holding the attacker's prepared key, at an address of the attacker.
    let mut fake = s.w.data(&k(&s, 0));
    let evil = s.w.data(&k(&s, 1));
    fake[48..].copy_from_slice(&evil[48..]);
    let n = s.w.rent(5168);
    // Anyone can make an account of any size for the program, but only full of zeros.
    for (owner, data) in [(other, fake.clone()), (SYSTEM, fake.clone()), (p, vec![0; 5168])] {
        let at = Address::new_from_array([78; 32]);
        s.w.svm.set_account(at, Account { lamports: n, data, owner, executable: false, rent_epoch: u64::MAX }).unwrap();
        for op in [Withdraw { v: 0, to: 4, amt: Amt::N(100_000) }, Close { v: 0, to: 4 }, Resume { v: 0, code: 0 }] {
            let slot = 1;
            // signed by the leaked key over the owner's message
            let mut i = s.build(3, &op, &Twist::Key(1)).unwrap();
            i.accounts[slot].pubkey = at;
            let before = state(&s);
            let o = s.w.send(3, &[i]);
            assert!(matches!(o, Out::Refused(_, 7104 | 7106)), "{op:?} owned by {owner}: {o:?}");
            assert_eq!(before, state(&s));
        }
        s.w.svm.set_account(at, Account::default()).unwrap();
    }
    // Not reachable on chain, since only add_key writes these bytes. Shows whether the address is checked as well.
    let at = Address::new_from_array([78; 32]);
    s.w.svm.set_account(at, Account { lamports: n, data: fake, owner: p, executable: false, rent_epoch: u64::MAX }).unwrap();
    let mut i = s.build(3, &Withdraw { v: 0, to: 4, amt: Amt::N(100_000) }, &Twist::Key(1)).unwrap();
    i.accounts[1].pubkey = at;
    println!("a key account at another address, written by the test itself, is accepted: {}", s.w.svm.clone_check(&i, 3, &s.w.wallets));
    s.w.svm.set_account(at, Account::default()).unwrap();
    // A listed-recipient record for an address the owner never listed.
    let (va, thief) = (s.vaults[0], s.tos[4]);
    let mut rec = s.w.data(&to_pda(&p, &va, &s.tos[0]));
    rec[48..80].copy_from_slice(thief.as_ref());
    for (owner, data) in [(other, rec.clone()), (SYSTEM, rec.clone()), (p, vec![0; 288])] {
        let at = Address::new_from_array([79; 32]);
        s.w.svm.set_account(at, Account { lamports: n, data, owner, executable: false, rent_epoch: u64::MAX }).unwrap();
        let mut i = s.build(3, &Pay { v: 0, to: 4, amt: Amt::N(100), by: 1 }, &Twist::None).unwrap();
        i.accounts[4].pubkey = at;
        let o = s.w.send(3, &[i]);
        assert!(matches!(o, Out::Refused(_, 7104 | 7122)), "{o:?}");
        s.w.svm.set_account(at, Account::default()).unwrap();
    }
    // A look-alike vault: same bytes, but richer rules, owned by someone else.
    let mut v = s.w.data(&va);
    v[88 + 72..88 + 80].copy_from_slice(&u64::MAX.to_le_bytes());
    for owner in [other, SYSTEM] {
        let at = Address::new_from_array([80; 32]);
        s.w.svm.set_account(at, Account { lamports: n, data: v.clone(), owner, executable: false, rent_epoch: u64::MAX }).unwrap();
        let mut i = s.build(3, &PAY, &Twist::None).unwrap();
        i.accounts[1].pubkey = at;
        let o = s.w.send(3, &[i]);
        assert!(matches!(o, Out::Refused(_, 7104 | 7105)), "{o:?}");
    }
    // A forged request that the owner never saw, approved with a real approval of another one.
    sync(&mut s, Request { v: 0, to: 0, amt: Amt::N(5000), last: 100, id: 1, by: 1 });
    let mut i = s.build(3, &Approve { v: 0, nth: 0 }, &Twist::None).unwrap();
    let mut q = s.w.data(&i.accounts[2].pubkey);
    q[80 + 32..80 + 40].copy_from_slice(&900_000u64.to_le_bytes());
    let at = Address::new_from_array([81; 32]);
    s.w.svm.set_account(at, Account { lamports: n, data: q, owner: p, executable: false, rent_epoch: u64::MAX }).unwrap();
    i.accounts[2].pubkey = at;
    let o = s.w.send(3, &[i]);
    assert!(matches!(o, Out::Refused(_, 7100 | 7104 | 7107)), "{o:?}");
}

/// Every key that is registered signs exactly what is due, and brings its own, real key account.
#[test]
fn another_registered_key_is_not_the_right_one() {
    let mut s = ready();
    sync(&mut s, Request { v: 0, to: 0, amt: Amt::N(5000), last: 100, id: 1, by: 1 });
    let before = state(&s);
    for op in [
        Op::Rules { v: 0, agent: 1, min: 1, max: 2000, day: 9000, per_to: 9000, end: 9 * DAY, only: 1, run: 1, code: 2 }, Recipient { v: 0, to: 4, st: 1 },
        Withdraw { v: 0, to: 4, amt: Amt::N(777) }, Close { v: 0, to: 4 }, Stop(0), Resume { v: 0, code: 2 }, PAY, Approve { v: 0, nth: 0 },
        Request { v: 0, to: 0, amt: Amt::N(5000), last: 100, id: 2, by: 1 },
    ] {
        let due = if matches!(op, Pay { .. } | Request { .. }) { 1 } else { 0 };
        for k in (0..4).filter(|k| *k != due) {
            let i = s.build(3, &op, &Twist::Impostor(k)).unwrap();
            assert_eq!(s.w.send(3, &[i]), Out::Refused(0, 7106), "{op:?} by key {k}");
        }
    }
    assert_eq!(before, state(&s));
}

/// Whoever carries a signed payment cannot send it to another account.
#[test]
fn the_destination_cannot_be_swapped() {
    let mut s = ready();
    sync(&mut s, Request { v: 0, to: 0, amt: Amt::N(5000), last: 100, id: 1, by: 1 });
    let before = state(&s);
    for op in [Withdraw { v: 0, to: 0, amt: Amt::N(777) }, Close { v: 0, to: 0 }, PAY, Approve { v: 0, nth: 0 }] {
        for t in [1, 3, 4] {
            let i = s.build(3, &op, &Twist::Redirect(t)).unwrap();
            let o = s.w.send(3, &[i]);
            assert!(matches!(o, Out::Refused(..)), "{op:?} to {t}: {o:?}");
        }
    }
    assert_eq!(before, state(&s));
}

/// A sum past 2^64 is over a limit, and says which one.
#[test]
fn sums_past_64_bits_are_over_the_limit() {
    let max = u64::MAX;
    for (day, per_to, code) in [(max, max, 7125), (3000, max, 7125), (3000, 2000, 7125), (max, 2000, 7125)] {
        let mut s = ready();
        sync(&mut s, Op::Rules { v: 0, agent: 1, min: 1, max, day, per_to, end: DAY, only: 1, run: 1, code: 0 });
        sync(&mut s, PAY);
        let before = state(&s);
        assert_eq!(go(&mut s, 2, Pay { v: 0, to: 0, amt: Amt::N(max), by: 1 }), Out::Refused(0, code), "day {day}, per recipient {per_to}");
        // fits the day, but not the recipient
        if (day, per_to) == (max, 2000) { assert_eq!(go(&mut s, 2, Pay { v: 0, to: 0, amt: Amt::N(max - 100), by: 1 }), Out::Refused(0, 7126)) }
        assert_eq!(before, state(&s));
    }
}

/// Rules without an agent name the owner's key again, and nothing else.
#[test]
fn rules_without_an_agent_name_the_owner_key() {
    let mut s = ready();
    let op = Op::Rules { v: 0, agent: 9, min: 0, max: 0, day: 0, per_to: 0, end: 0, only: 1, run: 0, code: 0 };
    let good = s.build(2, &op, &Twist::None).unwrap();
    for a in [key_pda(&s.w.program, &s.w.fkeys[1].hash), s.vaults[1], s.tos[0], SYSTEM] {
        let mut i = good.clone();
        i.accounts[2].pubkey = a;
        assert_eq!(s.w.send(2, &[i]), Out::Refused(0, 7106));
    }
    assert_eq!(s.w.send(2, &[good]), Out::Ok);
}

/// A fee wallet that no instruction names pays the fee and nothing else, also in a visitor's own vault that allows anyone.
#[test]
fn fee_wallet_outside_every_instruction_loses_only_the_fee() {
    let mut s = ready();
    let (fee, empty) = (s.w.wallets[0].pubkey(), s.w.wallets[3].pubkey());
    sync(&mut s, Op::Rules { v: 2, agent: 1, min: 10, max: 1000, day: 3000, per_to: 2000, end: DAY, only: 0, run: 1, code: 0 });
    s.w.svm.set_account(empty, Account::default()).unwrap();
    for (op, works) in [(PAY, true), (Pay { v: 2, to: 10, amt: Amt::N(100), by: 1 }, false), (Pay { v: 2, to: 3, amt: Amt::N(100), by: 1 }, false), (Recipient { v: 0, to: 2, st: 1 }, false)] {
        let i = s.build(3, &op, &Twist::None).unwrap();
        assert!(i.accounts[0].pubkey == empty);
        let (before, st) = (s.w.bal(&fee), state(&s));
        let o = s.w.send(0, &[i]);
        assert_eq!(o == Out::Ok, works, "{op:?}: {o:?}");
        assert_eq!(before - s.w.bal(&fee), 10_000, "{op:?}: two signatures");
        if !works { assert_eq!(st, state(&s)) }
    }
}

/// Rule 1: resuming after a stop takes a new signature. The owner may have signed for a later counter before the stop, by mistake
/// or because a machine lied about the counter.
fn ahead(by_code: bool, offset: u64) -> Out {
    let mut s = ready();
    let va = s.vaults[0];
    let real = s.m.vaults[&va].oc;
    let early = s.build(3, &Resume { v: 0, code: 0 }, &Twist::Counter(offset as i64)).unwrap();
    assert_eq!(s.w.send(3, &[early.clone()]), Out::Refused(0, 7101));
    let stop = if by_code { Code { v: 0, code: 1 } } else { Stop(0) };
    assert_eq!(go(&mut s, 2, stop), Out::Ok);
    println!("counter moved by {}", u64at(&s.w.data(&va), 8) - real);
    s.w.send(3, &[early])
}
#[test]
fn a_signature_from_before_a_stop_is_void() {
    for by_code in [false, true] { for d in [1, 2, 3, 1000] { assert_eq!(ahead(by_code, d), Out::Refused(0, 7101), "by code {by_code}, signed {d} ahead") } }
}
/// The same, for whoever knows the size of the step. Prints, because no fixed step can stop it.
#[test]
fn measure_signatures_made_for_the_step() {
    for by_code in [false, true] { for d in [1u64 << 32, (1 << 32) + 1] { println!("by code {by_code}, signed {d} ahead: {:?}", ahead(by_code, d)) } }
}

/// Real records of this program, used in the wrong place: another recipient's, another vault's.
#[test]
fn real_records_in_the_wrong_place() {
    let mut s = ready();
    let p = s.w.program;
    sync(&mut s, Recipient { v: 0, to: 4, st: 0 });
    sync(&mut s, Recipient { v: 1, to: 4, st: 1 });
    // Shop 0 has had its 2,000 in vault 0, but nothing in vault 1.
    for _ in 0..2 { sync(&mut s, Pay { v: 0, to: 0, amt: Amt::N(1000), by: 1 }) }
    let before = state(&s);
    for to in [0, 4] {
        for (v2, t2) in [(0, 0), (0, 1), (0, 4), (1, 0), (1, 1), (1, 4), (2, 0), (2, 1)] {
            if (v2, t2) == (0, to) { continue }
            for op in [Pay { v: 0, to, amt: Amt::N(100), by: 1 }, Recipient { v: 0, to, st: 1 }] {
                let slot = if matches!(op, Pay { .. }) { 4 } else { 3 };
                let mut i = s.build(3, &op, &Twist::None).unwrap();
                i.accounts[slot].pubkey = to_pda(&p, &s.vaults[v2], &s.tos[t2]);
                let o = s.w.send(3, &[i]);
                assert!(matches!(o, Out::Refused(..)), "{op:?} with the record of vault {v2}, recipient {t2}: {o:?}");
            }
        }
    }
    assert_eq!(before, state(&s));
}

/// A counter at its end refuses with 7116 and never wraps to a value that was used.
#[test]
fn counters_do_not_wrap() {
    for (at, op) in [(8, Stop(0)), (8, Withdraw { v: 0, to: 0, amt: Amt::N(5) }), (16, PAY)] {
        let mut s = ready();
        let va = s.vaults[0];
        let mut a = s.w.svm.get_account(&va).unwrap();
        a.data[at..at + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        s.w.svm.set_account(va, a).unwrap();
        let v = s.m.vaults.get_mut(&va).unwrap();
        if at == 8 { v.oc = u64::MAX } else { v.ac = u64::MAX }
        assert_eq!(go(&mut s, 2, op), Out::Refused(0, 7116));
    }
}
/// At the last owner counter the stop code is the emergency brake: it should still stop.
#[test]
fn stop_code_at_the_last_owner_counter() {
    let mut s = ready();
    let va = s.vaults[0];
    let mut a = s.w.svm.get_account(&va).unwrap();
    a.data[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
    s.w.svm.set_account(va, a).unwrap();
    println!("stop code with the owner counter at its end: {:?}", go(&mut s, 2, Code { v: 0, code: 1 }));
}

/// Public keys that are not in the one right encoding are refused.
#[test]
fn bad_public_keys() {
    let mut s = Sim::new(&so(), 0);
    let good = s.w.fkeys[0].pk.clone();
    let mut bad = vec![];
    for h in [0x00u8, 0x0a, 0x19, 0x29, 0x39] { let mut k = good.clone(); k[0] = h; bad.push(k) }
    // a 14-bit coefficient of 12289 (the modulus) or more, first and last place
    for c in [12289u32, 16383] {
        let mut k = good.clone(); k[1] = (c >> 6) as u8; k[2] = (k[2] & 3) | ((c & 63) << 2) as u8; bad.push(k);
        let mut k = good.clone(); k[896] = (c & 255) as u8; k[895] = (k[895] & 0xc0) | (c >> 8) as u8; bad.push(k);
    }
    for k in bad {
        let at = key_pda(&s.w.program, &sha(&[&k]));
        let i = ix(&s.w.program, 0, &[&k], vec![sw(s.w.wallets[0].pubkey()), w(at), r(SYSTEM)]);
        assert_eq!(s.w.send(0, &[i]), Out::Refused(0, 7109), "header {} first {} {}", k[0], k[1], k[2]);
    }
}

/// B1. A holder of the leaked key cannot touch the other vault or any owner action, whatever he sends.
#[test]
fn leaked_key_cannot_block_owner_or_talking_agent() {
    let mut s = ready();
    let owner_msg = s.build(2, &Withdraw { v: 0, to: 0, amt: Amt::N(1000) }, &Twist::None).unwrap();
    let talk = s.build(2, &Pay { v: 1, to: 0, amt: Amt::Max(0), by: 2 }, &Twist::None).unwrap();
    for k in 0..40 {
        let _ = go(&mut s, 3, Pay { v: 0, to: k % 2, amt: Amt::N(100), by: 1 });
        s.m.vaults.get_mut(&s.vaults[0]).unwrap().ac = u64at(&s.w.data(&s.vaults[0]), 16);
        let _ = go(&mut s, 3, Request { v: 0, to: 4, amt: Amt::N(1), last: MAX_AHEAD, id: 100 + k as u64, by: 1 });
    }
    assert_eq!(s.w.send(2, &[talk]), Out::Ok);
    assert_eq!(s.w.send(2, &[owner_msg]), Out::Ok);
}

/// Measures what one holder of the leaked key does to the other visitors of the same vault.
#[test]
fn measure_blocking_between_visitors() {
    // 1. the whole day's allowance at once
    let mut s = ready();
    for a in [(0, 1000), (0, 1000), (1, 1000)] { sync(&mut s, Pay { v: 0, to: a.0, amt: Amt::N(a.1), by: 1 }) }
    let t0 = s.w.time();
    let mut waited = 0;
    loop {
        let i = s.build(2, &Pay { v: 0, to: 0, amt: Amt::N(10), by: 1 }, &Twist::None).unwrap();
        match s.w.send(2, &[i]) { Out::Ok => break, Out::Refused(_, 7125) => {} o => panic!("{o:?}") }
        waited += 60;
        s.w.set_time(t0 + waited); s.m.now = t0 + waited;
    }
    println!("after 3 payments that use up the day, the next visitor waits {waited} s ({:.2} h)", waited as f64 / 3600.0);
    // 2. the smallest payment just before each visitor's
    let mut s = ready();
    let mut spoiled = 0;
    loop {
        let visitor = s.build(2, &Pay { v: 0, to: 0, amt: Amt::N(500), by: 1 }, &Twist::None).unwrap();
        let k = s.w.wallets[2].pubkey();
        s.m.bal.insert(k, s.w.bal(&k));
        s.step(1, &Step::Tx(3, vec![(Pay { v: 0, to: spoiled % 2, amt: Amt::Min(0), by: 1 }, Twist::None)])).unwrap();
        match s.w.send(2, &[visitor]) { Out::Refused(_, 7101) => spoiled += 1, Out::Refused(_, 7125 | 7126) => break, o => panic!("{o:?}") }
    }
    println!("payments of the minimum (10) spoil {spoiled} visitors in a row, under a cap of 3000 a day");
}
#[test]
fn every_planted_mistake_has_its_own_number() {
    assert!(BUGS.iter().enumerate().all(|(i, b)| b.0 as usize == i + 1));
}
