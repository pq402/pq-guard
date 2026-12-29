//! Attacks, written separately from the program, with every published key in hand. `holds_*`: the attack fails. `known_*`: it works as described, and
//! INTERFACE.md or README.md says what to do about it. Needs tests/proxy/build.sh first.
use pq_guard_tests::*;
use std::fmt::Write;

const PROXY: [u8; 32] = [66; 32];
fn ask(e: &Env, to: Address, amount: u64) -> Ask { Ask { to, amount, until: e.now() + 1000, reason: [5; 32], id: 1 } }
/// Wraps instructions into one call of the attacker's own program.
fn via(e: &mut Env, ixs: &[Instruction]) -> Instruction {
    let so = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/proxy/out/proxy.so")).unwrap();
    e.svm.add_program(PROXY, &so).unwrap();
    let mut metas: Vec<AccountMeta> = vec![AccountMeta::new_readonly(e.program, false)];
    let mut data = vec![];
    for ix in ixs {
        data.push(ix.accounts.len() as u8);
        for a in &ix.accounts {
            let i = match metas.iter().position(|m| m.pubkey == a.pubkey) { Some(i) => i, None => { metas.push(a.clone()); metas.len() - 1 } };
            metas[i].is_writable |= a.is_writable; metas[i].is_signer |= a.is_signer;
            data.push(i as u8);
        }
        data.extend((ix.data.len() as u16).to_le_bytes()); data.extend(&ix.data);
    }
    Instruction { program_id: PROXY.into(), accounts: metas, data }
}
fn pay_at(e: &Env, v: &Address, k: &Key, to: &Address, n: u64, counter: u64) -> Instruction {
    let mut m = e.msg(v, k, PAY, &[to.as_ref(), &n.to_le_bytes(), &Z].concat()); m.counter = counter; e.signed(v, k, &m)
}

#[test]
fn holds_many_pays_in_one_transaction_and_through_cpi() {
    let Cast { mut e, agent, v, shop, .. } = cast();
    let c = e.record(&v).agent_counter;
    let six: Vec<_> = (0..6).map(|i| pay_at(&e, &v, &agent, &shop, 10 * MILLI, c + i)).collect();
    let before = e.balance(&v);
    let x = via(&mut e, &six); assert!(e.send_big(&[x]).unwrap_err().contains("7125"));
    assert!(e.send_big(&six).unwrap_err().contains("7125"));
    assert_eq!(e.balance(&v), before);
    // Same instruction twice inside one call.
    let x = via(&mut e, &[six[0].clone(), six[0].clone()]); assert!(e.send_big(&[x]).unwrap_err().contains("7101"));
    // Control: five through CPI work and use up the day.
    let x = via(&mut e, &six[..5]); e.send_big(&[x]).unwrap();
    assert_eq!(e.balance(&v), before - 50 * MILLI);
    e.no(e.pay(&v, &agent, &shop, MILLI), 7125);
}

/// Every account of the program and every wallet, as recipient (properly signed for) and as tally, in all combinations, with and without a list.
#[test]
fn holds_account_confusion_with_valid_signatures() {
    for listed_only in [0u8, 1] {
        let Cast { mut e, owner, agent, v, shop, rules, .. } = cast();
        e.ok(e.set_rules(&v, &owner, &Rules { listed_only, ..rules.clone() }));
        let thief = wallet(); e.fund(thief, SOL);
        let a = ask(&e, thief, MILLI); e.ok(e.ask(&v, &agent, &a));
        let tk = Key::new(); e.ok(e.add_key(&tk.public)); let tv = e.bare(&tk, 0, SOL); e.ok(e.set_recipient(&tv, &tk, &thief, 1));
        let p = e.program; let payer = e.payer.pubkey();
        let all = [v, tv, shop, thief, payer, p, Address::default(), key_of(&p, &owner.hash()), key_of(&p, &agent.hash()), tally_of(&p, &v, &shop), tally_of(&p, &v, &thief), tally_of(&p, &tv, &thief), request_of(&p, &v, &a.body()), "SysvarC1ock11111111111111111111111111111111".parse().unwrap()];
        let (mut landed, mut refused) = (vec![], 0);
        for to in all { for tally in all {
            let mut ix = e.pay(&v, &agent, &to, MILLI); ix.accounts[4].pubkey = tally;
            let saved = e.svm.clone(); let before = e.balance(&v);
            for cpi in [false, true] {
                let x = if cpi { via(&mut e, &[ix.clone()]) } else { ix.clone() };
                match e.send_big(&[x]) {
                    Ok(_) => { assert_eq!(before - e.balance(&v), MILLI); assert_eq!(tally, tally_of(&p, &v, &to)); landed.push(all.iter().position(|x| *x == to).unwrap()); }
                    Err(_) => { assert_eq!(e.balance(&v), before); refused += 1; }
                }
                e.svm = saved.clone();
            }
        } }
        println!("listed_only {listed_only}: landed for recipients {landed:?}, refused {refused}");
        assert_eq!(landed, if listed_only == 1 { vec![2, 2] } else { vec![2, 2, 3, 3] });
    }
}

/// Owner's instructions with every account swapped for every other, through CPI: nothing but the signed thing happens.
#[test]
fn holds_owner_instructions_with_other_accounts() {
    let Cast { mut e, owner, agent, v, shop, rules, .. } = cast();
    let thief = wallet(); e.fund(thief, SOL); let out = wallet(); e.fund(out, SOL);
    let a = ask(&e, out, 200 * MILLI); e.ok(e.ask(&v, &agent, &a));
    let b = Ask { id: 2, to: thief, ..a.clone() }; e.ok(e.ask(&v, &agent, &b));
    let p = e.program;
    let all = [v, shop, thief, out, p, Address::default(), key_of(&p, &owner.hash()), key_of(&p, &agent.hash()), tally_of(&p, &v, &shop), request_of(&p, &v, &a.body()), request_of(&p, &v, &b.body())];
    for good in [e.withdraw(&v, &owner, &out, SOL / 2), e.approve(&v, &owner, &a), e.close(&v, &owner, &out), e.set_rules(&v, &owner, &rules), e.set_recipient(&v, &owner, &shop, 2), e.stop(&v, &owner), e.resume(&v, &owner, &Z)] {
        let saved = e.svm.clone(); e.ok(good.clone()); e.svm = saved.clone(); // control
        let n = good.accounts.len();
        for i in 0..n { for k in all { if k != good.accounts[i].pubkey && good.accounts[i].pubkey != e.payer.pubkey() {
            let mut ix = good.clone(); ix.accounts[i].pubkey = k;
            let r = e.send_big(&[ix]);
            assert!(r.is_err(), "tag {} place {i}: accepted", good.data[0]);
            e.svm = saved.clone();
        } } }
    }
}

/// Random payments, a clock that also goes back, approvals in between. No 24 hours of chain time hold more than the limit. Writes every state for the
/// comparison with limits() in client/guard.mjs, together with what the program really allows.
#[test]
fn holds_any_24_hours_and_dump_for_limits() {
    let mut out = String::new(); let mut x: u64 = 0x9e3779b97f4a7c15;
    let mut rnd = |n: u64| { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x % n };
    let (mut paid_n, mut states) = (0, 0);
    for round in 0..6 {
        let Cast { mut e, owner, agent, v, shop, mut rules, .. } = cast();
        e.ok(e.deposit(&v, if round == 5 { MILLI } else { 100 * SOL })); 
        if round == 5 { e.ok(e.withdraw(&v, &owner, &shop, SOL - 30 * MILLI)); }
        rules.end = T0 + 40 * DAY; rules.recipient_day = if round % 2 == 0 { 50 * MILLI } else { 30 * MILLI };
        rules.listed_only = (round < 3) as u8; e.ok(e.set_rules(&v, &owner, &rules));
        let mut t = T0; let mut log: Vec<(i64, u64)> = vec![]; let mut latest = 0;
        for _ in 0..130 {
            t += match rnd(8) { 0..=2 => rnd(600) as i64, 3 => rnd(30 * 3600) as i64, 4 => -(rnd(4000) as i64), 5 => (3600 - t % 3600) + (rnd(3) as i64) - 1, 6 => 86_399 - (rnd(2) as i64), _ => rnd(4 * 3600) as i64 };
            t = t.max(T0); e.at(t);
            let tally = tally_of(&e.program, &v, &shop);
            // What the program allows now, found by search over real transactions.
            let saved = e.svm.clone();
            let ok = |e: &mut Env, n: u64| { let r = e.send(&[e.pay(&v, &agent, &shop, n)]).is_ok(); e.svm = saved.clone(); r };
            let mut top = 0; let mut hi = rules.max + 1;
            if ok(&mut e, rules.min) { let mut lo = rules.min; while hi - lo > 1 { let m = (lo + hi) / 2; if ok(&mut e, m) { lo = m } else { hi = m } } top = lo; }
            let hex = |d: Vec<u8>| d.iter().fold(String::new(), |mut s, b| { write!(s, "{b:02x}").unwrap(); s });
            writeln!(out, "{{\"vault\":\"{}\",\"tally\":\"{}\",\"clock\":{t},\"balance\":{},\"rent\":{},\"top\":{top}}}", hex(e.data(&v)), hex(e.data(&tally)), e.balance(&v), e.rent(VAULT_LEN)).unwrap();
            states += 1;
            if top > 0 && rnd(3) > 0 { let n = rules.min + rnd(top - rules.min + 1); e.ok(e.pay(&v, &agent, &shop, n)); latest = t.max(latest); log.push((t, n)); paid_n += 1; }
        }
        log.sort();
        for i in 0..log.len() { let s: u64 = log.iter().filter(|p| p.0 >= log[i].0 && p.0 < log[i].0 + DAY).map(|p| p.1).sum(); assert!(s <= 50 * MILLI.min(rules.recipient_day), "{s} in 24 hours"); assert!(s <= rules.recipient_day); }
    }
    println!("{paid_n} payments, {states} states");
    std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/../states.jsonl"), out).unwrap();
}

/// KNOWN: a service that sponsors `pay` for a vault the visitor names pays 0.0029 SOL rent per payment, not 0.000005.
#[test]
fn known_visitor_vault_makes_the_fee_wallet_pay_rent() {
    let Cast { mut e, agent, rules, shop, v, .. } = cast();
    let thief = Key::new(); let tv = e.bare(&thief, 0, SOL);
    e.ok(e.set_rules(&tv, &thief, &Rules { listed_only: 0, min: 1, stop_hash: Z, ..rules }));
    let fee = e.payer.pubkey();
    let b = e.balance(&fee); e.ok(e.pay(&v, &agent, &shop, MILLI)); println!("our vault: {} lamports", b - e.balance(&fee));
    for _ in 0..3 {
        let to = wallet(); let b = e.balance(&fee);
        e.ok(e.pay(&tv, &agent, &to, MILLI)); let cost = b - e.balance(&fee);
        println!("visitor's vault: {cost} lamports"); assert_eq!(cost, 5000 + e.rent(RECIPIENT_LEN)); assert!(cost > 200 * 5000);
    }
}

/// Fixed: one lamport sent to an empty vault stopped the owner's close to a new wallet.
#[test]
fn holds_dust_does_not_block_close() {
    let Cast { mut e, owner, v, .. } = cast();
    let (old, new) = (wallet(), wallet()); e.ok(e.withdraw(&v, &owner, &old, SOL));
    let saved = e.svm.clone(); e.ok(e.close(&v, &owner, &new)); e.svm = saved; // works without the dust
    let close = e.close(&v, &owner, &new); let p = e.payer.pubkey();
    e.ok(e.transfer(&p, &v, 1)); e.ok(close);
    assert_eq!((e.balance(&new), e.balance(&v), e.record(&v).rules.agent), (0, e.rent(VAULT_LEN) + 1, Z));
    e.ok(e.close(&v, &owner, &old)); assert_eq!(e.balance(&v), e.rent(VAULT_LEN)); // an existing wallet gets the dust
    let mut ix = e.close(&v, &owner, &old); ix.accounts[2].is_writable = false; e.no(ix, 7115);
}

/// KNOWN: an exact withdrawal of everything is held up by any payment of the leaked key.
#[test]
fn known_pay_blocks_exact_withdraw() {
    let Cast { mut e, owner, agent, v, shop, .. } = cast(); let out = wallet();
    let all = e.withdraw(&v, &owner, &out, SOL);
    e.ok(e.pay(&v, &agent, &shop, MILLI)); e.no(all, 7110);
    e.ok(e.close(&v, &owner, &out)); assert_eq!(e.balance(&out), SOL - MILLI);
}

/// Fixed: a stop code sent to a vault that the owner had stopped already was public but still armed.
#[test]
fn holds_stop_code_shown_while_stopped_is_used_up() {
    let Cast { mut e, owner, agent, v, shop, code, rules } = cast();
    e.ok(e.stop(&v, &owner)); e.ok(e.stop_code(&v, &code)); // now on chain for everyone
    assert_eq!(e.record(&v).rules.stop_hash, Z); e.no(e.stop_code(&v, &code), 7120);
    e.ok(e.resume(&v, &owner, &Z)); e.no(e.stop_code(&v, &code), 7120); e.ok(e.pay(&v, &agent, &shop, MILLI));
    // KNOWN: rules with the same old hash arm the old code again. The owner's tool must make a new code each time.
    e.ok(e.set_rules(&v, &owner, &rules)); e.ok(e.stop_code(&v, &code));
}

/// KNOWN: an owner signature that failed stays good for its whole time; anyone can land it later.
#[test]
fn known_failed_owner_signature_lands_later() {
    let Cast { mut e, owner, v, .. } = cast(); let out = wallet(); e.fund(out, SOL);
    let mut m = e.msg(&v, &owner, WITHDRAW, &[out.as_ref(), &(2 * SOL).to_le_bytes()].concat()); m.until = T0 + 172_800; let w = e.signed(&v, &owner, &m);
    e.no(w.clone(), 7110); e.at(T0 + 40 * HOUR); e.ok(e.deposit(&v, 5 * SOL)); e.ok(w); assert_eq!(e.balance(&out), 3 * SOL);
}

/// KNOWN: a lying machine says "it did not work, sign again" and passes the next counter and a request that differs only in `id`.
/// Recipient, amount and time, which are what INTERFACE.md tells the device to show, are the same both times. Paid twice.
#[test]
fn known_lied_counter_and_id_pay_twice() {
    let Cast { mut e, owner, agent, v, .. } = cast(); let thief = wallet();
    let a = ask(&e, thief, 300 * MILLI); let b = Ask { id: 2, ..a.clone() };
    let first = e.approve_msg(&v, &owner, &a); let mut second = e.approve_msg(&v, &owner, &b); second.counter += 1;
    let (one, two) = (e.signed(&v, &owner, &first), e.signed(&v, &owner, &second)); // both signed before anything landed
    e.ok(e.ask(&v, &agent, &a)); e.ok(e.ask(&v, &agent, &b));
    e.ok(one); e.ok(two); assert_eq!(e.balance(&thief), 600 * MILLI);
}

/// The same for a wrong clock: a date far ahead is refused today and good later.
#[test]
fn known_signature_from_a_wrong_clock_wakes_up_later() {
    let Cast { mut e, owner, v, .. } = cast(); let out = wallet();
    let mut m = e.msg(&v, &owner, WITHDRAW, &[out.as_ref(), &(SOL / 2).to_le_bytes()].concat()); m.until = T0 + 30 * DAY; let w = e.signed(&v, &owner, &m);
    e.no(w.clone(), 7103); e.at(T0 + 29 * DAY); e.ok(w);
}

/// KNOWN (documentation): requests that can be filed and never approved, and approval of a blocked recipient.
#[test]
fn known_request_corner_cases() {
    let Cast { mut e, owner, agent, v, shop, .. } = cast();
    let derived = pda(&e.program, &[b"multisig"]); e.fund(derived, SOL);
    let a = ask(&e, derived, 100 * MILLI); e.ok(e.ask(&v, &agent, &a)); e.no(e.approve(&v, &owner, &a), 7112);
    let small = ask(&e, wallet(), 1000); e.ok(e.ask(&v, &agent, &small)); e.no(e.approve(&v, &owner, &small), 7113);
    e.ok(e.set_recipient(&v, &owner, &shop, 2)); let b = ask(&e, shop, 100 * MILLI); e.ok(e.ask(&v, &agent, &b)); e.ok(e.approve(&v, &owner, &b));
    // Untested in guard.rs: a fresh approval while stopped.
    let c = Ask { id: 3, ..b }; e.ok(e.ask(&v, &agent, &c)); e.ok(e.stop(&v, &owner)); e.no(e.approve(&v, &owner, &c), 7118);
}

/// KNOWN (documentation): what left the vault cannot be read from its balance change.
#[test]
fn known_deposit_hides_a_payment() {
    let Cast { mut e, agent, v, shop, .. } = cast(); let (bv, bs) = (e.balance(&v), e.balance(&shop));
    let both = [e.pay(&v, &agent, &shop, 10 * MILLI), e.deposit(&v, 10 * MILLI)];
    e.send(&both).unwrap(); assert_eq!((e.balance(&v), e.balance(&shop)), (bv, bs + 10 * MILLI));
}

/// A refusal over a limit does not need the key each time: one old signature gives any number of them.
#[test]
fn known_one_signature_many_refusals() {
    let Cast { mut e, agent, v, shop, .. } = cast(); let ix = e.pay(&v, &agent, &shop, SOL);
    for _ in 0..20 { e.no(ix.clone(), 7124); }
}

/// HOLDS: getting in first with setup or a request changes nothing except who paid and an error for the second.
#[test]
fn holds_squatting() {
    let mut e = Env::new(); let k = Key::new(); let thief = Keypair::new(); e.fund(thief.pubkey(), SOL);
    let as_thief = |mut ix: Instruction| { ix.accounts[0].pubkey = thief.pubkey(); ix };
    let honest = std::mem::replace(&mut e.payer, thief.insecure_clone());
    e.ok(e.add_key(&k.public)); e.ok(e.create(&k.hash(), 0)); e.payer = honest;
    e.no(e.add_key(&k.public), 7108); e.no(e.create(&k.hash(), 0), 7108); // a setup script that stops here is blocked
    let v = vault_of(&e.program, &k.hash(), 0); assert_eq!(e.record(&v).counter, 0); e.ok(e.set_recipient(&v, &k, &wallet(), 1));
    let Cast { mut e, owner, agent, v, .. } = cast(); e.fund(thief.pubkey(), SOL); let out = wallet(); let a = ask(&e, out, 100 * MILLI);
    let at = request_of(&e.program, &v, &a.body()); let p = e.payer.pubkey(); e.ok(e.transfer(&p, &at, SOL)); // dust first
    let x = as_thief(e.ask(&v, &agent, &a)); e.send_with(&[x], &[&thief]).unwrap(); e.no(e.ask(&v, &agent, &a), 7108);
    e.no(e.clear(&at, &thief.pubkey()), 7128); e.ok(e.approve(&v, &owner, &a)); assert_eq!(e.balance(&out), 100 * MILLI);
    e.at(a.until + 1); e.no(e.clear(&at, &p), 7129); e.no(e.clear(&at, &at), 7129); e.ok(e.clear(&at, &thief.pubkey()));
}

/// HOLDS: clear, dust and refile in one transaction, also through CPI, also with the clock back at the last second.
#[test]
fn holds_refile() {
    let Cast { mut e, owner, agent, v, .. } = cast(); let out = wallet(); let a = ask(&e, out, 100 * MILLI); let file = e.ask(&v, &agent, &a);
    e.ok(file.clone()); let yes = e.approve(&v, &owner, &a); e.ok(yes.clone()); let (at, p) = (request_of(&e.program, &v, &a.body()), e.payer.pubkey());
    e.at(a.until + 1); let clear = e.clear(&at, &p);
    let x = via(&mut e, &[clear.clone(), file.clone()]); assert!(e.send_big(&[x]).unwrap_err().contains("7102"));
    e.ok(clear); e.at(a.until); e.ok(file); // only a clock that goes back allows this, which Solana's does not
    e.no(yes, 7101); assert_eq!(e.balance(&out), 100 * MILLI);
}
