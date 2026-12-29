use pq_guard_tests::*;

fn ask(e: &Env, to: Address, amount: u64) -> Ask { Ask { to, amount, until: e.now() + 1000, reason: [5; 32], id: 1 } }

#[test]
fn whole_life() {
    let Cast { mut e, owner, agent, v, shop, code, rules } = cast();
    let rent = e.rent(VAULT_LEN);
    e.ok(e.pay(&v, &agent, &shop, 10 * MILLI));
    assert_eq!((e.balance(&shop), e.balance(&v)), (SOL + 10 * MILLI, rent + SOL - 10 * MILLI));
    e.ok(e.stop_code(&v, &code));
    e.no(e.pay(&v, &agent, &shop, MILLI), 7118);
    e.ok(e.resume(&v, &owner, &Z));
    e.ok(e.pay(&v, &agent, &shop, MILLI));
    let out = wallet();
    e.ok(e.withdraw(&v, &owner, &out, 100 * MILLI));
    e.ok(e.stop(&v, &owner));
    e.ok(e.close(&v, &owner, &out));
    assert_eq!((e.balance(&v), e.balance(&out)), (rent, SOL - 11 * MILLI));
    let r = e.record(&v);
    assert_eq!((r.rules.agent, r.rules.running, r.counter, r.agent_counter), (Z, 0, 6 + 2 * SKIP, 2));
    // Back to life, with money again. What was spent before still counts.
    e.ok(e.deposit(&v, SOL));
    e.no(e.pay(&v, &agent, &shop, MILLI), 7118);
    e.ok(e.set_rules(&v, &owner, &rules));
    for _ in 0..3 { e.ok(e.pay(&v, &agent, &shop, 10 * MILLI)); }
    e.no(e.pay(&v, &agent, &shop, 10 * MILLI), 7125);
    e.ok(e.pay(&v, &agent, &shop, 9 * MILLI));
}

#[test]
fn limits_of_one_payment() {
    let Cast { mut e, agent, v, shop, .. } = cast();
    let thief = wallet();
    e.no(e.pay(&v, &agent, &shop, 0), 7111);
    e.no(e.pay(&v, &agent, &shop, MILLI - 1), 7123);
    e.no(e.pay(&v, &agent, &shop, 10 * MILLI + 1), 7124);
    e.no(e.pay(&v, &agent, &shop, u64::MAX), 7124);
    e.no(e.pay(&v, &agent, &thief, MILLI), 7122);
    e.no(e.pay(&v, &agent, &v, MILLI), 7122);
    e.ok(e.pay(&v, &agent, &shop, MILLI));
    e.ok(e.pay(&v, &agent, &shop, 10 * MILLI));
}

/// The key check: in no 24 hours, wherever they start, can more than the limit leave. Tried with payments all over the clock.
#[test]
fn rolling_day() {
    let Cast { mut e, owner, agent, v, shop, mut rules, .. } = cast();
    rules.end = T0 + 100 * DAY; e.ok(e.set_rules(&v, &owner, &rules));
    for t in [T0, T0 + 1, T0 + HOUR - 1, T0 + HOUR, T0 + 5 * HOUR + 7] { e.at(t); e.ok(e.pay(&v, &agent, &shop, 10 * MILLI)); }
    e.no(e.pay(&v, &agent, &shop, MILLI), 7125);
    // Midnight, or a day after the first payment, resets nothing. It comes back when its hour is 25 hours old.
    for t in [T0 + DAY - 1, T0 + DAY, T0 + DAY + 1, T0 + 25 * HOUR - 1] { e.at(t); e.no(e.pay(&v, &agent, &shop, MILLI), 7125); }
    e.at(T0 + 25 * HOUR);
    for _ in 0..3 { e.ok(e.pay(&v, &agent, &shop, 10 * MILLI)); }
    e.no(e.pay(&v, &agent, &shop, MILLI), 7125);
    e.at(T0 + 26 * HOUR); e.ok(e.pay(&v, &agent, &shop, 10 * MILLI));
    e.no(e.pay(&v, &agent, &shop, MILLI), 7125);
    // Long silence: everything is back, once.
    e.at(T0 + 60 * DAY + 17);
    for _ in 0..5 { e.ok(e.pay(&v, &agent, &shop, 10 * MILLI)); }
    e.no(e.pay(&v, &agent, &shop, MILLI), 7125);
}

#[test]
fn clock_edges() {
    let Cast { mut e, owner, agent, v, shop, mut rules, .. } = cast();
    // The end date is inclusive.
    e.at(rules.end); e.ok(e.pay(&v, &agent, &shop, MILLI));
    e.at(rules.end + 1); e.no(e.pay(&v, &agent, &shop, MILLI), 7121);
    // A clock that goes back does not bring the agent back, and frees nothing.
    rules.end = T0 + 100 * DAY; e.ok(e.set_rules(&v, &owner, &rules));
    e.at(T0 + 20 * DAY);
    for _ in 0..5 { e.ok(e.pay(&v, &agent, &shop, 10 * MILLI)); }
    for t in [T0 + 20 * DAY - 1, T0 + 10 * DAY, T0, 0, -5] { e.at(t); e.no(e.pay(&v, &agent, &shop, MILLI), 7125); }
    rules.end = T0 + 15 * DAY; e.at(T0 + 14 * DAY); e.ok(e.set_rules(&v, &owner, &rules));
    e.no(e.pay(&v, &agent, &shop, MILLI), 7121);
    // Far future values do not overflow.
    rules.end = i64::MAX; e.ok(e.set_rules(&v, &owner, &rules));
    e.at(i64::MAX - 100); e.ok(e.pay(&v, &agent, &shop, 10 * MILLI));
    e.at(i64::MAX - 100_000); // the clock came back, the window did not
    for _ in 0..4 { e.ok(e.pay(&v, &agent, &shop, 10 * MILLI)); }
    e.no(e.pay(&v, &agent, &shop, MILLI), 7125);
}

#[test]
fn signature_dates() {
    let Cast { mut e, owner, agent, v, shop, .. } = cast();
    let pay = [shop.as_ref(), &MILLI.to_le_bytes(), &Z].concat();
    for (k, action, body) in [(&agent, PAY, pay), (&owner, WITHDRAW, [shop.as_ref(), &MILLI.to_le_bytes()].concat())] {
        let mut m = e.msg(&v, k, action, &body);
        for (until, code) in [(T0 - 1, 7102), (T0 + 172_801, 7103), (i64::MAX, 7103), (i64::MIN, 7102), (-1, 7102)] { m.until = until; e.no(e.signed(&v, k, &m), code); }
        for until in [T0, T0 + 172_800] { m.until = until; let saved = e.svm.clone(); e.ok(e.signed(&v, k, &m)); e.svm = saved; }
    }
    for (until, code) in [(T0 - 1, 7102), (T0 + 172_801, 7103)] { e.no(e.ask(&v, &agent, &Ask { until, ..ask(&e, shop, 1) }), code); }
}

#[test]
fn recipients() {
    let Cast { mut e, owner, agent, v, shop, mut rules, .. } = cast();
    let (a, b) = (wallet(), wallet());
    // Blocked by the owner, and listed again.
    e.ok(e.set_recipient(&v, &owner, &shop, 2)); e.no(e.pay(&v, &agent, &shop, MILLI), 7122);
    e.ok(e.set_recipient(&v, &owner, &shop, 0)); e.no(e.pay(&v, &agent, &shop, MILLI), 7122);
    e.ok(e.set_recipient(&v, &owner, &shop, 1)); e.ok(e.pay(&v, &agent, &shop, MILLI));
    e.no(e.set_recipient(&v, &owner, &shop, 3), 7117);
    // Without a list: anyone but the blocked, each with a daily limit, all within the vault's.
    rules.listed_only = 0; rules.recipient_day = 15 * MILLI; e.ok(e.set_rules(&v, &owner, &rules));
    e.ok(e.set_recipient(&v, &owner, &shop, 2)); e.no(e.pay(&v, &agent, &shop, MILLI), 7122);
    e.ok(e.pay(&v, &agent, &a, 10 * MILLI)); e.no(e.pay(&v, &agent, &a, 6 * MILLI), 7126); e.ok(e.pay(&v, &agent, &a, 5 * MILLI));
    e.ok(e.pay(&v, &agent, &b, 10 * MILLI));
    // Being listed, unlisted or blocked in between does not reset a recipient's day.
    e.ok(e.set_recipient(&v, &owner, &a, 1)); e.no(e.pay(&v, &agent, &a, MILLI), 7126);
    // Nobody listed them: only ordinary wallets.
    let odd = wallet(); e.put(odd, [9; 32].into(), SOL, vec![], false); e.no(e.pay(&v, &agent, &odd, MILLI), 7112);
    let with_data = wallet(); e.put(with_data, Address::default(), SOL, vec![1], false); e.no(e.pay(&v, &agent, &with_data, MILLI), 7112);
    let program = wallet(); e.put(program, Address::default(), SOL, vec![], true); e.no(e.pay(&v, &agent, &program, MILLI), 7112);
    let derived = pda(&e.program, &[b"nothing"]); e.no(e.pay(&v, &agent, &derived, MILLI), 7112);
    e.no(e.pay(&v, &agent, &v, MILLI), 7112);
    // A listed shop keeps being paid even if its wallet was handed to another program.
    let lost = wallet(); e.put(lost, [9; 32].into(), SOL, vec![], false); e.ok(e.set_recipient(&v, &owner, &lost, 1)); e.ok(e.pay(&v, &agent, &lost, MILLI));
}

#[test]
fn listing_the_vault_itself_pays_nothing() {
    let Cast { mut e, owner, agent, v, .. } = cast();
    e.ok(e.set_recipient(&v, &owner, &v, 1));
    e.no(e.pay(&v, &agent, &v, MILLI), 7112);
}

#[test]
fn amounts_and_rent() {
    let Cast { mut e, owner, agent, v, shop, mut rules, .. } = cast();
    let (rent0, out) = (e.rent(0), wallet());
    e.no(e.withdraw(&v, &owner, &out, 0), 7111);
    e.no(e.withdraw(&v, &owner, &out, rent0 - 1), 7113);
    e.no(e.withdraw(&v, &owner, &out, SOL + 1), 7110);
    e.no(e.withdraw(&v, &owner, &out, u64::MAX), 7110);
    e.no(e.withdraw(&v, &owner, &v, 1), 7112);
    e.ok(e.withdraw(&v, &owner, &out, SOL - 5 * MILLI));
    e.no(e.pay(&v, &agent, &shop, 5 * MILLI + 1), 7110);
    e.ok(e.pay(&v, &agent, &shop, 5 * MILLI));
    assert_eq!(e.balance(&v), e.rent(VAULT_LEN));
    // Limits at the top of the range do not wrap around.
    (rules.max, rules.day, rules.recipient_day) = (u64::MAX, u64::MAX, u64::MAX); e.ok(e.set_rules(&v, &owner, &rules));
    e.no(e.pay(&v, &agent, &shop, u64::MAX), 7125);
    e.no(e.pay(&v, &agent, &shop, u64::MAX - 5 * MILLI), 7110);
    // Closing a vault with nothing above the rent minimum still ends the agent.
    e.ok(e.close(&v, &owner, &out)); assert_eq!(e.record(&v).rules.agent, Z);
}

#[test]
fn counters_at_their_end() {
    let Cast { mut e, owner, agent, v, shop, code, .. } = cast();
    let (d, l) = (e.data(&v), e.balance(&v));
    let mut x = d.clone(); x[8..16].fill(0xff); e.put(v, e.program, l, x, false);
    e.no(e.stop(&v, &owner), 7116); e.no(e.stop_code(&v, &code), 7116);
    let mut x = d.clone(); x[8..16].copy_from_slice(&(u64::MAX - SKIP + 1).to_le_bytes()); e.put(v, e.program, l, x, false);
    e.no(e.stop(&v, &owner), 7116); e.no(e.stop_code(&v, &code), 7116);
    let mut x = d; x[16..24].fill(0xff); e.put(v, e.program, l, x, false);
    e.no(e.pay(&v, &agent, &shop, MILLI), 7116);
}

/// What the owner sends by hand, or approves, goes only to an ordinary wallet, even if the recipient is listed.
#[test]
fn the_owner_pays_only_wallets() {
    let Cast { mut e, owner, agent, v, .. } = cast();
    let (derived, foreign, data, program) = (pda(&e.program, &[b"nothing"]), wallet(), wallet(), wallet());
    e.fund(derived, SOL); e.put(foreign, [9; 32].into(), SOL, vec![], false); e.put(data, Address::default(), SOL, vec![1], false); e.put(program, Address::default(), SOL, vec![], true);
    for to in [derived, foreign, data, program, v] {
        e.no(e.withdraw(&v, &owner, &to, MILLI), 7112); e.no(e.close(&v, &owner, &to), 7112);
        let a = ask(&e, to, MILLI); e.ok(e.ask(&v, &agent, &a)); e.no(e.approve(&v, &owner, &a), 7112);
    }
}

#[test]
fn rules_that_make_no_sense() {
    let Cast { mut e, owner, agent, v, shop, rules, .. } = cast();
    e.no(e.set_rules(&v, &owner, &Rules { min: 2, max: 1, ..rules.clone() }), 7117);
    e.no(e.set_rules(&v, &owner, &Rules { agent: Z, ..rules.clone() }), 7117);
    e.no(e.set_rules(&v, &owner, &Rules { agent: owner.hash(), ..rules.clone() }), 7117);
    e.no(e.set_rules(&v, &owner, &Rules { agent: [3; 32], ..rules.clone() }), 7106);
    e.no(e.set_rules(&v, &owner, &Rules { listed_only: 2, ..rules.clone() }), 7117);
    e.no(e.set_rules(&v, &owner, &Rules { running: 2, ..rules.clone() }), 7117);
    // Lowering the day's limit below what is spent refuses everything. Raising it does not forget.
    for _ in 0..3 { e.ok(e.pay(&v, &agent, &shop, 10 * MILLI)); }
    e.ok(e.set_rules(&v, &owner, &Rules { day: 20 * MILLI, ..rules.clone() })); e.no(e.pay(&v, &agent, &shop, MILLI), 7125);
    e.ok(e.set_rules(&v, &owner, &Rules { day: 35 * MILLI, ..rules.clone() })); e.no(e.pay(&v, &agent, &shop, 6 * MILLI), 7125); e.ok(e.pay(&v, &agent, &shop, 5 * MILLI));
    // A new agent key gets what is left, not a new day. The old key is dead.
    let next = Key::new(); e.ok(e.add_key(&next.public));
    e.ok(e.set_rules(&v, &owner, &Rules { agent: next.hash(), ..rules.clone() }));
    e.no(e.pay(&v, &agent, &shop, MILLI), 7106);
    let good = e.pay(&v, &agent, &shop, MILLI); let mut swapped = good; swapped.accounts[2].pubkey = key_of(&e.program, &next.hash()); e.no(swapped, 7100);
    e.ok(e.pay(&v, &next, &shop, 10 * MILLI)); e.no(e.pay(&v, &next, &shop, 6 * MILLI), 7125);
    // No agent and stopped is allowed.
    e.ok(e.set_rules(&v, &owner, &Rules { agent: Z, running: 0, ..rules }));
    e.no(e.resume(&v, &owner, &Z), 7117);
}

/// Every action: a valid signature over a message that differs in any one bit is refused, and so is every other key.
#[test]
fn every_signed_bit_matters() {
    let Cast { mut e, owner, agent, v, shop, mut rules, .. } = cast();
    let a = ask(&e, shop, 200 * MILLI); e.ok(e.ask(&v, &agent, &a));
    let b = Ask { id: 2, ..a.clone() };
    rules.day += 1;
    let request = { let mut m = e.msg(&v, &agent, REQUEST, &b.body()); (m.counter, m.until) = (0, b.until); m };
    let cases: Vec<(&Key, Msg)> = vec![
        (&owner, e.msg(&v, &owner, SET_RULES, &rules.bytes())), (&owner, e.msg(&v, &owner, SET_RECIPIENT, &[shop.as_ref(), &[2]].concat())),
        (&owner, e.msg(&v, &owner, WITHDRAW, &[shop.as_ref(), &MILLI.to_le_bytes()].concat())), (&owner, e.msg(&v, &owner, CLOSE, shop.as_ref())),
        (&owner, e.msg(&v, &owner, STOP, &[])), (&owner, e.msg(&v, &owner, RESUME, &[1; 32])), (&owner, e.approve_msg(&v, &owner, &a)),
        (&agent, e.msg(&v, &agent, PAY, &[shop.as_ref(), &MILLI.to_le_bytes(), &Z].concat())), (&agent, request),
    ];
    let mut n = 0;
    for (k, m) in &cases {
        for bit in 0..233 * 8 {
            let mut b = m.bytes(); b[bit / 8] ^= 1 << (bit % 8);
            e.no(e.carry(&v, &k.hash(), m, &k.sign(&sha(&[&b]))), 7100); n += 1;
        }
        // Signed for every other action.
        for action in [1, 2, 3, 4, 5, 6, 7, 16, 17] { if action != m.action { e.no(e.carry(&v, &k.hash(), m, &k.sign(&Msg { action, ..m.clone() }.digest())), 7100); } }
        // By the other key, both as itself and in the right key's name.
        let other = if m.action >= 16 { &owner } else { &agent };
        e.no(e.carry(&v, &k.hash(), m, &other.sign(&m.digest())), 7100);
        e.no(e.carry(&v, &other.hash(), m, &other.sign(&Msg { key: other.hash(), ..m.clone() }.digest())), 7106);
        // Control: the untouched message goes through.
        let saved = e.svm.clone(); e.ok(e.signed(&v, k, m)); e.svm = saved;
    }
    println!("{n} one-bit changes refused");
}

/// Every byte of the instruction itself, and every wrong length.
#[test]
fn changed_data_and_lengths() {
    let Cast { mut e, owner, agent, v, shop, .. } = cast();
    let a = ask(&e, shop, 200 * MILLI); e.ok(e.ask(&v, &agent, &a));
    let all = [e.act(&v, &owner, RESUME, &[1; 32]), e.set_recipient(&v, &owner, &shop, 2), e.withdraw(&v, &owner, &shop, SOL / 2), e.close(&v, &owner, &shop), e.stop(&v, &owner), e.pay(&v, &agent, &shop, MILLI),
        e.approve(&v, &owner, &a), e.ask(&v, &agent, &Ask { id: 9, ..a.clone() }), e.deposit(&v, 1), e.add_key(&Key::new().public), e.create(&owner.hash(), 5), e.stop_code(&v, &[42; 32])];
    for good in &all {
        let saved = e.svm.clone(); e.ok(good.clone()); e.svm = saved;
        if ![0, 13].contains(&good.data[0]) { for i in 1..good.data.len() { let mut ix = good.clone(); ix.data[i] ^= 1 << (i % 8); assert!(e.send(&[ix]).is_err(), "tag {} byte {i}", good.data[0]); } }
        for len in [1, good.data.len() - 1] { let mut ix = good.clone(); ix.data.truncate(len); assert!(e.send(&[ix]).unwrap_err().contains("InvalidInstructionData")); }
        let mut ix = good.clone(); ix.data.push(0); assert!(e.send_big(&[ix]).unwrap_err().contains("InvalidInstructionData"));
        let mut ix = good.clone(); ix.accounts.pop(); assert!(e.send(&[ix]).unwrap_err().contains("NotEnoughAccountKeys"));
        let mut ix = good.clone(); ix.accounts.push(AccountMeta::new(shop, false)); assert!(e.send_big(&[ix]).is_err());
        // Everything that must be writable or signed.
        for i in 0..good.accounts.len() {
            if good.accounts[i].is_writable && good.accounts[i].pubkey != e.payer.pubkey() { let mut ix = good.clone(); ix.accounts[i].is_writable = false; assert!(e.send(&[ix]).is_err(), "tag {} account {i} read-only", good.data[0]); }
        }
    }
    for tag in 14..=255u8 { assert!(e.send(&[e.ix(vec![], tag, &[])]).is_err()); }
    assert!(e.send(&[Instruction { program_id: e.program, accounts: vec![], data: vec![] }]).is_err());
    for sig in [vec![0; 666], vec![0xff; 666], [vec![0x39], vec![0; 665]].concat()] { let m = e.msg(&v, &agent, PAY, &[shop.as_ref(), &MILLI.to_le_bytes(), &Z].concat()); e.no(e.carry(&v, &agent.hash(), &m, &sig), 7100); }
}

/// The payer has to sign wherever rent or a deposit can be taken from it.
#[test]
fn nobody_pays_without_signing() {
    let Cast { mut e, owner, agent, v, shop, .. } = cast();
    let victim = wallet(); e.fund(victim, SOL);
    let a = ask(&e, shop, 1);
    for mut ix in [e.add_key(&Key::new().public), e.create(&owner.hash(), 3), e.deposit(&v, 5), e.set_recipient(&v, &owner, &wallet(), 1), e.pay(&v, &agent, &shop, MILLI), e.ask(&v, &agent, &a)] {
        ix.accounts[0] = AccountMeta::new(victim, false);
        assert!(e.send(&[ix]).unwrap_err().contains("MissingRequiredSignature"));
    }
    assert_eq!(e.balance(&victim), SOL);
}

#[test]
fn replays() {
    let Cast { mut e, owner, agent, v, shop, rules, code, .. } = cast();
    let out = wallet();
    let mut old = vec![e.pay(&v, &agent, &shop, MILLI)]; e.ok(old[0].clone());
    for ix in [e.withdraw(&v, &owner, &out, MILLI)] { e.ok(ix.clone()); old.push(ix); }
    let ix = e.set_recipient(&v, &owner, &out, 1); e.ok(ix.clone()); old.push(ix);
    let ix = e.set_rules(&v, &owner, &rules); e.ok(ix.clone()); old.push(ix);
    let ix = e.stop(&v, &owner); e.ok(ix.clone()); old.push(ix);
    let ix = e.resume(&v, &owner, &rules.stop_hash); e.ok(ix.clone()); old.push(ix);
    for ix in &old { e.no(ix.clone(), 7101); }
    // Two in one transaction, which only another program could send.
    let ix = e.pay(&v, &agent, &shop, MILLI); assert!(e.send_big(&[ix.clone(), ix]).unwrap_err().contains("7101"));
    // Resume and approval signed before the stop do nothing after it.
    let a = ask(&e, shop, 100 * MILLI); e.ok(e.ask(&v, &agent, &a));
    let (early_resume, early_approval, early_rules) = (e.resume(&v, &owner, &Z), e.approve(&v, &owner, &a), e.set_rules(&v, &owner, &rules));
    e.ok(e.stop_code(&v, &code));
    for ix in [early_resume, early_approval, early_rules] { e.no(ix, 7101); }
    // Close, new rules, and still nothing old works.
    e.ok(e.close(&v, &owner, &out)); e.ok(e.deposit(&v, SOL)); e.ok(e.set_rules(&v, &owner, &rules));
    for ix in &old { e.no(ix.clone(), 7101); }
}

#[test]
fn stop_code() {
    let Cast { mut e, owner, agent, v, shop, code, rules } = cast();
    e.no(e.stop_code(&v, &[0; 32]), 7120); e.no(e.stop_code(&v, &rules.stop_hash), 7120);
    // The same code is no good for the owner's other vault.
    let v2 = e.bare(&owner, 1, SOL); let o2 = e.record(&v2).origin;
    e.ok(e.set_rules(&v2, &owner, &Rules { stop_hash: stop_hash(&e.program, &v2, &o2, &[43; 32]), ..rules.clone() })); e.no(e.stop_code(&v2, &code), 7120);
    let before = e.record(&v);
    e.ok(e.stop_code(&v, &code));
    let r = e.record(&v);
    assert_eq!((r.rules.running, r.rules.stop_hash, r.counter), (0, Z, before.counter + SKIP));
    let a = ask(&e, shop, 1);
    e.no(e.pay(&v, &agent, &shop, MILLI), 7118); e.no(e.ask(&v, &agent, &a), 7118);
    // Once: it cannot be used to hold the owner up, neither while stopped nor after.
    e.no(e.stop_code(&v, &code), 7120); e.no(e.stop(&v, &owner), 7119);
    e.ok(e.resume(&v, &owner, &Z)); e.no(e.stop_code(&v, &code), 7120); e.no(e.stop_code(&v, &Z), 7120);
    e.ok(e.pay(&v, &agent, &shop, MILLI));
    // Without an agent there is nothing to resume, and the owner can always withdraw while stopped.
    e.ok(e.stop(&v, &owner)); e.ok(e.withdraw(&v, &owner, &shop, MILLI));
}

#[test]
fn asking_for_more() {
    let Cast { mut e, owner, agent, v, shop, .. } = cast();
    let far = wallet();
    let a = ask(&e, far, 300 * MILLI);
    let before = e.svm.get_account(&v);
    e.ok(e.ask(&v, &agent, &a));
    assert_eq!(e.svm.get_account(&v), before, "a request changed the vault");
    let at = request_of(&e.program, &v, &a.body());
    e.no(e.pay(&v, &agent, &far, 300 * MILLI), 7122);
    // The agent approving itself, in its own name and in the owner's.
    let m = e.approve_msg(&v, &agent, &a); e.no(e.signed(&v, &agent, &m), 7106);
    let m = e.approve_msg(&v, &owner, &a); e.no(e.carry(&v, &owner.hash(), &m, &agent.sign(&m.digest())), 7100);
    // The owner said yes to `a`. It does not work for a request with another amount, recipient, time, reason or number.
    let yes = owner.sign(&m.digest());
    for b in [Ask { amount: a.amount + 1, ..a.clone() }, Ask { to: shop, ..a.clone() }, Ask { until: a.until + 1, ..a.clone() }, Ask { reason: [6; 32], ..a.clone() }, Ask { id: 2, ..a.clone() }] {
        e.ok(e.ask(&v, &agent, &b)); let mb = e.approve_msg(&v, &owner, &b); e.no(e.carry(&v, &owner.hash(), &mb, &yes), 7100);
    }
    let good = e.carry(&v, &owner.hash(), &m, &yes);
    // The money cannot be turned to someone else on the way.
    let mut turned = good.clone(); turned.accounts[3].pubkey = shop; e.no(turned, 7112);
    let spent = e.data(&v)[208..416].to_vec();
    e.ok(good.clone());
    assert_eq!((e.balance(&far), e.data(&at)[8]), (300 * MILLI, 1));
    assert_eq!(e.data(&v)[208..416], spent[..], "an approved request counted toward the limit");
    // Once. Not again with the same signature, nor with a second one, nor after filing it again.
    e.no(good, 7101); e.no(e.approve(&v, &owner, &a), 7127); e.no(e.ask(&v, &agent, &a), 7108);
    // The wallet that paid for the request cannot delete it early and file it again.
    let payer = e.payer.pubkey(); e.no(e.clear(&at, &payer), 7128);
    e.at(a.until); e.no(e.clear(&at, &payer), 7128);
    e.at(a.until + 1); let late = Ask { id: 2, ..a.clone() }; e.no(e.approve(&v, &owner, &late), 7102);
    e.no(e.clear(&at, &shop), 7129);
    let had = e.balance(&payer); e.ok(e.clear(&at, &payer)); assert_eq!((e.balance(&payer), e.balance(&at)), (had + e.rent(REQUEST_LEN) - 5000, 0));
    e.no(e.ask(&v, &agent, &a), 7102); e.no(e.approve(&v, &owner, &a), 7107);
    // The limits are what they were.
    e.no(e.pay(&v, &agent, &shop, 11 * MILLI), 7124); e.ok(e.pay(&v, &agent, &shop, 10 * MILLI));
    // Zero, and a request that another vault owns.
    e.no(e.ask(&v, &agent, &Ask { amount: 0, until: e.now() + 9, ..a.clone() }), 7111);
}

#[test]
fn clear_and_revive_in_one_transaction() {
    let Cast { mut e, owner, agent, v, .. } = cast();
    let a = ask(&e, wallet(), 300 * MILLI); e.ok(e.ask(&v, &agent, &a)); e.ok(e.approve(&v, &owner, &a));
    let (at, payer) = (request_of(&e.program, &v, &a.body()), e.payer.pubkey());
    e.at(a.until + 1);
    let revive = e.transfer(&payer, &at, e.rent(REQUEST_LEN));
    e.send(&[e.clear(&at, &payer), revive]).unwrap();
    assert!(e.data(&at).is_empty()); assert_eq!(e.svm.get_account(&at).unwrap().owner, Address::default());
    e.no(e.approve(&v, &owner, &a), 7107);
}

/// Accounts of the right shape in the wrong place, and look-alikes made by another program.
#[test]
fn account_substitution() {
    let Cast { mut e, owner, agent, v, shop, rules, .. } = cast();
    let thief = Key::new(); e.ok(e.add_key(&thief.public));
    let tv = e.bare(&thief, 0, SOL); let me = wallet(); e.fund(me, SOL);
    let to = e.record(&tv).origin;
    e.ok(e.set_recipient(&tv, &thief, &me, 1));
    e.ok(e.set_rules(&tv, &thief, &Rules { agent: agent.hash(), stop_hash: stop_hash(&e.program, &tv, &to, &[1; 32]), ..rules.clone() }));
    let pay = e.pay(&v, &agent, &me, MILLI);
    // The thief's own listing, for the same recipient but another vault.
    let mut ix = pay.clone(); ix.accounts[4].pubkey = tally_of(&e.program, &tv, &me); e.no(ix, 7104);
    // The shop's listing for the thief's address.
    let mut ix = pay.clone(); ix.accounts[4].pubkey = tally_of(&e.program, &v, &shop); e.no(ix, 7104);
    // Signed for the thief's vault, sent to ours, and the other way round.
    let mut ix = e.pay(&tv, &agent, &me, MILLI); ix.accounts[1].pubkey = v; e.no(ix, 7100);
    // Thief's vault in the owner's instruction.
    let mut ix = e.withdraw(&tv, &thief, &me, MILLI); ix.accounts[0].pubkey = v; e.no(ix, 7106);
    // Copies of real accounts, made generous, owned by another program.
    let mut d = e.data(&v); d[88 + 72..88 + 96].fill(0xff); let fake = wallet(); e.put(fake, [9; 32].into(), SOL, d, false);
    let mut ix = e.pay(&v, &agent, &shop, SOL / 2); ix.accounts[1].pubkey = fake; e.no(ix, 7105);
    let mut d = e.data(&tally_of(&e.program, &v, &shop)); d[48..80].copy_from_slice(me.as_ref()); let fake = wallet(); e.put(fake, [9; 32].into(), SOL, d, false);
    let mut ix = pay.clone(); ix.accounts[4].pubkey = fake; e.no(ix, 7104);
    let mut d = e.data(&key_of(&e.program, &thief.hash())); d[16..48].copy_from_slice(&owner.hash()); let fake = wallet(); e.put(fake, [9; 32].into(), SOL, d, false);
    let m = e.msg(&v, &owner, WITHDRAW, &[me.as_ref(), &MILLI.to_le_bytes()].concat()); let mut ix = e.carry(&v, &owner.hash(), &m, &thief.sign(&m.digest())); ix.accounts[1].pubkey = fake; e.no(ix, 7106);
    // Every account of this program in every other place.
    let a = ask(&e, me, MILLI); e.ok(e.ask(&v, &agent, &a));
    let kinds = [v, tv, tally_of(&e.program, &v, &shop), request_of(&e.program, &v, &a.body()), key_of(&e.program, &owner.hash()), key_of(&e.program, &agent.hash()), Address::default(), me];
    for good in [e.pay(&v, &agent, &shop, MILLI), e.withdraw(&v, &owner, &me, MILLI), e.approve(&v, &owner, &a), e.set_rules(&v, &owner, &rules), e.close(&v, &owner, &me), e.set_recipient(&v, &owner, &shop, 1), e.stop(&v, &owner)] {
        for i in 0..good.accounts.len() { for k in kinds { if k != good.accounts[i].pubkey && good.accounts[i].pubkey != e.payer.pubkey() { let mut ix = good.clone(); ix.accounts[i].pubkey = k; assert!(e.send_big(&[ix]).is_err(), "tag {} place {i}", good.data[0]); } } }
    }
    // A request of the other vault.
    let b = ask(&e, me, MILLI); e.ok(e.ask(&tv, &agent, &b));
    let mut ix = e.approve(&v, &owner, &b); ix.accounts[2].pubkey = request_of(&e.program, &tv, &b.body()); e.no(ix, 7107);
    // The system program, replaced.
    for mut ix in [e.pay(&v, &agent, &shop, MILLI), e.add_key(&Key::new().public)] { ix.accounts.last_mut().unwrap().pubkey = [9; 32].into(); assert!(e.send(&[ix]).unwrap_err().contains("IncorrectProgramId")); }
}

#[test]
fn another_program_network_or_history() {
    let Cast { mut e, owner, v, .. } = cast();
    let ix = e.withdraw(&v, &owner, &wallet(), 5 * MILLI);
    // Same program id, owner, index and counter, but another history.
    let mut f = Env::on_chain(2, PROGRAM); assert_eq!(f.bare(&owner, 0, SOL), v);
    assert_ne!(f.record(&v).origin, e.record(&v).origin);
    let d = f.record(&v).counter; let mut m = e.msg(&v, &owner, WITHDRAW, &[wallet().as_ref(), &(5 * MILLI).to_le_bytes()].concat()); m.counter = d;
    f.no(f.signed(&v, &owner, &m), 7100);
    // Another program id on the same history.
    let mut g = Env::on_chain(1, [8; 32]); let w = g.bare(&owner, 0, SOL); assert_ne!(w, v);
    m.vault = w.to_bytes(); m.origin = g.record(&w).origin; m.counter = 0; g.no(g.signed(&w, &owner, &m), 7100);
    m.program = [8; 32]; g.ok(g.signed(&w, &owner, &m));
    e.ok(ix);
}

#[test]
fn setting_up_and_dust() {
    let mut e = Env::new(); let k = Key::new(); let kh = k.hash();
    // Someone sent SOL to all the addresses first. That does not block anything.
    let v = vault_of(&e.program, &kh, 0); let shop = wallet(); let payer = e.payer.pubkey();
    for a in [key_of(&e.program, &kh), v, tally_of(&e.program, &v, &shop)] { e.ok(e.transfer(&payer, &a, SOL)); }
    e.no(e.create(&kh, 0), 7106);
    e.ok(e.add_key(&k.public)); e.no(e.add_key(&k.public), 7108);
    let mut bad = e.create(&kh, 0); bad.data[1] ^= 1; e.no(bad, 7114);
    let mut bad = e.create(&kh, 0); bad.data[65] ^= 1; e.no(bad, 7104);
    e.ok(e.create(&kh, 0)); e.no(e.create(&kh, 0), 7108);
    let r = e.record(&v); assert_eq!((r.counter, r.agent_counter, r.owner, r.rules.running, r.rules.agent), (0, 0, kh, 0, Z));
    assert_eq!(e.balance(&v), SOL);
    e.ok(e.set_recipient(&v, &k, &shop, 1)); e.no(e.deposit(&v, 0), 7111);
    let mut bad = k.public.clone(); bad[0] = 8; e.no(e.add_key(&bad), 7109);
    let mut bad = k.public.clone(); bad[1..].fill(0xff); e.no(e.add_key(&bad), 7109);
    let mut ix = e.add_key(&Key::new().public); ix.accounts[1].pubkey = wallet(); e.no(ix, 7104);
    let mut d = e.deposit(&v, 1); d.accounts[1].pubkey = key_of(&e.program, &kh); e.no(d, 7105);
}

#[test]
fn sizes_and_compute() {
    let mut seen: std::collections::BTreeMap<&str, (Vec<u64>, usize)> = Default::default();
    for _ in 0..30 {
        let Cast { mut e, owner, agent, v, shop, code, rules } = cast();
        let mut go = |e: &mut Env, name, ix: Instruction| { let r = e.send(&[ix]); r.unwrap(); let s = seen.entry(name).or_default(); s.0.push(e.cu); s.1 = s.1.max(e.size); };
        let (other, me) = (Key::new(), wallet());
        let ix = e.add_key(&other.public); go(&mut e, "add_key", ix);
        let ix = e.create(&owner.hash(), 7); go(&mut e, "create", ix);
        let ix = e.deposit(&v, SOL); go(&mut e, "deposit", ix);
        for _ in 0..4 { let ix = e.pay(&v, &agent, &shop, MILLI); go(&mut e, "pay", ix); }
        let a = ask(&e, me, 100 * MILLI); let ix = e.ask(&v, &agent, &a); go(&mut e, "request", ix);
        let ix = e.approve(&v, &owner, &a); go(&mut e, "approve", ix);
        let ix = e.stop_code(&v, &code); go(&mut e, "stop_with_code", ix);
        let ix = e.set_rules(&v, &owner, &Rules { listed_only: 0, ..rules }); go(&mut e, "set_rules", ix);
        let to = wallet(); let ix = e.pay(&v, &agent, &to, MILLI); go(&mut e, "pay, new recipient", ix);
        let ix = e.stop(&v, &owner); go(&mut e, "stop", ix);
        let ix = e.resume(&v, &owner, &Z); go(&mut e, "resume", ix);
        let ix = e.set_recipient(&v, &owner, &wallet(), 1); go(&mut e, "set_recipient, new", ix);
        let ix = e.withdraw(&v, &owner, &me, MILLI); go(&mut e, "withdraw", ix);
        let ix = e.close(&v, &owner, &me); go(&mut e, "close", ix);
        e.at(a.until + 1); let at = request_of(&e.program, &v, &a.body()); let p = e.payer.pubkey(); let ix = e.clear(&at, &p); go(&mut e, "clear_request", ix);
    }
    println!("program {} bytes", program_bytes().len());
    for (name, (mut cu, size)) in seen { cu.sort(); println!("{name:<20} CU {:>7} {:>7} {:>7} (lowest, median, highest)  {size:>5} bytes", cu[0], cu[cu.len() / 2], cu[cu.len() - 1]); assert!(cu[cu.len() - 1] < 200_000 && size <= PACKET); }
}

/// Signatures made to take the verifier as long as possible. They cost their sender compute and change nothing.
#[test]
fn slow_signatures() {
    let Cast { mut e, agent, v, shop, .. } = cast();
    let mut most = 0;
    for seed in 0..100u64 { for every in [1usize, 5] {
        let r = |i: usize| sha(&[&seed.to_le_bytes(), &(i as u64).to_le_bytes()]);
        let mut bits: Vec<u8> = vec![];
        for i in 0..512 {
            let (sign, size) = (r(i)[0] & 1, if i % every == every - 1 && i / every < 98 { 512u32 } else { 1 + r(i)[1] as u32 % 40 });
            bits.push(sign); bits.extend((0..7).rev().map(|b| (size >> b & 1) as u8)); bits.extend((0..size >> 7).map(|_| 0)); bits.push(1);
        }
        assert_eq!(bits.len(), 5000);
        let sig = [vec![0x39], r(1000).to_vec(), r(1001)[..8].to_vec(), bits.chunks(8).map(|c| c.iter().fold(0, |a, b| a << 1 | b)).collect()].concat();
        let m = e.msg(&v, &agent, PAY, &[shop.as_ref(), &MILLI.to_le_bytes(), &Z].concat());
        e.no(e.carry(&v, &agent.hash(), &m, &sig), 7100); most = most.max(e.cu);
    } }
    println!("slowest made-up signature: {most} CU"); assert!(most < 200_000);
}

/// Rules without an agent name the owner's key account a second time, and nothing else. Found by the simulation, seed 5016.
#[test]
fn no_agent_no_other_account() {
    let Cast { mut e, owner, v, .. } = cast();
    let mut r = e.record(&v).rules; r.agent = Z; r.running = 0;
    let mut ix = e.set_rules(&v, &owner, &r); let good = ix.clone();
    ix.accounts[2].pubkey = wallet(); e.no(ix, 7106); e.ok(good);
}

/// Moving to a new vault without passing through an ordinary wallet: list the new vault, raise the limits, and pay it with the agent's key.
#[test]
fn from_vault_to_vault() {
    let Cast { mut e, owner, agent, v, mut rules, .. } = cast();
    e.ok(e.create(&owner.hash(), 9)); let new = vault_of(&e.program, &owner.hash(), 9); let all = e.balance(&v) - e.rent(VAULT_LEN); let had = e.balance(&new);
    e.no(e.withdraw(&v, &owner, &new, all), 7112); e.no(e.close(&v, &owner, &new), 7112);
    (rules.max, rules.day, rules.recipient_day) = (u64::MAX, u64::MAX, u64::MAX);
    e.ok(e.set_recipient(&v, &owner, &new, 1)); e.ok(e.set_rules(&v, &owner, &rules)); e.ok(e.pay(&v, &agent, &new, all));
    assert_eq!((e.balance(&v), e.balance(&new)), (e.rent(VAULT_LEN), had + all));
}
/// Whom the owner listed stays listed through a close and new rules.
#[test]
fn lists_outlive_a_close() {
    let Cast { mut e, owner, agent, v, shop, rules, .. } = cast();
    e.ok(e.close(&v, &owner, &shop)); e.ok(e.set_rules(&v, &owner, &rules)); e.ok(e.deposit(&v, SOL)); e.ok(e.pay(&v, &agent, &shop, MILLI));
}

/// Signatures that the owner made ahead of time, for counters that a stop could have reached. Found in our own review.
#[test]
fn a_stop_wakes_no_signature_up() {
    for by_owner in [false, true] {
        let Cast { mut e, owner, v, shop, code, rules, .. } = cast();
        let now = e.record(&v).counter;
        let ahead: Vec<Instruction> = (0..4).flat_map(|n| [(RESUME, Z.to_vec()), (SET_RULES, rules.bytes()), (WITHDRAW, [shop.as_ref(), &MILLI.to_le_bytes()].concat())].map(|(action, body)| (n, action, body)))
            .map(|(n, action, body)| { let mut m = e.msg(&v, &owner, action, &body); m.counter = now + n; e.signed(&v, &owner, &m) }).collect();
        let stop = if by_owner { e.stop(&v, &owner) } else { e.stop_code(&v, &code) }; e.ok(stop);
        assert_eq!(e.record(&v).counter, now + SKIP + by_owner as u64);
        for ix in &ahead { e.no(ix.clone(), 7101); }
        e.ok(e.resume(&v, &owner, &Z)); // a new one works
        for ix in ahead { e.no(ix, 7101); }
    }
}
/// What the jump does not cover: a signature made for exactly the counter after the jump. The owner's device has to read the counter itself, and
/// not believe a number that somebody gives it. INTERFACE.md says so.
#[test]
fn a_signature_for_the_counter_after_the_jump_works_after_the_stop() {
    for by_owner in [false, true] {
        let Cast { mut e, owner, v, code, .. } = cast();
        let mut m = e.msg(&v, &owner, RESUME, &Z); m.counter += SKIP + by_owner as u64; let lied = e.signed(&v, &owner, &m);
        e.no(lied.clone(), 7101); let stop = if by_owner { e.stop(&v, &owner) } else { e.stop_code(&v, &code) }; e.ok(stop); e.ok(lied);
    }
}
/// The agent's counter does not move at a stop: what it signed before is good again after a resume, until its date. Also after close and revival.
#[test]
fn agent_signatures_outlive_a_stop() {
    let Cast { mut e, owner, agent, v, shop, code, mut rules } = cast(); let old = e.pay(&v, &agent, &shop, MILLI);
    e.ok(e.stop_code(&v, &code)); e.no(old.clone(), 7118); e.ok(e.close(&v, &owner, &shop)); e.no(old.clone(), 7118);
    e.ok(e.deposit(&v, SOL)); rules.stop_hash = Z; e.ok(e.set_rules(&v, &owner, &rules)); e.ok(old);
}
/// A copy of the account on another chain has the same origin, so what the owner signs there works here too. INTERFACE.md warns of it.
#[test]
fn a_signature_made_on_a_clone_works_here() {
    let Cast { mut e, owner, v, shop, .. } = cast(); let mut copy = Env::on_chain(2, PROGRAM);
    for a in [v, key_of(&e.program, &owner.hash())] { let x = e.svm.get_account(&a).unwrap(); copy.put(a, x.owner, x.lamports, x.data, false); }
    copy.fund(shop, SOL); let ix = copy.withdraw(&v, &owner, &shop, MILLI); copy.ok(ix.clone()); e.ok(ix);
}
/// The places of 7115, 7122 and 7104 in the order that INTERFACE.md gives for `pay`.
#[test]
fn order_of_account_checks() {
    let Cast { mut e, agent, v, shop, .. } = cast(); let good = e.pay(&v, &agent, &shop, MILLI);
    let mut ix = good.clone(); ix.accounts[4].pubkey = wallet(); ix.accounts[4].is_writable = false; e.no(ix, 7122); // no account of ours there: not listed
    let mut ix = good.clone(); ix.accounts[4].pubkey = v; e.no(ix, 7104);
    let mut ix = good.clone(); ix.accounts[4].is_writable = false; e.no(ix, 7115);
    let mut ix = e.pay(&v, &agent, &shop, 11 * MILLI); ix.accounts[3].is_writable = false; e.no(ix, 7124); // the recipient is looked at last
    let mut ix = good.clone(); ix.accounts[3].is_writable = false; e.no(ix, 7115); e.ok(good);
}
