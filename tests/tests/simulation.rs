//! Random actions against the built program and against a small model that was written from INTERFACE.md alone. After every step both must agree.
//! SEEDS=50 STEPS=5000 FIRST_SEED=0 cargo test --test simulation -- --nocapture. A failure names its seed and step: SEEDS=1 FIRST_SEED=<seed>.
//! The model keeps a plain list of payments. It knows nothing of the program's 25 amounts, except in `left_from_account`, which is the page's formula.
use pq_guard_tests::*;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{atomic::{AtomicU64, Ordering}, Mutex};
use Kind::*;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 { self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15); let mut z = self.0; z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9); z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb); z ^ (z >> 31) }
    fn below(&mut self, n: usize) -> usize { (self.next() % n as u64) as usize }
    fn percent(&mut self, p: usize) -> bool { self.below(100) < p }
    fn pick<T: Clone>(&mut self, of: &[T]) -> T { of[self.below(of.len())].clone() }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Kind { AddKey, Create, SetRules, SetRecipient, Withdraw, Close, Stop, StopCode, Resume, Pay, Request, Approve, Clear, Deposit, Dust }

/// One instruction as the model sees it. A replay is the same action again, judged against the state of that moment.
#[derive(Clone, Debug)]
struct Act { kind: Kind, v: usize, by: usize, signed_by: usize, counter: u64, until: i64, to: Address, n: u64, status: u8, code: [u8; 32], rules: Rules, ask: Ask2, twist: Option<String> }
#[derive(Clone, Debug)]
struct Ask2 { to: Address, amount: u64, until: i64, id: u64 }
impl Ask2 { fn real(&self) -> Ask { Ask { to: self.to, amount: self.amount, until: self.until, reason: [5; 32], id: self.id } } }

impl Act {
    fn short(&self) -> String {
        let Act { v, by, signed_by, counter, until, to, n, status, rules: r, ask, twist, .. } = self;
        format!("vault {v}, key {by} signed by {signed_by}, counter {counter}, until {until}, to {to}, n {n}, status {status}, {ask:?}, twist {twist:?}, rules {} {} {} {} end {} listed {} running {}", r.min, r.max, r.day, r.recipient_day, r.end, r.listed_only, r.running)
    }
}

struct Payment { at: i64, to: Address, amount: u64, approved: bool }
struct Vault { at: Address, origin: [u8; 32], counter: u64, agent_counter: u64, rules: Rules, latest: i64, payments: Vec<Payment>, status: HashMap<Address, u8>, code: [u8; 32] }
struct Filed { v: usize, at: Address, ask: Ask2, exists: bool, paid: bool, filings: u32, approvals: u32 }

const OWNER: usize = 0; // keys 1 and 2 are agents, 3 is a stranger's. All four are on chain.
const ANY: u32 = 0; // refused, for whatever reason

struct World { e: Env, r: Rng, keys: Vec<Key>, hash: Vec<[u8; 32]>, t: i64, vaults: Vec<Vault>, people: Vec<Address>, odd: Address, filed: Vec<Filed>, bal: HashMap<Address, u64>, made: HashSet<Address>, /// Accepted before, or signed ahead of time for the next counter. With the step in which it was signed.
    old: Vec<(Act, Instruction, u64)>, steps: u64, /// The step of each vault's last stop.
    stopped: [u64; 2], fresh: u64, seed: u64, no_rules: Rules }

impl World {
    fn new(seed: u64) -> Self {
        let mut e = Env::new();
        let keys: Vec<Key> = (0..4).map(|_| Key::new()).collect();
        let hash: Vec<_> = keys.iter().map(Key::hash).collect();
        for k in &keys { e.ok(e.add_key(&k.public)); }
        let no_rules = Rules { agent: Z, stop_hash: Z, min: 0, max: 0, day: 0, recipient_day: 0, end: 0, listed_only: 0, running: 0 };
        let mut w = World { r: Rng(seed.wrapping_mul(0x1234_5678_9abc_def1)), hash, t: T0, vaults: vec![], people: vec![], odd: Address::default(), filed: vec![], bal: HashMap::new(), made: HashSet::new(), old: vec![], steps: 0, stopped: [0; 2], fresh: 0, seed, no_rules: no_rules.clone(), keys, e };
        for i in 0..2 {
            let at = w.e.bare(&w.keys[OWNER], i, SOL);
            let origin = w.e.record(&at).origin;
            w.vaults.push(Vault { at, origin, counter: 0, agent_counter: 0, rules: no_rules.clone(), latest: 0, payments: vec![], status: HashMap::new(), code: Z });
            w.bal.insert(at, w.e.rent(VAULT_LEN) + SOL); w.made.insert(at);
        }
        // Three ordinary wallets with money, one that is still empty, one that belongs to another program, and the two vaults themselves.
        for i in 0..5 { let a = w.wallet(); if i != 3 { w.e.put(a, if i == 4 { [9; 32].into() } else { Address::default() }, SOL, vec![], false); w.bal.insert(a, SOL); } w.people.push(a); }
        w.odd = w.people[4]; let both = [w.vaults[0].at, w.vaults[1].at]; w.people.extend(both);
        w.bal.insert(w.e.payer.pubkey(), w.e.balance(&w.e.payer.pubkey()));
        w
    }
    fn wallet(&mut self) -> Address { self.fresh += 1; Keypair::new_from_array(sha(&[&self.seed.to_le_bytes(), &self.fresh.to_le_bytes()])).pubkey() }
    fn has(&self, a: &Address) -> u64 { *self.bal.get(a).unwrap_or(&0) }
    fn free(&self, v: usize) -> u64 { self.has(&self.vaults[v].at) - self.e.rent(VAULT_LEN) }
    fn move_sol(&mut self, from: Address, to: Address, n: u64) { *self.bal.get_mut(&from).unwrap() -= n; *self.bal.entry(to).or_default() += n; }
    /// Would an account without SOL stay below the rent minimum?
    fn is_empty(&self, to: &Address, n: u64) -> bool { self.has(to) == 0 && n < self.e.rent(0) }
    /// A new account: the payer adds what is missing for the rent.
    fn make(&mut self, at: Address, len: usize) { let n = self.e.rent(len).saturating_sub(self.has(&at)); let p = self.e.payer.pubkey(); self.move_sol(p, at, n); self.made.insert(at); }
    fn now(&self, v: usize) -> i64 { self.t.max(self.vaults[v].latest) }
    /// The documented rule: a payment counts while its clock hour is at most 24 hours before the current one.
    fn spent(&self, v: usize, to: Option<&Address>) -> u128 {
        let hour = self.now(v).div_euclid(HOUR);
        self.vaults[v].payments.iter().rev().take_while(|p| p.at.div_euclid(HOUR) >= hour - 24).filter(|p| !p.approved && to.is_none_or(|a| *a == p.to)).map(|p| p.amount as u128).sum()
    }
    fn left(&self, v: usize, to: &Address) -> (u64, u64, u64) {
        let r = &self.vaults[v].rules; let l = |limit: u64, spent: u128| (limit as u128).saturating_sub(spent) as u64;
        let (a, b) = (l(r.day, self.spent(v, None)), l(r.recipient_day, self.spent(v, Some(to))));
        (a, b, r.max.min(a).min(b).min(self.free(v)))
    }

    /// The codes with which the program may refuse. Empty: it has to accept. One code: exactly that one.
    fn judge(&self, a: &Act) -> Vec<u32> {
        if a.twist.is_some() { return vec![ANY]; }
        let s = &self.vaults[a.v]; let mut no = vec![];
        let mut if_ = |bad: bool, code: u32| if bad { no.push(code) };
        let date = |until: i64| if until < self.t { 7102 } else if until > self.t + 172_800 { 7103 } else { 0 };
        let owner_acts = matches!(a.kind, SetRules | SetRecipient | Withdraw | Close | Stop | Resume | Approve);
        if owner_acts {
            if_(a.by != OWNER, 7106); if_(a.signed_by != a.by, 7100); if_(a.counter != s.counter, 7101);
            let d = date(if a.kind == Approve { a.ask.until } else { a.until }); if_(d > 0, d);
        }
        // What the vault holds, for a payment of `n` to `to`.
        let empty = |to: &Address, n: u64| self.is_empty(to, n);
        // Not an ordinary wallet: the vaults, and an account of another program. `pay` still pays them if they are listed, except the vault itself.
        let odd = |to: &Address| *to == self.odd || self.vaults.iter().any(|s| s.at == *to);
        match a.kind {
            AddKey => { if_(a.status == 2, 7109); if_(self.made.contains(&a.to) || a.status == 1, 7108); }
            Create => { if_(a.status == 1, 7114); if_(a.status == 2, 7106); if_(self.made.contains(&a.to), 7108); }
            SetRules => {
                let r = &a.rules;
                if_(r.min > r.max || r.listed_only > 1 || r.running > 1 || r.agent == self.hash[OWNER] || (r.agent == Z && r.running == 1), 7117);
                if_(r.agent != Z && !self.hash.contains(&r.agent), 7106);
            }
            SetRecipient => if_(a.status > 2, 7117),
            Withdraw => { if_(a.n == 0, 7111); if_(a.n > self.free(a.v), 7110); if_(odd(&a.to), 7112); if_(a.n > 0 && empty(&a.to, a.n), 7113); }
            Close => if_(odd(&a.to), 7112),
            Stop => if_(s.rules.running == 0, 7119),
            StopCode => { if_(s.rules.stop_hash == Z || stop_hash(&self.e.program, &s.at, &s.origin, &a.code) != s.rules.stop_hash, 7120); }
            Resume => if_(s.rules.agent == Z, 7117),
            Pay => {
                // In the documented order, so only the first counts. INTERFACE.md does not place 7112, 7113 and 7116: those three lines follow the program.
                let r = &s.rules; let status = *s.status.get(&a.to).unwrap_or(&0); let d = date(a.until); let n = a.n as u128;
                let (day, same) = (self.spent(a.v, None) + n, self.spent(a.v, Some(&a.to)) + n);
                if_(r.running == 0, 7118); if_(self.hash[a.by] != r.agent, 7106); if_(a.signed_by != a.by, 7100); if_(d > 0, d);
                if_(self.now(a.v) > r.end, 7121); if_(a.n == 0, 7111); if_(status == 2 || (status == 0 && r.listed_only == 1), 7122);
                if_(status != 1 && odd(&a.to), 7112); // nobody listed it, and it is no ordinary wallet
                if_(a.n < r.min, 7123); if_(a.n > r.max, 7124);
                if_(day > r.day as u128, 7125); if_(same > r.recipient_day as u128, 7126);
                if_(a.counter != s.agent_counter, 7101); if_(a.to == s.at, 7112); if_(a.n > self.free(a.v), 7110); if_(empty(&a.to, a.n), 7113);
                no.truncate(1);
            }
            Request => {
                if_(s.rules.running == 0, 7118); if_(self.hash[a.by] != s.rules.agent, 7106); if_(a.signed_by != a.by, 7100); let d = date(a.ask.until); if_(d > 0, d);
                if_(a.ask.amount == 0, 7111); if_(self.find(a).is_some_and(|f| f.exists), 7108);
            }
            Approve => {
                let f = self.find(a).filter(|f| f.exists); let (to, n) = (&a.ask.to, a.ask.amount);
                if_(f.is_none(), 7107); if_(f.is_some_and(|f| f.paid), 7127); if_(s.rules.running == 0, 7118);
                if_(n > self.free(a.v), 7110); if_(odd(to), 7112); if_(empty(to, n), 7113);
            }
            Clear => { let f = self.find(a).filter(|f| f.exists); if_(f.is_none(), 7107); if_(self.t <= a.ask.until, 7128); if_(a.status == 1, 7129); }
            Deposit => { if_(a.n == 0, 7111); if_(a.n > SOL * 1_000_000, 1); } // 1 is the system program's: the payer does not have it
            Dust => {}
        }
        no
    }
    fn find(&self, a: &Act) -> Option<&Filed> { self.filed.iter().find(|f| f.v == a.v && f.ask.id == a.ask.id) }

    fn apply(&mut self, a: &Act) {
        let (v, payer) = (a.v, self.e.payer.pubkey()); let at = self.vaults[v].at; let now = self.now(v);
        if matches!(a.kind, SetRules | SetRecipient | Withdraw | Close | Stop | Resume | Approve) { self.vaults[v].counter += 1; }
        if matches!(a.kind, Stop | StopCode) { self.vaults[v].counter += SKIP; self.stopped[v] = self.steps; }
        match a.kind {
            AddKey => self.make(a.to, KEY_LEN),
            Create => self.make(a.to, VAULT_LEN),
            SetRules => self.vaults[v].rules = a.rules.clone(),
            SetRecipient => { let t = tally_of(&self.e.program, &at, &a.to); if !self.made.contains(&t) { self.make(t, RECIPIENT_LEN); } self.vaults[v].status.insert(a.to, a.status); }
            Withdraw => self.move_sol(at, a.to, a.n),
            Close => { let n = self.free(v); if !self.is_empty(&a.to, n) { self.move_sol(at, a.to, n); } // dust that an empty wallet could not take stays
                self.vaults[v].rules = self.no_rules.clone(); }
            Stop => self.vaults[v].rules.running = 0,
            StopCode => { self.vaults[v].rules.running = 0; self.vaults[v].rules.stop_hash = Z; }
            Resume => { self.vaults[v].rules.running = 1; self.vaults[v].rules.stop_hash = a.code; }
            Pay => {
                let t = tally_of(&self.e.program, &at, &a.to); if !self.made.contains(&t) { self.make(t, RECIPIENT_LEN); }
                self.move_sol(at, a.to, a.n);
                let s = &mut self.vaults[v]; s.agent_counter += 1; s.latest = now; s.payments.push(Payment { at: now, to: a.to, amount: a.n, approved: false });
                self.promise(v);
            }
            Request => {
                let r = request_of(&self.e.program, &at, &a.ask.real().body()); self.make(r, REQUEST_LEN);
                match self.filed.iter_mut().find(|f| f.at == r) { Some(f) => { f.exists = true; f.paid = false; f.filings += 1; } None => self.filed.push(Filed { v, at: r, ask: a.ask.clone(), exists: true, paid: false, filings: 1, approvals: 0 }) }
            }
            Approve => {
                self.move_sol(at, a.ask.to, a.ask.amount);
                // `latest` stays: only `pay` moves it.
                self.vaults[v].payments.push(Payment { at: now, to: a.ask.to, amount: a.ask.amount, approved: true });
                let f = self.filed.iter_mut().find(|f| f.v == v && f.ask.id == a.ask.id).unwrap(); f.paid = true; f.approvals += 1;
                assert!(f.approvals <= f.filings, "a request was paid twice");
            }
            Clear => { let f = self.filed.iter_mut().find(|f| f.v == v && f.ask.id == a.ask.id).unwrap(); f.exists = false; let r = f.at; let n = self.has(&r); self.move_sol(r, payer, n); }
            Deposit => self.move_sol(payer, at, a.n),
            Dust => self.move_sol(payer, a.to, a.n),
        }
    }
    /// The owner's promise, from the list alone. Every stretch of 86,400 seconds has a last payment, and was looked at when that one was made. The limit
    /// in force then is at most the largest one during the stretch, so this is a little stricter than the promise.
    fn promise(&self, v: usize) {
        let s = &self.vaults[v]; let last = s.payments.last().unwrap(); let (mut all, mut same) = (0u128, 0u128);
        for p in s.payments.iter().filter(|p| !p.approved && last.at - p.at <= DAY) { all += p.amount as u128; if p.to == last.to { same += p.amount as u128; } }
        assert!(all <= s.rules.day as u128, "PROMISE BROKEN: {all} left vault {v} in one day, the limit is {}", s.rules.day);
        assert!(same <= s.rules.recipient_day as u128, "PROMISE BROKEN: {same} to one recipient in one day, the limit is {}", s.rules.recipient_day);
    }

    /// "What is left today", as INTERFACE.md tells the page to compute it.
    fn left_from_account(&self, window: &[u8], limit: u64, now: i64) -> u64 {
        let (newest, hour) = (u64_at(window, 0) as i64, now.div_euclid(HOUR));
        let spent: u128 = (0..25i64).map(|p| (p, newest - (newest - p).rem_euclid(25))).filter(|(_, h)| *h >= hour - 24).map(|(p, _)| u64_at(window, 8 + 8 * p as usize) as u128).sum();
        (limit as u128).saturating_sub(spent) as u64
    }
    fn compare(&self) {
        for (i, s) in self.vaults.iter().enumerate() {
            let real = self.e.record(&s.at);
            assert_eq!(real, Record { counter: s.counter, agent_counter: s.agent_counter, owner: self.hash[OWNER], origin: s.origin, rules: s.rules.clone(), latest: s.latest }, "vault {i} (left: program, right: model)");
            let d = self.e.data(&s.at); assert!(d[194..200] == [0; 6] && d[416..420] == (i as u32).to_le_bytes() && d[420..] == [0; 12], "vault {i}: fixed fields");
            let now = self.t.max(real.latest); let day = self.left_from_account(&d[208..416], real.rules.day, now);
            for to in &self.people {
                let t = tally_of_cached(&self.e.program, &s.at, to); let td = self.e.data(&t);
                assert_eq!(!td.is_empty(), self.made.contains(&t), "recipient account of {to} in vault {i}");
                let rec = if td.is_empty() { real.rules.recipient_day } else {
                    assert!(td.len() == RECIPIENT_LEN && &td[..8] == b"PQGTO__1" && td[8] == *s.status.get(to).unwrap_or(&0) && td[9..16] == [0; 7] && td[16..48] == *s.at.as_ref() && td[48..80] == *to.as_ref(), "recipient account of {to}");
                    self.left_from_account(&td[80..288], real.rules.recipient_day, now)
                };
                let can = real.rules.max.min(day).min(rec).min(self.e.balance(&s.at) - self.e.rent(VAULT_LEN));
                assert_eq!((day, rec, can), self.left(i, to), "left today in vault {i} for {to} (left: account, right: model)");
                assert_eq!(self.e.balance(&t), self.has(&t), "balance of a recipient account");
            }
        }
        for f in &self.filed {
            let d = self.e.data(&f.at); assert_eq!(!d.is_empty(), f.exists, "request {} is there", f.ask.id);
            if f.exists { assert!(d.len() == REQUEST_LEN && &d[..8] == b"PQGREQ_1" && d[8] == f.paid as u8 && d[9..16] == [0; 7] && d[16..48] == *self.vaults[f.v].at.as_ref() && d[48..80] == *self.e.payer.pubkey().as_ref() && d[80..168] == f.ask.real().body()[..] && d[168..] == [0; 8], "request {}", f.ask.id); }
            assert_eq!(self.e.balance(&f.at), self.has(&f.at), "balance of request {}", f.ask.id);
        }
        for a in self.people.iter().chain([&self.e.payer.pubkey()]) { assert_eq!(self.e.balance(a), self.has(a), "balance of {a}"); }
    }

    fn amount(&mut self, v: usize, to: &Address) -> u64 {
        let r = self.vaults[v].rules.clone(); let (day, rec, can) = self.left(v, to);
        let near = [r.min, r.max, day, rec, self.free(v), can, self.e.rent(0)];
        if self.r.percent(45) { return r.min + self.r.next() % (can.saturating_sub(r.min) + 1); }
        if self.r.percent(6) { return self.r.pick(&[0, 1, u64::MAX, u64::MAX - 1]); }
        self.r.pick(&near).saturating_add(1).saturating_sub(self.r.below(3) as u64)
    }
    fn new_rules(&mut self, v: usize) -> Rules {
        let r = &mut self.r; let agent = if r.percent(85) { self.hash[1 + v] } else { r.pick(&[self.hash[2 - v], self.hash[OWNER], Z, [3; 32]]) };
        let code = sha(&[&r.next().to_le_bytes()]); let s = &mut self.vaults[v]; if r.percent(80) { s.code = code; }
        let max = r.pick(&[MILLI, 5 * MILLI, 10 * MILLI, 10 * MILLI, 40 * MILLI]); let mut m = |of: &[u64]| r.pick(of) * MILLI;
        let (day, recipient_day) = (m(&[20, 35, 50, 50, 200]), m(&[7, 15, 30, 50, 500])); let huge = r.percent(4);
        Rules { agent, stop_hash: if r.percent(90) { stop_hash(&self.e.program, &s.at, &s.origin, &s.code) } else { Z }, min: r.pick(&[0, 1, MILLI / 2, MILLI, MILLI, 6 * MILLI]), max: if huge { u64::MAX } else { max }, day: if huge { u64::MAX } else { day }, recipient_day: if huge { u64::MAX } else { recipient_day },
            end: self.t + r.pick(&[-1, 0, HOUR, DAY, 7 * DAY, 30 * DAY, 90 * DAY, 90 * DAY]), listed_only: if r.percent(2) { 2 } else { r.percent(35) as u8 }, running: if r.percent(2) { 2 } else { r.percent(90) as u8 } }
    }
    fn choose(&mut self) -> Act {
        let v = self.r.below(2); let s = &self.vaults[v]; let (running, agent, code) = (s.rules.running == 1 && self.now(v) <= s.rules.end, s.rules.agent, s.code); let mine = self.hash.iter().position(|h| *h == agent).unwrap_or(1);
        // A vault that is stopped, out of date or empty is brought back soon, but not at once.
        let kind = if !running && self.r.percent(45) { self.r.pick(&[SetRules, SetRules, Resume]) } else if self.free(v) < 20 * MILLI && self.r.percent(25) { Deposit } else {
            let all = [(AddKey, 1), (Create, 1), (SetRules, 4), (SetRecipient, 5), (Withdraw, 4), (Close, 1), (Stop, 1), (StopCode, 3), (Resume, 2), (Pay, 65), (Request, 7), (Approve, 8), (Clear, 7), (Deposit, 3), (Dust, 3)];
            let mut n = self.r.below(all.iter().map(|x| x.1).sum()); all.iter().find(|x| { let hit = n < x.1; n = n.wrapping_sub(x.1); hit }).unwrap().0
        };
        let agents = matches!(kind, Pay | Request); let right = if agents { mine } else { OWNER }; let other = (right + 1 + self.r.below(3)) % 4;
        let (by, signed_by) = match self.r.below(100) { 0..=3 => (other, other), 4..=7 => (right, other), _ => (right, right) };
        let base = if kind == Pay { self.vaults[v].agent_counter } else { self.vaults[v].counter };
        let counter = if self.r.percent(93) { base } else { self.r.pick(&[base.wrapping_add(1), base.wrapping_add(1), base.wrapping_add(2), base.wrapping_sub(1), base.wrapping_add(SKIP), base / 2, u64::MAX]) };
        let ahead = if self.r.percent(88) { self.r.below(172_801) as i64 } else { self.r.pick(&[-1, 0, 172_800, 172_801, 10 * DAY, -DAY]) };
        if self.r.percent(8) { let i = 3; if self.has(&self.people[i]) > 0 { self.people[i] = self.wallet(); } }
        let to = if self.r.percent(4) { self.vaults[v].at } else { let i = self.r.pick(&[0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 3, 3, 3, 4, 5, 6]); self.people[i] };
        let mut a = Act { kind, v, by, signed_by, counter, until: self.t + ahead, to, n: 0, status: 0, code: Z, rules: self.no_rules.clone(), ask: Ask2 { to, amount: 0, until: self.t + ahead, id: 0 }, twist: None };
        match kind {
            AddKey => a.status = self.r.below(3) as u8,
            Create => { a.status = self.r.pick(&[0, 0, 1, 2]); a.n = self.r.below(400) as u64; if self.r.percent(20) { a.n = v as u64; } a.to = vault_of(&self.e.program, &if a.status == 2 { [3; 32] } else { self.hash[OWNER] }, a.n as u32); }
            SetRules => a.rules = self.new_rules(v),
            SetRecipient => a.status = self.r.pick(&[1, 1, 1, 1, 0, 0, 2, 3]),
            Withdraw | Deposit => { a.n = self.amount(v, &to); if kind == Deposit { a.n = self.r.pick(&[0, 1, 30 * MILLI, 200 * MILLI, SOL, u64::MAX / 2]); } }
            Pay => a.n = self.amount(v, &to),
            StopCode => a.code = if self.r.percent(35) { code } else { self.r.pick(&[Z, self.vaults[1 - v].code, self.vaults[v].rules.stop_hash, [1; 32]]) },
            Resume => { let c = sha(&[&self.r.next().to_le_bytes()]); self.vaults[v].code = c; a.code = if self.r.percent(90) { stop_hash(&self.e.program, &self.vaults[v].at, &self.vaults[v].origin, &c) } else { Z }; }
            Request | Approve | Clear => {
                let own: Vec<_> = self.filed.iter().filter(|f| f.v == v).map(|f| (f.ask.clone(), f.exists, self.t > f.ask.until)).collect(); let old_one = kind != Request || self.r.percent(12);
                let ready: Vec<_> = own.iter().filter(|(_, there, late)| *there && *late == (kind == Clear)).cloned().collect(); let from = if !ready.is_empty() && self.r.percent(75) { &ready } else { &own };
                self.fresh += 1; a.ask.id = self.fresh; a.ask.amount = if self.r.percent(70) { (1 + self.r.below(100) as u64) * MILLI } else { self.amount(v, &to) };
                if old_one && !from.is_empty() { a.ask = self.r.pick(from).0; }
                a.status = self.r.percent(12) as u8;
            }
            Dust => {
                let p = self.e.program; a.to = match self.r.below(4) { 0 => self.vaults[v].at, 1 => tally_of(&p, &self.vaults[v].at, &to), 2 if !self.filed.is_empty() => { let i = self.r.below(self.filed.len()); self.filed[i].at } _ => to };
                a.n = if self.has(&a.to) == 0 { self.e.rent(0) } else { 1 + self.r.below(5000) as u64 };
            }
            Close | Stop => {}
        }
        a
    }
    fn build(&mut self, a: &mut Act) -> Instruction {
        let (v, e) = (self.vaults[a.v].at, &self.e); let ask = a.ask.real().body();
        let (action, body) = match a.kind {
            AddKey => { let mut k = match a.status { 1 => self.keys[self.r.below(4)].public.clone(), _ => Key::new().public }; if a.status == 2 { k[1..].fill(0xff); } a.to = key_of(&e.program, &sha(&[&k])); return e.add_key(&k); }
            Create => { let mut ix = e.create(&if a.status == 2 { [3; 32] } else { self.hash[OWNER] }, a.n as u32); if a.status == 1 { ix.data[5] ^= 1; } return ix; }
            StopCode => return e.stop_code(&v, &a.code), Deposit => return e.deposit(&v, a.n), Dust => return e.transfer(&e.payer.pubkey(), &a.to, a.n),
            Clear => return e.clear(&request_of(&e.program, &v, &ask), &if a.status == 1 { self.people[0] } else { e.payer.pubkey() }),
            SetRules => (SET_RULES, a.rules.bytes()), SetRecipient => (SET_RECIPIENT, [a.to.as_ref(), &[a.status]].concat()), Withdraw => (WITHDRAW, [a.to.as_ref(), &a.n.to_le_bytes()].concat()),
            Close => (CLOSE, a.to.as_ref().to_vec()), Stop => (STOP, vec![]), Resume => (RESUME, a.code.to_vec()), Pay => (PAY, [a.to.as_ref(), &a.n.to_le_bytes(), &sha(&[&a.n.to_le_bytes()])].concat()),
            Request => (REQUEST, ask), Approve => (APPROVE, [request_of(&e.program, &v, &ask).as_ref(), &ask[..]].concat()),
        };
        let mut m = e.msg(&v, &self.keys[a.by], action, &body);
        (m.counter, m.until) = match a.kind { Request => (0, a.ask.until), Approve => (a.counter, a.ask.until), _ => (a.counter, a.until) };
        e.carry(&v, &self.hash[a.by], &m, &self.keys[a.signed_by].sign(&m.digest()))
    }
    /// One account exchanged, one account made read-only, or one bit of the data turned. Nothing of that may ever work.
    fn twist(&mut self, a: &mut Act, ix: &mut Instruction) {
        let payer = self.e.payer.pubkey(); let places: Vec<usize> = (0..ix.accounts.len()).filter(|i| ix.accounts[*i].pubkey != payer).collect(); let i = self.r.pick(&places);
        a.twist = Some(match self.r.below(3) {
            0 if !matches!(a.kind, Deposit | AddKey) => { let bit = self.r.below(ix.data.len() * 8); ix.data[bit / 8] ^= 1 << (bit % 8); format!("bit {bit}") }
            1 if ix.accounts[i].is_writable && ix.accounts.iter().filter(|m| m.pubkey == ix.accounts[i].pubkey).count() == 1 => { ix.accounts[i].is_writable = false; format!("account {i} read-only") }
            _ => {
                let mut pool = vec![Address::default(), self.people[0], self.people[2], key_of(&self.e.program, &self.hash[OWNER]), key_of(&self.e.program, &self.hash[3])];
                for s in &self.vaults { pool.push(tally_of(&self.e.program, &s.at, &self.people[0])); if !matches!(a.kind, Deposit | StopCode) { pool.push(s.at); } }
                if a.kind != Clear { pool.extend(self.filed.iter().map(|f| f.at)); }
                pool.retain(|p| *p != ix.accounts[i].pubkey); ix.accounts[i].pubkey = self.r.pick(&pool); format!("account {i} is now {}", ix.accounts[i].pubkey)
            }
        });
    }
    /// The clock: mostly seconds and hour borders, sometimes days, now and then backwards.
    fn tick(&mut self) {
        let t = self.t; let border = (t.div_euclid(HOUR) + 1) * HOUR; let r = &mut self.r;
        self.t = match r.below(20) { 0..=6 => t + r.below(120) as i64, 7..=9 => border + r.below(3) as i64 - 1, 10..=13 => t + r.below(8 * HOUR as usize) as i64, 14 | 15 => border + r.pick(&[22, 23, 24]) * HOUR + r.below(3) as i64 - 1, 16 => t + DAY - 1 + r.below(3) as i64, 17 => t + r.below(4) as i64 * DAY,
            18 => t - r.below(2 * HOUR as usize) as i64, _ => t - r.below(3 * DAY as usize) as i64 };
        self.e.at(self.t);
    }
    fn step(&mut self, seen: &mut Seen) -> String {
        if self.r.percent(22) { self.tick(); }
        self.steps += 1; let mut born = self.steps;
        let (mut a, mut ix, mut name) = if self.r.percent(6) && !self.old.is_empty() { let last = if self.r.percent(60) { 4 } else { 300 }; let (a, ix, at) = self.r.pick(&self.old[self.old.len().saturating_sub(last)..]); born = at; let n = format!("{:?} replayed", a.kind); (a, ix, n) } else { let mut a = self.choose(); let ix = self.build(&mut a); let n = format!("{:?}", a.kind); (a, ix, n) };
        if a.kind != Dust && self.r.percent(5) { self.twist(&mut a, &mut ix); name = format!("{:?} twisted", a.kind); }
        let want = self.judge(&a); let got = self.e.send_big(&[ix.clone()]);
        let code = got.as_ref().err().map(|e| e.split("Custom(").nth(1).map_or(ANY, |s| s.split(')').next().unwrap().parse::<u32>().unwrap()));
        let what = format!("clock {}, {name} {}\n  model: {}, program: {got:?}", self.t, a.short(), if want.is_empty() { "accept".into() } else { format!("refuse with {want:?}") });
        let agree = match code { None => want.is_empty(), Some(c) => want == [ANY] || want.contains(&c) };
        assert!(agree, "{what}\n{}", self.e.logs.join("\n"));
        *self.bal.get_mut(&self.e.payer.pubkey()).unwrap() -= 5000; // the fee, also for a refused one
        let owner_signed = matches!(a.kind, SetRules | SetRecipient | Withdraw | Close | Stop | Resume | Approve);
        // Whatever the model says: nothing that the owner signed before a stop works after it. (Signatures made 2^32 ahead are not kept: no tool makes one.)
        assert!(!want.is_empty() || !owner_signed || born > self.stopped[a.v], "A STOP WAS UNDONE by an earlier signature: {what}");
        if want.is_empty() { self.apply(&a); }
        let ahead = want == [7101] && a.twist.is_none() && owner_signed && a.counter < self.vaults[a.v].counter + SKIP / 2;
        if (want.is_empty() && a.kind != Dust) || ahead { self.old.push((a, ix, born)); if self.old.len() > 300 { self.old.remove(0); } }
        *seen.entry(name).or_default().entry(code).or_default() += 1;
        if self.filed.len() > 24 { if let Some(i) = self.filed.iter().position(|f| !f.exists) { self.filed.remove(i); } }
        what
    }
}
type Seen = BTreeMap<String, BTreeMap<Option<u32>, u64>>;
/// Addresses are derived by trial and take longer than everything else here.
fn tally_of_cached(p: &Address, v: &Address, to: &Address) -> Address {
    thread_local!(static KNOWN: std::cell::RefCell<HashMap<(Address, Address), Address>> = Default::default());
    KNOWN.with(|k| *k.borrow_mut().entry((*v, *to)).or_insert_with(|| tally_of(p, v, to)))
}

#[test]
fn simulation() {
    let env = |name: &str, or: u64| std::env::var(name).map_or(or, |s| s.parse().unwrap());
    let (seeds, steps, first) = (env("SEEDS", 10), env("STEPS", 4000), env("FIRST_SEED", 0));
    let (next, seen, failed) = (AtomicU64::new(first), Mutex::new(Seen::new()), Mutex::new(vec![]));
    std::thread::scope(|s| for _ in 0..env("THREADS", 3) { s.spawn(|| loop {
        let seed = next.fetch_add(1, Ordering::Relaxed); if seed >= first + seeds { break; }
        let (mut w, mut mine, mut last) = (World::new(seed), Seen::new(), String::new());
        for step in 0..steps {
            if catch_unwind(AssertUnwindSafe(|| { last = w.step(&mut mine); w.compare(); })).is_err() { println!("FAILED: seed {seed}, step {step}. Last finished action: {last}"); failed.lock().unwrap().push((seed, step)); break; }
        }
        let mut all = seen.lock().unwrap(); for (k, m) in mine { for (c, n) in m { *all.entry(k.clone()).or_default().entry(c).or_default() += n; } }
    }); });
    let seen = seen.into_inner().unwrap(); let mut codes = HashSet::new();
    println!("{:<24}{:>9}{:>9}  refused with (0: an error of Solana's)", "action", "accepted", "refused");
    for (name, m) in &seen {
        let no: Vec<_> = m.iter().filter_map(|(c, n)| c.map(|c| (c, *n))).collect(); codes.extend(no.iter().map(|x| x.0));
        println!("{name:<24}{:>9}{:>9}  {}", m.get(&None).unwrap_or(&0), no.iter().map(|x| x.1).sum::<u64>(), no.iter().map(|(c, n)| format!("{c}:{n}")).collect::<Vec<_>>().join(" "));
    }
    println!("{} steps. Codes never seen: {:?}", seen.values().flat_map(|m| m.values()).sum::<u64>(), (7100..=7129).filter(|c| !codes.contains(c)).collect::<Vec<_>>());
    let failed = failed.into_inner().unwrap(); assert!(failed.is_empty(), "(seed, step): {failed:?}");
}
