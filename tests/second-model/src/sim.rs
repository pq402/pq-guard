//! Random steps against program and model side by side, and a reducer.
use crate::{model::*, wire::*, world::*};
use solana_address::Address;
use solana_instruction::Instruction;
use solana_signer::Signer;
use std::collections::BTreeMap;

pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }
    pub fn n(&mut self, k: usize) -> usize {
        (self.next() % k as u64) as usize
    }
    pub fn pick<T: Clone>(&mut self, x: &[T]) -> T {
        x[self.n(x.len())].clone()
    }
    pub fn one_in(&mut self, k: usize) -> bool {
        self.n(k) == 0
    }
}
/// Falcon keys: 0 owner A, 1 leaked agent, 2 talking agent, 3 owner B, 4 stranger.
/// Vaults: 0 = (A,0) leaked, 1 = (A,1) talking, 2 = (B,0) someone else's.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Amt { N(u64), Min(i64), Max(i64), Left(i64), LeftTo(i64), Bal(i64) }
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Edge { End(i64), Hour(i64), Oldest(i64), ReqLast(i64) }
#[derive(Clone, Debug, PartialEq)]
pub enum Op {
    AddKey(usize),
    Create(usize),
    Rules { v: usize, agent: usize, min: u64, max: u64, day: u64, per_to: u64, end: i64, only: u8, run: u8, code: u8 },
    Recipient { v: usize, to: usize, st: u8 },
    Withdraw { v: usize, to: usize, amt: Amt },
    Close { v: usize, to: usize },
    Stop(usize),
    Code { v: usize, code: u8 },
    Resume { v: usize, code: u8 },
    Pay { v: usize, to: usize, amt: Amt, by: usize },
    Request { v: usize, to: usize, amt: Amt, last: i64, id: u64, by: usize },
    /// Approves the nth open request of the vault
    Approve { v: usize, nth: usize },
    Clear { nth: usize, refund: Option<usize> },
    Deposit { v: usize, amt: u64 },
    /// Plain transfer by a stranger, to an address the program uses now or will use
    Gift { what: u8, v: usize, to: usize },
}
#[derive(Clone, Debug, PartialEq)]
pub enum Twist {
    None,
    // What is signed differs from what is sent
    /// Another registered key signs what is due and brings its own key account
    Impostor(usize),
    /// The money's destination is swapped after signing
    Redirect(usize),
    Key(usize), Action(u8), Genesis, Program, Vault(usize), Origin, SignerHash, SignedCounter(i64), SignedUntil(i64), SignedAmount(i64), SignedTo(usize),
    // Signed and sent alike, but not what is due
    Counter(i64), Until(i64),
    // The instruction is changed after signing
    Flip(usize), Cut, Extend, Account(usize, usize), DropAccount, ExtraAccount, ReadOnly(usize), NoSigner(usize),
}
#[derive(Clone, Debug, PartialEq)]
pub enum Step {
    Warp(i64),
    To(usize, Edge),
    Tx(usize, Vec<(Op, Twist)>),
    /// The instructions of an earlier step again, byte for byte, by any fee payer
    Again(usize, u32),
}
pub type Steps = Vec<(u32, Step)>;

pub struct Sim {
    pub w: World,
    pub m: Model,
    pub tos: Vec<Address>,
    pub vaults: Vec<Address>,
    history: BTreeMap<u32, Vec<Instruction>>,
    /// For each signature: how often its vault had been stopped when it was made
    made: BTreeMap<Vec<u8>, u32>,
    stops: BTreeMap<Address, u32>,
    real_pays: Vec<(usize, i64, u64)>,
    pub stat: BTreeMap<String, u64>,
    pub trace: bool,
}
/// An address with (true) or without (false) a possible Ed25519 key
pub fn curve(name: &[u8], on: bool) -> Address {
    (0u8..).map(|i| Address::new_from_array(sha(&[name, &[i]]))).find(|a| a.is_on_curve() == on).unwrap()
}
const RENTS: [usize; 6] = [0, 176, 288, 432, 5168, 1];
impl Sim {
    pub fn new(so: &[u8], bug: u32) -> Sim {
        let mut w = World::new(so, 5, 4);
        let p = w.program;
        let vaults = vec![vault_pda(&p, &w.fkeys[0].hash, 0), vault_pda(&p, &w.fkeys[0].hash, 1), vault_pda(&p, &w.fkeys[3].hash, 0)];
        let tos = vec![
            curve(b"shop 0", true), curve(b"shop 1", true), curve(b"never funded", true),
            w.wallets[0].pubkey(), w.wallets[3].pubkey(), vaults[0], vaults[1], SYSTEM, p, key_pda(&p, &w.fkeys[0].hash), curve(b"off the curve", false),
        ];
        for i in [0, 1, 10] { w.fund(tos[i], 10_000_000) }
        let mut m = Model::new(p, w.time());
        m.bug = bug;
        for n in RENTS { m.rent.insert(n, w.rent(n)); }
        for a in tos.iter().chain(&vaults) { m.bal.insert(*a, w.bal(a)); }
        for k in &w.wallets { m.bal.insert(k.pubkey(), w.bal(&k.pubkey())); }
        Sim { w, m, tos, vaults, history: Default::default(), real_pays: vec![], made: Default::default(), stops: Default::default(), stat: Default::default(), trace: false }
    }
    fn owner_key(v: usize) -> usize { if v == 2 { 3 } else { 0 } }
    fn amount(&self, v: usize, to: usize, a: Amt) -> u64 {
        let va = self.vaults[v];
        let Some(x) = self.m.vaults.get(&va) else { return if let Amt::N(n) = a { n } else { 100 } };
        let (b, d) = match a {
            Amt::N(n) => return n,
            Amt::Min(d) => (x.rules.min, d),
            Amt::Max(d) => (x.rules.max, d),
            Amt::Left(d) => (self.m.left(&va, None), d),
            Amt::LeftTo(d) => (self.m.left(&va, Some(self.tos[to])), d),
            Amt::Bal(d) => (self.m.b(&va).saturating_sub(self.m.rent[&432]), d),
        };
        b.saturating_add_signed(d)
    }
    fn by_age(&self) -> Vec<(&Address, &MReq)> { let mut v: Vec<_> = self.m.reqs.iter().collect(); v.sort_by_key(|x| x.1.no); v }
    fn code(c: u8) -> [u8; 32] { sha(&[b"code", &[c]]) }

    /// Builds one instruction the way an honest client would, then twists it.
    pub fn build(&mut self, payer: usize, op: &Op, tw: &Twist) -> Option<Instruction> {
        let p = self.w.program;
        let pay = self.w.wallets[payer].pubkey();
        let v = match *op {
            Op::Create(v) | Op::Stop(v) | Op::Rules { v, .. } | Op::Recipient { v, .. } | Op::Withdraw { v, .. } | Op::Close { v, .. } | Op::Code { v, .. } | Op::Resume { v, .. }
            | Op::Pay { v, .. } | Op::Request { v, .. } | Op::Approve { v, .. } | Op::Deposit { v, .. } | Op::Gift { v, .. } => v,
            Op::AddKey(_) | Op::Clear { .. } => 0,
        };
        let va = self.vaults[v];
        let ok = Self::owner_key(v);
        let mv = self.m.vaults.get(&va).cloned();
        let (origin, oc, ac) = mv.as_ref().map(|x| (x.origin, x.oc, x.ac)).unwrap_or_default();
        let kp = |s: &Sim, i: usize| key_pda(&p, &s.w.fkeys[i].hash);
        let now = self.m.now;
        let mut until = now + 60;
        if let Twist::Until(d) = tw { until = now + d }
        let bump = |c: u64| if let Twist::Counter(d) = tw { c.wrapping_add_signed(*d) } else { c };
        // (tag, fields before the counter, action, body, accounts, key)
        let (tag, head, action, body, acc, key): (u8, Vec<u8>, u8, Vec<u8>, Vec<_>, usize) = match op.clone() {
            Op::AddKey(k) => (0, self.w.fkeys[k].pk.clone(), 0, vec![], vec![sw(pay), w(kp(self, k)), r(SYSTEM)], 0),
            Op::Create(_) => {
                let idx: u32 = if v == 1 { 1 } else { 0 };
                (1, [&genesis()[..], &self.w.fkeys[ok].hash, &idx.to_le_bytes()].concat(), 0, vec![], vec![sw(pay), w(va), r(kp(self, ok)), r(SYSTEM)], 0)
            }
            Op::Rules { agent, min, max, day, per_to, end, only, run, code, .. } => {
                let ah = if agent == 9 { [0; 32] } else { self.w.fkeys[agent].hash };
                let stop = if code == 0 { [0; 32] } else { stop_hash(&p, &va, &origin, &Self::code(code)) };
                let b = Rules { agent: ah, stop, min, max, day, per_to, end: now.saturating_add(end), only_listed: only, running: run }.bytes().to_vec();
                (2, b.clone(), A_RULES, b, vec![w(va), r(kp(self, ok)), r(kp(self, if agent == 9 { ok } else { agent }))], ok)
            }
            Op::Recipient { to, st, .. } => {
                let b = [self.tos[to].as_ref(), &[st]].concat();
                (3, b.clone(), A_RECIPIENT, b, vec![sw(pay), w(va), r(kp(self, ok)), w(to_pda(&p, &va, &self.tos[to])), r(SYSTEM)], ok)
            }
            Op::Withdraw { to, amt, .. } => {
                let n = self.amount(v, to, amt).to_le_bytes();
                (4, n.to_vec(), A_WITHDRAW, [self.tos[to].as_ref(), &n].concat(), vec![w(va), r(kp(self, ok)), w(self.tos[to])], ok)
            }
            Op::Close { to, .. } => (5, vec![], A_CLOSE, self.tos[to].to_bytes().to_vec(), vec![w(va), r(kp(self, ok)), w(self.tos[to])], ok),
            Op::Stop(_) => (6, vec![], A_STOP, vec![], vec![w(va), r(kp(self, ok))], ok),
            Op::Code { code, .. } => (7, Self::code(code).to_vec(), 0, vec![], vec![w(va)], 0),
            Op::Resume { code, .. } => {
                let h = if code == 0 { [0; 32] } else { stop_hash(&p, &va, &origin, &Self::code(code)) }.to_vec();
                (8, h.clone(), A_RESUME, h, vec![w(va), r(kp(self, ok))], ok)
            }
            Op::Pay { to, amt, by, .. } => {
                let n = self.amount(v, to, amt).to_le_bytes();
                let t = self.tos[to];
                (9, [&n[..], &[0; 32]].concat(), A_PAY, [t.as_ref(), &n, &[0; 32]].concat(), vec![sw(pay), w(va), r(kp(self, by)), w(t), w(to_pda(&p, &va, &t)), r(SYSTEM)], by)
            }
            Op::Request { to, amt, last, id, by, .. } => {
                until = now + last;
                let b = request_body(&self.tos[to], self.amount(v, to, amt), until, &[0; 32], id);
                (10, b.clone(), A_REQUEST, b.clone(), vec![sw(pay), r(va), r(kp(self, by)), w(request_pda(&p, &va, &b)), r(SYSTEM)], by)
            }
            Op::Approve { nth, .. } => {
                let (ra, q) = self.by_age().into_iter().filter(|x| x.1.vault == va || nth == 7).nth(nth % 4).map(|x| (*x.0, x.1.clone()))?;
                until = u64at(&q.body, 40) as i64;
                (11, vec![], A_APPROVE, [ra.as_ref(), &q.body].concat(), vec![w(va), r(kp(self, ok)), w(ra), w(Address::new_from_array(q.body[..32].try_into().unwrap()))], ok)
            }
            Op::Clear { nth, refund } => {
                let (ra, q) = self.by_age().into_iter().nth(nth)?;
                (12, vec![], 0, vec![], vec![w(*ra), w(refund.map(|i| self.w.wallets[i].pubkey()).unwrap_or(q.payer))], 0)
            }
            Op::Deposit { amt, .. } => (13, amt.to_le_bytes().to_vec(), 0, vec![], vec![sw(pay), w(va), r(SYSTEM)], 0),
            Op::Gift { what, to, .. } => {
                let a = match what { 0 => va, 1 => to_pda(&p, &va, &self.tos[to]), 2 => kp(self, to % 5), _ => request_pda(&p, &va, &request_body(&self.tos[to], 5000, now + 100, &[0; 32], 1)) };
                let mut d = vec![2, 0, 0, 0];
                d.extend_from_slice(&self.m.rent[&0].to_le_bytes());
                return Some(Instruction { program_id: SYSTEM, accounts: vec![sw(pay), w(a)], data: d });
            }
        };
        let counter = bump(match tag { 9 => ac, 10 => 0, _ => oc });
        let mut data: Vec<Vec<u8>> = vec![head];
        if action != 0 {
            if tag != 10 { data.push(counter.to_le_bytes().to_vec()) }
            if !matches!(tag, 10 | 11) { data.push(until.to_le_bytes().to_vec()) }
            let mut m = Msg { action, genesis: genesis(), program: p, vault: va, origin, signer: self.w.fkeys[key].hash, counter, until, body };
            let mut k = key;
            match *tw {
                Twist::Key(x) | Twist::Impostor(x) => k = x,
                Twist::Action(x) => m.action = x,
                Twist::Genesis => m.genesis[0] ^= 1,
                Twist::Program => m.program = Address::new_from_array([3; 32]),
                Twist::Vault(x) => { m.vault = self.vaults[x]; if let Some(o) = self.m.vaults.get(&m.vault) { m.origin = o.origin } }
                Twist::Origin => m.origin[0] ^= 1,
                Twist::SignerHash => { k = 1; m.signer = self.w.fkeys[1].hash }
                Twist::SignedCounter(d) => m.counter = m.counter.wrapping_add_signed(d),
                Twist::SignedUntil(d) => m.until += d,
                Twist::SignedAmount(d) if matches!(tag, 4 | 9 | 10) => { let n = u64at(&m.body, 32).wrapping_add_signed(d); m.body[32..40].copy_from_slice(&n.to_le_bytes()) }
                Twist::SignedTo(t) if matches!(tag, 3 | 4 | 5 | 9 | 10) => m.body[..32].copy_from_slice(self.tos[t].as_ref()),
                _ => {}
            }
            let sig = self.w.sign(k, m.digest());
            self.made.insert(sig.clone(), *self.stops.get(&m.vault).unwrap_or(&0));
            data.push(sig);
        }
        let parts: Vec<&[u8]> = data.iter().map(|x| &x[..]).collect();
        let mut i = ix(&p, tag, &parts, acc);
        let na = i.accounts.len();
        match *tw {
            Twist::Flip(b) => { let n = i.data.len(); if n > 1 { let at = 1 + (b / 8) % (n - 1); i.data[at] ^= 1 << (b % 8) } }
            Twist::Impostor(k) if action != 0 => { let n = match tag { 2 | 4..=8 | 11 => 1, _ => 2 }; i.accounts[n].pubkey = kp(self, k) }
            Twist::Redirect(t) if matches!(tag, 4 | 5 | 9 | 11) => i.accounts[if matches!(tag, 4 | 5) { 2 } else { 3 }].pubkey = self.tos[t],
            Twist::Cut => { i.data.pop(); }
            Twist::Extend => i.data.push(0),
            Twist::Account(n, t) => { let pool = [self.vaults[0], self.vaults[1], self.vaults[2], kp(self, 0), kp(self, 1), kp(self, 4), self.tos[0], self.tos[1], pay, SYSTEM]; i.accounts[n % na].pubkey = pool[t % pool.len()] }
            Twist::DropAccount => { i.accounts.pop(); }
            Twist::ExtraAccount => i.accounts.push(r(self.tos[1])),
            Twist::ReadOnly(n) => i.accounts[n % na].is_writable = false,
            Twist::NoSigner(n) => i.accounts[n % na].is_signer = false,
            _ => {}
        }
        Some(i)
    }

    fn err(&self, what: String) -> Result<(), String> { Err(what) }
    pub fn step(&mut self, id: u32, s: &Step) -> Result<(), String> {
        match s {
            Step::Warp(d) => self.warp(self.m.now + d),
            Step::To(v, e) => {
                let va = self.vaults[*v];
                let Some(x) = self.m.vaults.get(&va) else { return Ok(()) };
                let t = match e {
                    Edge::End(d) => x.rules.end.saturating_add(*d),
                    Edge::Hour(d) => (self.m.now.div_euclid(3600) + 1) * 3600 + d,
                    Edge::Oldest(d) => match x.pays.iter().find(|q| q.0.div_euclid(3600) >= self.m.now.div_euclid(3600) - 24) { Some(q) => (q.0.div_euclid(3600) + 25) * 3600 + d, None => return Ok(()) },
                    Edge::ReqLast(d) => match self.by_age().first().map(|x| x.1) { Some(q) => (u64at(&q.body, 40) as i64).saturating_add(*d), None => return Ok(()) },
                };
                if t > self.m.now && t < self.m.now + 60 * DAY { self.warp(t) }
            }
            Step::Tx(payer, ops) => {
                let mut ixs = vec![];
                for (o, t) in ops { if let Some(i) = self.build(*payer, o, t) { ixs.push(i) } }
                if ixs.is_empty() { return Ok(()) }
                self.history.insert(id, ixs.clone());
                return self.run(*payer, &ixs, s);
            }
            Step::Again(payer, of) => {
                if let Some(ixs) = self.history.get(of).cloned() { return self.run(*payer, &ixs, s) }
            }
        }
        Ok(())
    }
    fn warp(&mut self, t: i64) { self.w.set_time(t); self.m.now = t; if self.trace { println!("      clock {t}") } }

    pub fn run(&mut self, payer: usize, ixs: &[Instruction], s: &Step) -> Result<(), String> {
        let fee_payer = self.w.wallets[payer].pubkey();
        let signs = |a: &Address| *a == fee_payer || ixs.iter().any(|i| i.accounts.iter().any(|m| m.pubkey == *a && m.is_signer));
        let n_signers = { let mut v: Vec<Address> = ixs.iter().flat_map(|i| i.accounts.iter().filter(|m| m.is_signer).map(|m| m.pubkey)).collect(); v.push(fee_payer); v.sort(); v.dedup(); v.len() as u64 };
        let before: BTreeMap<Address, Vec<u8>> = self.w.svm.get_program_accounts(&self.w.program).into_iter().map(|(a, x)| (a, [&x.lamports.to_le_bytes()[..], &x.data].concat())).collect();
        let out = self.w.send(payer, ixs);
        if self.trace { println!("   -> {out:?}") }
        if out == Out::Runtime("unsignable".into()) { return Ok(()) }
        let fee = 5000 * n_signers;
        if !matches!(&out, Out::Runtime(e) if !e.starts_with("InstructionError")) { *self.m.bal.get_mut(&fee_payer).unwrap() -= fee }
        // Reserved addresses are never writable, whatever the message says.
        let reserved = |a: &Address| *a == SYSTEM || *a == self.w.program;
        let wr = |a: &Address| !reserved(a) && (*a == fee_payer || ixs.iter().any(|i| i.accounts.iter().any(|m| m.pubkey == *a && m.is_writable)));
        let owned = |a: &Address| self.w.svm.get_account(a).is_some_and(|x| x.owner == self.w.program || x.executable) || reserved(a);
        let (wd, fk) = (&self.w, &self.w.fkeys);
        let f = Facts { signed_by: &|s, h, d| wd.signed_by(s, h, d), valid_pk: &|p| fk.iter().any(|k| k.pk == p), can_receive: &|a| !owned(a) && a.is_on_curve(), writable: &wr, signer: &signs };
        let origin = |a: &Address| -> [u8; 32] { wd.data(a).get(56..88).map(|x| x.try_into().unwrap()).unwrap_or_default() };
        let mut next = self.m.clone();
        let went = out == Out::Ok;
        let mut refused: Option<(usize, Why)> = None;
        for (n, i) in ixs.iter().enumerate() {
            if i.program_id == SYSTEM {
                let amt = u64at(&i.data, 4);
                let (x, y) = (i.accounts[0].pubkey, i.accounts[1].pubkey);
                *next.bal.get_mut(&x).unwrap() -= amt;
                *next.bal.entry(y).or_default() += amt;
                continue;
            }
            // Instructions before the failing one did go through, for the ones after them.
            let this_went = went || match &out {
                Out::Refused(k, _) => n < *k as usize,
                // "InstructionError(k, ..." counts the compute limit in front
                Out::Runtime(e) => e.strip_prefix("InstructionError(").and_then(|x| x.split(',').next()?.parse::<usize>().ok()).is_some_and(|k| n + 1 < k),
                _ => false,
            };
            let paid_before = next.clone();
            let why = next.apply(i, &f, this_went, &origin);
            if why.fine() && this_went && went && i.data[0] == 9 {
                let vi = self.vaults.iter().position(|a| *a == i.accounts[1].pubkey).unwrap();
                self.real_pays.push((vi, next.vaults[&i.accounts[1].pubkey].latest, u64at(&i.data, 1)));
                self.true_window(&paid_before, vi)?;
            }
            // Rule: after a stop only a NEW owner signature counts. Taken from the rules, not from the counters.
            if went && why.fine() && matches!(i.data[0], 2..=8 | 11) {
                let va = i.accounts[if i.data[0] == 3 { 1 } else { 0 }].pubkey;
                let n = *self.stops.get(&va).unwrap_or(&0);
                if i.data[0] != 7 && self.made.get(&i.data[i.data.len() - SIG..]).is_some_and(|k| *k < n) { return self.err(format!("an owner signature from before a stop works after it\n    {s:?}")) }
                if matches!(i.data[0], 6 | 7) { self.stops.insert(va, n + 1); }
            }
            if !why.fine() || (!this_went && !why.maybe.is_empty()) { refused = Some((n, why)); break }
        }
        let tag = ixs.last().unwrap().data.first().copied().unwrap_or(255);
        let label = match &out { Out::Ok => "ok".to_string(), Out::Refused(_, c) => c.to_string(), Out::Runtime(_) => "solana".into() };
        *self.stat.entry(format!("tag {:>2} {label}", if ixs.last().unwrap().program_id == SYSTEM { 99 } else { tag })).or_default() += 1;
        match (&out, &refused) {
            (Out::Ok, None) => self.m = next.clone(),
            (Out::Ok, Some((_, why))) => return self.err(format!("program ACCEPTED, model refuses: {why:?}\n    {s:?}")),
            (_, None) => return self.err(format!("program refused with {out:?}, model accepts\n    {s:?}")),
            (Out::Refused(at, c), Some((n, why))) => {
                let due = why.shape || why.runtime || why.maybe.contains(c)
                    || if why.ordered { why.codes.first() == Some(c) || (why.codes.contains(c) && matches!(c, 7112 | 7113 | 7115)) } else { why.codes.contains(c) };
                if *at as usize != *n || !due { return self.err(format!("program refused with {c} at {at}, model: {why:?} at {n}\n    {s:?}")) }
                if !self.w.last_logs.iter().any(|l| l.contains(&format!("REFUSED {c}: "))) { return self.err(format!("no readable log line for {c}")) }
            }
            (Out::Runtime(e), Some((_, why))) => {
                if !(why.shape || why.runtime) { return self.err(format!("no readable reason, only {e}; model: {why:?}\n    {s:?}")) }
            }
        }
        if out != Out::Ok {
            if self.m.bug == 32 { for (a, x) in &next.vaults { if let Some(y) = self.m.vaults.get_mut(a) { y.ac = x.ac } } }
            let after: BTreeMap<Address, Vec<u8>> = self.w.svm.get_program_accounts(&self.w.program).into_iter().map(|(a, x)| (a, [&x.lamports.to_le_bytes()[..], &x.data].concat())).collect();
            if before != after { return self.err("a refused transaction changed an account".into()) }
        }
        self.compare()
    }
    /// Rule P8 straight from the payments that happened: no 24 hours, to the second, over the cap in force.
    fn true_window(&self, m: &Model, v: usize) -> Result<(), String> {
        let t = self.real_pays.last().unwrap().1;
        let sum: u128 = self.real_pays.iter().filter(|x| x.0 == v && x.1 > t - DAY && x.1 <= t).map(|x| x.2 as u128).sum();
        let cap = m.vaults[&self.vaults[v]].rules.day as u128;
        if sum > cap { return self.err(format!("{sum} paid within 24 hours, cap {cap}")) }
        Ok(())
    }
    fn window(d: &[u8], h: i64) -> u128 {
        let newest = u64at(d, 0) as i64;
        (0..25).map(|p| { let bh = newest - (newest - p).rem_euclid(25); if bh >= h - 24 { u64at(d, 8 + 8 * p as usize) as u128 } else { 0 } }).sum()
    }
    /// Everything on chain against the model.
    fn compare(&self) -> Result<(), String> {
        let m = &self.m;
        let accs = self.w.svm.get_program_accounts(&self.w.program);
        let expect = m.keys.len() + m.vaults.len() + m.tos.len() + m.reqs.len();
        if accs.len() != expect { return self.err(format!("{} program accounts, model has {expect}", accs.len())) }
        for (a, b) in &m.bal { let c = self.w.bal(a); if c != *b { return self.err(format!("balance of {a}: chain {c}, model {b}")) } }
        for (a, v) in &m.vaults {
            let d = self.w.data(a);
            let h = m.eff(v).div_euclid(3600);
            let r = Rules::read(&d[88..194]);
            let got = (u64at(&d, 8), u64at(&d, 16), &d[24..56], &d[56..88], r, u64at(&d, 200) as i64, Self::window(&d[208..416], h), &d[416..420]);
            let idx = v.index.to_le_bytes();
            let want = (v.oc, v.ac, &v.owner[..], &v.origin[..], v.rules, v.latest, m.spent(v, None), &idx[..]);
            if got != want { return self.err(format!("vault {}:\n    chain {:?}\n    model {:?}", self.vaults.iter().position(|x| x == a).unwrap(), (got.0, got.1, got.4, got.5, got.6), (want.0, want.1, want.4, want.5, want.6))) }
            if &d[..8] != b"PQGUARD1" || d.len() != 432 || d[194..200] != [0; 6] || d[420..] != [0; 12] || v.origin == [0; 32] { return self.err("vault layout".into()) }
        }
        for ((va, to), st) in &m.tos {
            let d = self.w.data(&to_pda(&self.w.program, va, to));
            let v = &m.vaults[va];
            if d.len() != 288 || &d[..8] != b"PQGTO__1" || d[8] != *st || d[16..48] != va.to_bytes() || d[48..80] != to.to_bytes() { return self.err(format!("recipient record: status {:?}, model {st}", d.get(8))) }
            let (g, e) = (Self::window(&d[80..288], m.eff(v).div_euclid(3600)), m.spent(v, Some(*to)));
            if g != e { return self.err(format!("recipient window {g}, model {e}")) }
        }
        for (a, q) in &m.reqs {
            let d = self.w.data(a);
            if d.len() != 176 || &d[..8] != b"PQGREQ_1" || d[8] != q.paid as u8 || d[16..48] != q.vault.to_bytes() || d[48..80] != q.payer.to_bytes() || d[80..168] != q.body[..] { return self.err(format!("request record, model {q:?}")) }
        }
        Ok(())
    }
}

pub fn prelude() -> Vec<Step> {
    let mut s = vec![];
    for k in 0..4 { s.push(Step::Tx(1, vec![(Op::AddKey(k), Twist::None)])) }
    for v in 0..3 {
        s.push(Step::Tx(1, vec![(Op::Create(v), Twist::None)]));
        s.push(Step::Tx(1, vec![(Op::Deposit { v, amt: 1_000_000 }, Twist::None)]));
        s.push(Step::Tx(0, vec![(Op::Rules { v, agent: if v == 1 { 2 } else { 1 }, min: 10, max: 1000, day: 3000, per_to: 2000, end: 3 * DAY, only: 1, run: 1, code: 1 }, Twist::None)]));
        for to in 0..2 { s.push(Step::Tx(0, vec![(Op::Recipient { v, to, st: 1 }, Twist::None)])) }
    }
    s
}
fn gen_op(g: &mut Rng) -> Op {
    let v = g.pick(&[0, 0, 0, 0, 1, 1, 2]);
    let to = g.pick(&[0, 0, 0, 0, 1, 1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    let d = g.pick(&[-1, 0, 0, 1]);
    let amt = match g.n(9) { 0 => Amt::Min(d), 1 => Amt::Max(d), 2 => Amt::Left(d), 3 => Amt::LeftTo(d), 4 => Amt::Bal(d), 5 => Amt::N(g.pick(&[0, 1, u64::MAX, 900_000])), _ => Amt::N(10 + g.n(900) as u64) };
    match g.n(60) {
        0 => Op::AddKey(g.n(5)),
        1 => Op::Create(g.n(3)),
        2..=6 => {
            let day = g.pick(&[3000, 3000, 1000, 0, u64::MAX, 5000]);
            Op::Rules { v, agent: g.pick(&[1, 1, 1, 2, 2, 0, 3, 9]), min: g.pick(&[0, 1, 10, 10, 1001]), max: g.pick(&[1000, 1000, 500, 0, u64::MAX]), day, per_to: g.pick(&[2000, 2000, 900, day, u64::MAX]),
                end: g.pick(&[3 * DAY, 3 * DAY, 3600, 0, -1, i64::MAX, 30 * DAY]), only: g.pick(&[1, 1, 1, 0, 2]), run: g.pick(&[1, 1, 1, 1, 0, 2]), code: g.pick(&[0, 1, 1, 2]) }
        }
        7..=10 => Op::Recipient { v, to, st: g.pick(&[1, 1, 1, 0, 2, 3]) },
        11..=14 => Op::Withdraw { v, to, amt },
        15 => Op::Close { v, to },
        16 | 17 => Op::Stop(v),
        18..=20 => Op::Code { v, code: g.pick(&[1, 1, 2]) },
        21..=24 => Op::Resume { v, code: g.pick(&[0, 1, 1, 2]) },
        25..=42 => Op::Pay { v, to, amt, by: if g.one_in(12) { g.n(5) } else if v == 1 { 2 } else { 1 } },
        43..=47 => Op::Request { v, to, amt: if g.one_in(2) { amt } else { Amt::N(5000) }, last: g.pick(&[100, 100, 100, 0, -1, 3600, MAX_AHEAD, MAX_AHEAD + 1]), id: g.n(3) as u64, by: if g.one_in(12) { 0 } else if v == 1 { 2 } else { 1 } },
        48..=52 => Op::Approve { v, nth: g.pick(&[0, 0, 0, 1, 2, 7]) },
        53..=55 => Op::Clear { nth: g.n(3), refund: if g.one_in(3) { Some(g.n(4)) } else { None } },
        56 | 57 => Op::Deposit { v, amt: g.pick(&[0, 1, 100_000, u64::MAX]) },
        _ => Op::Gift { what: g.n(4) as u8, v, to: g.n(5) },
    }
}
fn gen_twist(g: &mut Rng) -> Twist {
    if !g.one_in(4) { return Twist::None }
    match g.n(30) {
        0 | 1 => Twist::Key(g.n(5)),
        26 | 27 => Twist::Impostor(g.n(5)),
        28 | 29 => Twist::Redirect(g.n(5)),
        2 | 3 => Twist::Action(g.pick(&[1, 2, 3, 4, 5, 6, 7, 16, 17])),
        4 => Twist::Genesis,
        5 => Twist::Program,
        6 | 7 => Twist::Vault(g.n(3)),
        8 => Twist::Origin,
        9 | 10 => Twist::SignerHash,
        11 => Twist::SignedCounter(g.pick(&[-1, 1])),
        12 => Twist::SignedUntil(g.pick(&[-1, 1])),
        13 => Twist::SignedAmount(g.pick(&[-1, 1])),
        14 | 15 => Twist::SignedTo(g.n(5)),
        16 => Twist::Counter(g.pick(&[-1, 1, 1, 2, -2])),
        17 | 18 => Twist::Until(g.pick(&[-1, 0, MAX_AHEAD, MAX_AHEAD + 1, i64::MAX / 2])),
        19 | 20 => Twist::Flip(g.n(8 * 2000)),
        21 => g.pick(&[Twist::Cut, Twist::Extend]),
        22 | 23 => Twist::Account(g.n(6), g.n(10)),
        24 => g.pick(&[Twist::DropAccount, Twist::ExtraAccount]),
        _ => g.pick(&[Twist::ReadOnly(g.0 as usize % 6), Twist::NoSigner(0)]),
    }
}
pub fn generate(seed: u64, n: usize, back: bool) -> Steps {
    let mut g = Rng(seed);
    let mut out: Steps = prelude().into_iter().enumerate().map(|(i, s)| (i as u32, s)).collect();
    if g.one_in(4) { out.truncate(g.n(20)) }
    for _ in 0..n {
        let id = out.len() as u32;
        if g.one_in(25) {
            // Signed for a later counter, refused, then a stop, then the same bytes again.
            let v = g.n(3);
            let op = match g.n(3) { 0 => Op::Withdraw { v, to: g.n(2), amt: Amt::N(50) }, 1 => Op::Recipient { v, to: 4, st: 1 }, _ => Op::Resume { v, code: 1 } };
            let stop = if g.one_in(2) { Op::Stop(v) } else { Op::Code { v, code: 1 } };
            out.push((id, Step::Tx(3, vec![(op, Twist::Counter(g.pick(&[1, 1, 2])))])));
            out.push((id + 1, Step::Tx(2, vec![(stop, Twist::None)])));
            out.push((id + 2, Step::Again(3, id)));
            continue;
        }
        let s = match g.n(20) {
            0 => Step::Warp(g.pick(&[1, 59, 60, 61, 100, 101, 3599, 3600, 7200, 40_000, DAY - 1, DAY, DAY + 1, MAX_AHEAD])),
            1 if back => Step::Warp(-g.pick(&[1, 60, 3600, DAY, 3 * DAY])),
            1 | 2 => { let d = g.pick(&[-1, 0, 1]); Step::To(g.pick(&[0, 0, 1]), g.pick(&[Edge::End(d), Edge::Hour(d), Edge::Oldest(d), Edge::Oldest(d), Edge::ReqLast(d), Edge::ReqLast(d)])) }
            3 | 4 if id > 0 => { let k = 1 + g.n(id.min(12) as usize) as u32; Step::Again(g.n(4), id - k) }
            5 => { let k = 2 + g.n(2); Step::Tx(g.n(4), (0..k).map(|_| (gen_small(&mut g), Twist::None)).collect()) }
            _ => { let o = gen_op(&mut g); Step::Tx(g.n(4), vec![(o, gen_twist(&mut g))]) }
        };
        out.push((id, s));
    }
    out
}
/// Two Falcon signatures do not fit in one transaction, so bundles have at most one.
fn gen_small(g: &mut Rng) -> Op {
    loop {
        let o = gen_op(g);
        if matches!(o, Op::Code { .. } | Op::Clear { .. } | Op::Deposit { .. } | Op::Gift { .. }) || (matches!(o, Op::Pay { .. } | Op::Stop(_) | Op::Approve { .. }) && g.one_in(8)) { return o }
    }
}

pub fn play(so: &[u8], bug: u32, steps: &Steps, trace: bool) -> (Result<(), (usize, String)>, Sim) {
    let mut s = Sim::new(so, bug);
    s.trace = trace;
    for (n, (id, st)) in steps.iter().enumerate() {
        if trace { println!("{id:>4} {st:?}") }
        if let Err(e) = s.step(*id, st) { return (Err((n, e)), s) }
    }
    (Ok(()), s)
}
/// The kind of a difference, so that reducing does not wander off to another one.
fn kind(e: &str) -> String { e.lines().next().unwrap().chars().filter(|c| !c.is_ascii_digit()).take(40).collect() }
pub fn reduce(so: &[u8], bug: u32, mut s: Steps) -> (Steps, String) {
    let (first, _) = play(so, bug, &s, false);
    let (n, mut msg) = first.expect_err("nothing to reduce");
    s.truncate(n + 1);
    let k = kind(&msg);
    let try_it = |c: &Steps| match play(so, bug, c, false).0 { Err((n, e)) if kind(&e) == k => Some((n, e)), _ => None };
    let mut size = s.len() / 2;
    while size > 0 {
        let mut i = 0;
        while i < s.len() {
            let mut c = s.clone();
            c.drain(i..(i + size).min(s.len()));
            if let Some((n, e)) = try_it(&c) { c.truncate(n + 1); s = c; msg = e } else { i += size }
        }
        size /= 2;
    }
    for i in 0..s.len() {
        if let Step::Tx(p, ops) = s[i].1.clone() {
            for j in (0..ops.len()).rev() { if ops.len() > 1 { let mut c = s.clone(); let mut o = ops.clone(); o.remove(j); c[i].1 = Step::Tx(p, o); if let Some((_, e)) = try_it(&c) { s = c; msg = e; break } } }
        }
    }
    (s, msg)
}
