//! Reference model. Reads the same instruction bytes as the program, but keeps every payment in a
//! list, uses unbounded sums (u128) and asks a table who signed what instead of running Falcon.
use crate::wire::*;
use solana_address::Address;
use solana_instruction::Instruction;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug)]
pub struct MVault {
    pub owner: [u8; 32],
    pub index: u32,
    pub origin: [u8; 32],
    pub oc: u64,
    pub ac: u64,
    pub rules: Rules,
    pub latest: i64,
    /// (time, recipient, amount), never forgotten
    pub pays: Vec<(i64, Address, u64)>,
}
#[derive(Clone, Debug)]
pub struct MReq {
    pub vault: Address,
    pub payer: Address,
    pub body: Vec<u8>,
    pub paid: bool,
    /// Order of filing
    pub no: u64,
}
#[derive(Clone)]
pub struct Model {
    pub p: Address,
    pub now: i64,
    pub keys: BTreeSet<[u8; 32]>,
    pub vaults: BTreeMap<Address, MVault>,
    pub tos: BTreeMap<(Address, Address), u8>,
    pub reqs: BTreeMap<Address, MReq>,
    pub bal: BTreeMap<Address, u64>,
    pub rent: BTreeMap<usize, u64>,
    /// A planted mistake, 0 for none
    pub bug: u32,
    pub filed: u64,
}
/// What the model knows about one refusal.
#[derive(Clone, Debug, Default)]
pub struct Why {
    /// Reasons that apply, in the documented order where there is one
    pub codes: Vec<u32>,
    /// Reasons the documents allow but do not promise; the program may go either way
    pub maybe: Vec<u32>,
    /// An account or data shape is wrong: any refusal is right
    pub shape: bool,
    /// Solana itself refuses (no money for a transfer): any refusal is right
    pub runtime: bool,
    /// `codes` is in documented order, so the first one is due
    pub ordered: bool,
}
impl Why {
    pub fn fine(&self) -> bool {
        self.codes.is_empty() && !self.shape && !self.runtime
    }
}
pub struct Facts<'a> {
    pub signed_by: &'a dyn Fn(&[u8], &[u8; 32], &[u8; 32]) -> bool,
    pub valid_pk: &'a dyn Fn(&[u8]) -> bool,
    pub can_receive: &'a dyn Fn(&Address) -> bool,
    pub writable: &'a dyn Fn(&Address) -> bool,
    pub signer: &'a dyn Fn(&Address) -> bool,
}
/// A stop moves the owner counter this far, past signatures made ahead of time.
pub const JUMP: u64 = 1 << 32;
pub const BUGS: &[(u32, &str)] = &[
    (1, "a stopped vault still pays"),
    (2, "the end date is one second late"),
    (3, "the 24-hour window holds 24 hours of buckets, not 25"),
    (4, "the 24-hour count starts again at midnight"),
    (5, "unlisted recipients are paid"),
    (6, "blocked and unlisted are treated alike when unlisted ones may be paid"),
    (7, "the limit per payment is off by one"),
    (8, "the daily limit is off by one"),
    (9, "the limit per recipient is off by one"),
    (10, "listing a recipient again forgets what it received"),
    (11, "new rules forget what was spent"),
    (12, "resume forgets what was spent"),
    (13, "a used owner signature works again"),
    (14, "a used agent signature works again"),
    (15, "the signature does not cover the amount"),
    (16, "the signature does not cover the recipient"),
    (17, "the signature does not cover the vault"),
    (18, "the signature does not cover the program"),
    (19, "the signature does not cover the action"),
    (20, "the agent's signature is accepted for the owner"),
    (21, "a request raises the limit per payment"),
    (22, "an approved request can be approved again"),
    (23, "a request cannot be cleared by a stranger"),
    (24, "payments may use the vault's rent"),
    (25, "an out-of-date signature is accepted for one more second"),
    (26, "a signature may be dated one second further ahead"),
    (27, "an approval counts toward the daily limit"),
    (28, "the stop code does not make earlier owner signatures void"),
    (29, "the stop code works twice"),
    (30, "a payment from one vault counts in the other vault of the same owner"),
    (31, "the fee wallet can withdraw without a signature"),
    (32, "a refused payment uses the agent's counter"),
    (33, "a payment made when the clock ran back is dated by the clock"),
    (34, "the minimum per payment is ignored"),
    (35, "rent goes back to whoever clears the request"),
    (36, "resume moves the end date a day"),
    (37, "any registered key passes for the one that has to sign"),
    (38, "an approved payment can be sent elsewhere"),
    (39, "one lamport can hold up a close"),
    (40, "a stop code shown to a stopped vault stays good"),
    (41, "rules without an agent take any third account"),
    (42, "a sum past 2^64 is called a counter that is too high"),
    (43, "a stop moves the owner counter by one only"),
];

struct Pend<'a> {
    a: Vec<Address>,
    d: &'a [u8],
}
impl Model {
    pub fn new(p: Address, now: i64) -> Model {
        Model { p, now, keys: Default::default(), vaults: Default::default(), tos: Default::default(), reqs: Default::default(), bal: Default::default(), rent: Default::default(), bug: 0, filed: 0 }
    }
    pub fn b(&self, a: &Address) -> u64 {
        *self.bal.get(a).unwrap_or(&0)
    }
    fn mv(&mut self, from: Address, to: Address, n: u64) {
        *self.bal.entry(from).or_default() -= n;
        *self.bal.entry(to).or_default() += n;
    }
    /// Payer tops the new account up to its rent
    fn open(&mut self, payer: Address, a: Address, len: usize) {
        let n = self.rent[&len].saturating_sub(self.b(&a));
        self.mv(payer, a, n);
    }
    fn hour(t: i64) -> i64 {
        t.div_euclid(3600)
    }
    pub fn eff(&self, v: &MVault) -> i64 {
        if self.bug == 33 { self.now } else { self.now.max(v.latest) }
    }
    /// Spent in the last 24 hours as the interface defines it: whole hours, 25 of them.
    pub fn spent(&self, v: &MVault, to: Option<Address>) -> u128 {
        let h = Self::hour(self.eff(v));
        let from = match self.bug { 3 => h - 23, 4 => h.div_euclid(24) * 24, _ => h - 24 };
        v.pays.iter().filter(|(t, x, _)| Self::hour(*t) >= from && to.is_none_or(|y| y == *x)).map(|x| x.2 as u128).sum()
    }
    pub fn left(&self, va: &Address, to: Option<Address>) -> u64 {
        let v = &self.vaults[va];
        let cap = if to.is_some() { v.rules.per_to } else { v.rules.day };
        (cap as u128).saturating_sub(self.spent(v, to)) as u64
    }

    fn time_codes(&self, until: i64, why: &mut Why) {
        if self.now > until + (self.bug == 25) as i64 {
            why.codes.push(7102)
        }
        if until as i128 - self.now as i128 > (MAX_AHEAD + (self.bug == 26) as i64) as i128 {
            why.codes.push(7103)
        }
    }
    /// Is this signature by `hash` for exactly this? Planted mistakes blank one field on both sides by trying each value.
    #[allow(clippy::too_many_arguments)]
    fn sig_ok(&self, f: &Facts, va: &Address, v: &MVault, action: u8, hash: &[u8; 32], counter: u64, until: i64, body: &[u8], sig: &[u8]) -> bool {
        let m = Msg { action, genesis: genesis(), program: self.p, vault: *va, origin: v.origin, signer: *hash, counter, until, body: body.to_vec() };
        if (f.signed_by)(sig, hash, &m.digest()) {
            return true;
        }
        match self.bug {
            37 => self.keys.iter().any(|k| (f.signed_by)(sig, k, &m.digest())),
            17 => self.vaults.iter().any(|(a, w)| (f.signed_by)(sig, hash, &Msg { vault: *a, origin: w.origin, ..m.clone() }.digest())),
            18 => (f.signed_by)(sig, hash, &Msg { program: Address::new_from_array([3; 32]), ..m }.digest()),
            19 => (1..=17).any(|a| (f.signed_by)(sig, hash, &Msg { action: a, ..m.clone() }.digest())),
            15 if action == A_PAY || action == A_WITHDRAW => [-1i64, 1].iter().any(|d| {
                let mut b = body.to_vec();
                let n = u64at(&b, 32).wrapping_add_signed(*d);
                b[32..40].copy_from_slice(&n.to_le_bytes());
                (f.signed_by)(sig, hash, &Msg { body: b, ..m.clone() }.digest())
            }),
            16 if action == A_PAY || action == A_WITHDRAW => self.tos.keys().any(|(_, t)| {
                let mut b = body.to_vec();
                b[..32].copy_from_slice(t.as_ref());
                (f.signed_by)(sig, hash, &Msg { body: b, ..m.clone() }.digest())
            }),
            20 if action < 16 => (f.signed_by)(sig, &v.rules.agent, &Msg { signer: v.rules.agent, ..m }.digest()),
            _ => false,
        }
    }
    fn receive(&self, f: &Facts, to: &Address, amount: u64, why: &mut Why) {
        if !(f.can_receive)(to) {
            why.codes.push(7112)
        }
        if amount == 0 {
            return; // zero has its own reason, and a close that moves nothing needs no room
        }
        if !(f.writable)(to) {
            why.codes.push(7115);
            why.shape = true;
        }
        if self.b(to) == 0 && amount < self.rent[&0] {
            why.codes.push(7113)
        }
    }
    fn key_acc(&self, a: &Address, hash: &[u8; 32], why: &mut Why) {
        if self.bug == 37 && self.keys.iter().any(|k| *a == key_pda(&self.p, k)) {
            return;
        }
        if *a != key_pda(&self.p, hash) || !self.keys.contains(hash) {
            why.codes.push(7106);
            why.shape = true;
        }
    }

    /// Decides, and does it if it is fine. `went` tells which way the program went, for `maybe` only.
    pub fn apply(&mut self, i: &Instruction, f: &Facts, went: bool, origin: &dyn Fn(&Address) -> [u8; 32]) -> Why {
        let mut why = Why::default();
        let q = Pend { a: i.accounts.iter().map(|m| m.pubkey).collect(), d: &i.data };
        let shapes: [(usize, usize); 14] = [(897, 3), (68, 4), (788, 3), (715, 5), (690, 3), (682, 3), (682, 2), (32, 1), (714, 2), (722, 6), (754, 5), (674, 4), (0, 2), (8, 3)];
        let tag = *q.d.first().unwrap_or(&255) as usize;
        if tag >= 14 || q.d.len() - 1 != shapes[tag].0 || q.a.len() != shapes[tag].1 {
            why.shape = true;
            return why;
        }
        let (a, d) = (&q.a, &q.d[1..]);
        let must_sign = matches!(tag, 0 | 1 | 3 | 9 | 10 | 13);
        if must_sign && !((f.signer)(&a[0]) && (f.writable)(&a[0])) {
            why.shape = true;
        }
        let sys = match tag { 0 | 13 => Some(2), 1 => Some(3), 3 | 10 => Some(4), 9 => Some(5), _ => None };
        if sys.is_some_and(|n| a[n] != SYSTEM) {
            why.shape = true;
        }
        let writes: &[usize] = match tag { 0 | 1 | 13 => &[1], 2 | 6 | 7 | 8 => &[0], 3 => &[1, 3], 4 | 5 => &[0, 2], 9 => &[1, 3, 4], 10 => &[3], 11 => &[0, 2, 3], _ => &[0, 1] };
        if writes.iter().any(|n| !(f.writable)(&a[*n])) {
            why.codes.push(7115);
            why.shape = true;
        }
        let rd = |o: usize| u64at(d, o);
        match tag {
            0 => {
                let h = sha(&[d]);
                if !(f.valid_pk)(d) { why.codes.push(7109) }
                if a[1] != key_pda(&self.p, &h) { why.codes.push(7104); why.shape = true }
                if self.keys.contains(&h) { why.codes.push(7108) }
                if why.fine() { self.open(a[0], a[1], 5168); self.keys.insert(h); }
                return why;
            }
            1 => {
                let owner: [u8; 32] = d[32..64].try_into().unwrap();
                let index = u32::from_le_bytes(d[64..68].try_into().unwrap());
                if d[..32] != genesis() { why.codes.push(7114) }
                self.key_acc(&a[2], &owner, &mut why);
                if a[1] != vault_pda(&self.p, &owner, index) { why.codes.push(7104); why.shape = true }
                if self.vaults.contains_key(&a[1]) { why.codes.push(7108) }
                if why.fine() && went {
                    self.open(a[0], a[1], 432);
                    self.vaults.insert(a[1], MVault { owner, index, origin: origin(&a[1]), oc: 0, ac: 0, rules: Rules::ZERO, latest: 0, pays: vec![] });
                }
                return why;
            }
            12 => {
                match self.reqs.get(&a[0]) {
                    None => { why.codes.push(7107); why.shape = true }
                    Some(r) => {
                        if self.now <= u64at(&r.body, 40) as i64 { why.codes.push(7128) }
                        if a[1] != r.payer && self.bug != 35 { why.codes.push(7129) }
                        if self.bug == 23 && !(f.signer)(&r.payer) { why.codes.push(7129) }
                        if why.fine() { let n = self.b(&a[0]); self.mv(a[0], a[1], n); self.reqs.remove(&a[0]); }
                    }
                }
                return why;
            }
            _ => {}
        }
        let va = match tag { 3 | 9 | 10 | 13 => a[1], _ => a[0] };
        let Some(v) = self.vaults.get(&va).cloned() else {
            why.codes.push(7105);
            why.shape = true;
            return why;
        };
        let mut n = v.clone();
        let mut moves: Vec<(Address, Address, u64)> = vec![];
        let free = self.b(&va).saturating_sub(if self.bug == 24 { 0 } else { self.rent[&432] });
        // Every owner instruction but approve ends in counter, until, signature.
        let owner = |m: &Model, action: u8, body: &[u8], keyacc: &Address, why: &mut Why| {
            let t = d.len() - SIG - 16;
            let (c, u) = (u64at(d, t), u64at(d, t + 8) as i64);
            m.key_acc(keyacc, &v.owner, why);
            if !m.sig_ok(f, &va, &v, action, &v.owner, c, u, body, &d[t + 16..]) && !(m.bug == 31 && action == A_WITHDRAW) { why.codes.push(7100) }
            if c != v.oc && !(m.bug == 13 && c < v.oc) { why.codes.push(7101) }
            m.time_codes(u, why);
        };
        match tag {
            2 => {
                let r = Rules::read(&d[..106]);
                owner(self, A_RULES, &d[..106], &a[1], &mut why);
                // Rules without an agent still name an account: the owner's key again.
                if r.agent != [0; 32] || self.bug != 41 { self.key_acc(&a[2], if r.agent == [0; 32] { &v.owner } else { &r.agent }, &mut why) }
                if r.min > r.max || r.only_listed > 1 || r.running > 1 || r.agent == v.owner { why.codes.push(7117) }
                if r.agent == [0; 32] && r.running == 1 { why.maybe.push(7117) }
                n.rules = r;
                n.oc += 1;
                if self.bug == 11 { n.pays.clear() }
            }
            3 => {
                let to = Address::new_from_array(d[..32].try_into().unwrap());
                owner(self, A_RECIPIENT, &d[..33], &a[2], &mut why);
                if a[3] != to_pda(&self.p, &va, &to) { why.codes.push(7104); why.shape = true }
                if d[32] > 2 { why.codes.push(7117) }
                n.oc += 1;
                if self.bug == 10 { n.pays.retain(|x| x.1 != to) }
                if why.fine() && went {
                    if !self.tos.contains_key(&(va, to)) { self.open(a[0], a[3], 288) }
                    self.tos.insert((va, to), d[32]);
                }
            }
            4 => {
                let amt = rd(0);
                owner(self, A_WITHDRAW, &[a[2].as_ref(), &d[..8]].concat(), &a[1], &mut why);
                if amt == 0 { why.codes.push(7111) }
                if amt > free { why.codes.push(7110) }
                self.receive(f, &a[2], amt, &mut why);
                n.oc += 1;
                moves.push((va, a[2], amt));
            }
            5 => {
                owner(self, A_CLOSE, a[2].as_ref(), &a[1], &mut why);
                // Dust that an empty account could not receive stays in the vault.
                let out = if self.b(&a[2]) as u128 + (free as u128) < self.rent[&0] as u128 && self.bug != 39 { 0 } else { free };
                if !(f.can_receive)(&a[2]) { why.codes.push(7112) }
                self.receive(f, &a[2], out, &mut why);
                n.oc += 1;
                n.rules = Rules::ZERO;
                moves.push((va, a[2], out));
            }
            6 => {
                owner(self, A_STOP, &[], &a[1], &mut why);
                if v.rules.running == 0 { why.codes.push(7119) }
                n.oc += 1 + JUMP * (self.bug != 43) as u64;
                n.rules.running = 0;
            }
            7 => {
                if v.rules.stop == [0; 32] || v.rules.stop != stop_hash(&self.p, &va, &v.origin, d.try_into().unwrap()) { why.codes.push(7120) }
                // A code shown to a stopped vault is used up as well.
                if v.rules.running == 0 && self.bug == 40 { why.codes.push(7119) }
                n.rules.running = 0;
                if self.bug != 29 { n.rules.stop = [0; 32] }
                // The rules ask for a NEW owner signature after a stop, so earlier ones must be void.
                if self.bug != 28 { n.oc += if self.bug == 43 { 1 } else { JUMP } }
            }
            8 => {
                owner(self, A_RESUME, &d[..32], &a[1], &mut why);
                if v.rules.agent == [0; 32] { why.maybe.push(7117) }
                n.oc += 1;
                n.rules.running = 1;
                n.rules.stop = d[..32].try_into().unwrap();
                if self.bug == 12 { n.pays.clear() }
                if self.bug == 36 { n.rules.end += DAY }
            }
            9 => {
                let (amt, to, c, u) = (rd(0), a[3], rd(40), rd(48) as i64);
                why.ordered = true;
                let e = self.eff(&v);
                if v.rules.running == 0 && self.bug != 1 { why.codes.push(7118) }
                self.key_acc(&a[2], &v.rules.agent, &mut why);
                if a[4] != to_pda(&self.p, &va, &to) { why.codes.push(7104); why.shape = true }
                if !self.sig_ok(f, &va, &v, A_PAY, &v.rules.agent, c, u, &[to.as_ref(), &d[..8], &d[8..40]].concat(), &d[56..]) { why.codes.push(7100) }
                self.time_codes(u, &mut why);
                if e > v.rules.end.saturating_add((self.bug == 2) as i64) { why.codes.push(7121) }
                if amt == 0 { why.codes.push(7111) }
                let st = self.tos.get(&(va, to)).copied();
                let known = st.unwrap_or(0);
                if (self.bug != 5 && v.rules.only_listed == 1 && known != 1) || (known == 2 && self.bug != 6) { why.codes.push(7122) }
                if amt < v.rules.min && self.bug != 34 { why.codes.push(7123) }
                if amt > v.rules.max.saturating_add((self.bug == 7) as u64) { why.codes.push(7124) }
                if self.bug == 42 && [None, Some(to)].iter().any(|t| amt as u128 + self.spent(&v, *t) > u64::MAX as u128) { why.codes.push(7116) }
                if amt as u128 + self.spent(&v, None) > v.rules.day as u128 + (self.bug == 8) as u128 { why.codes.push(7125) }
                if amt as u128 + self.spent(&v, Some(to)) > v.rules.per_to as u128 + (self.bug == 9) as u128 { why.codes.push(7126) }
                if c != v.ac && !(self.bug == 14 && c < v.ac) { why.codes.push(7101) }
                if amt > free { why.codes.push(7110) }
                if to == va { why.codes.push(7112) } else if !(f.can_receive)(&to) { why.maybe.push(7112) }
                if !(f.writable)(&to) { why.shape = true }
                if self.b(&to) == 0 && amt < self.rent[&0] { why.codes.push(7113) }
                n.ac += 1;
                n.latest = e;
                n.pays.push((e, to, amt));
                if self.bug == 32 && !why.fine() { self.vaults.get_mut(&va).unwrap().ac += 1 }
                if why.fine() && went {
                    if st.is_none() { self.open(a[0], a[4], 288); self.tos.insert((va, to), 0); }
                    if self.bug == 30 {
                        for (o, w) in self.vaults.iter_mut() { if *o != va && w.owner == v.owner { w.pays.push((e, to, amt)) } }
                    }
                }
                moves.push((va, to, amt));
            }
            10 => {
                let b = &d[..88];
                let last = u64at(b, 40) as i64;
                self.key_acc(&a[2], &v.rules.agent, &mut why);
                if a[3] != request_pda(&self.p, &va, b) { why.codes.push(7104); why.shape = true }
                if v.rules.running == 0 { why.codes.push(7118) }
                if !self.sig_ok(f, &va, &v, A_REQUEST, &v.rules.agent, 0, last, b, &d[88..]) { why.codes.push(7100) }
                self.time_codes(last, &mut why);
                if u64at(b, 32) == 0 { why.codes.push(7111) }
                if self.reqs.contains_key(&a[3]) { why.codes.push(7108) }
                if why.fine() && went {
                    self.open(a[0], a[3], 176);
                    self.reqs.insert(a[3], MReq { vault: va, payer: a[0], body: b.to_vec(), paid: false, no: self.filed });
                    self.filed += 1;
                }
                if self.bug == 21 { n.rules.max = n.rules.max.max(u64at(b, 32)) }
            }
            11 => {
                self.key_acc(&a[1], &v.owner, &mut why);
                let Some(q) = self.reqs.get(&a[2]).filter(|q| q.vault == va).cloned() else {
                    why.codes.push(7107);
                    why.shape = true;
                    return why;
                };
                let (amt, last) = (u64at(&q.body, 32), u64at(&q.body, 40) as i64);
                if q.body[..32] != a[3].to_bytes() && self.bug != 38 { why.codes.push(7112); why.shape = true }
                if !self.sig_ok(f, &va, &v, A_APPROVE, &v.owner, rd(0), last, &[a[2].as_ref(), &q.body].concat(), &d[8..]) { why.codes.push(7100) }
                if rd(0) != v.oc { why.codes.push(7101) }
                self.time_codes(last, &mut why);
                if v.rules.running == 0 { why.codes.push(7118) }
                if q.paid && self.bug != 22 { why.codes.push(7127) }
                if amt > free { why.codes.push(7110) }
                self.receive(f, &a[3], amt, &mut why);
                n.oc += 1;
                if self.bug == 27 { n.pays.push((self.now, a[3], amt)) }
                if why.fine() && went { self.reqs.get_mut(&a[2]).unwrap().paid = true }
                moves.push((va, a[3], amt));
            }
            _ => {
                let amt = rd(0);
                if amt == 0 { why.codes.push(7111) }
                if amt > self.b(&a[0]) { why.runtime = true }
                moves.push((a[0], va, amt));
            }
        }
        if why.fine() && went {
            self.vaults.insert(va, n);
            for (x, y, k) in moves { self.mv(x, y, k) }
        }
        why
    }
}
