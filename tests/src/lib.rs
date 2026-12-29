//! Test support: an SVM with the built program, a Falcon signer, and a second implementation of addresses, messages and layouts, written from
//! INTERFACE.md rather than shared with the program.
use litesvm::LiteSVM;
use pqcrypto_falcon::falconpadded512 as falcon;
use pqcrypto_traits::sign::{DetachedSignature, PublicKey};
use sha2::{Digest, Sha256};
pub use solana_account::Account;
pub use solana_address::Address;
use solana_hash::Hash;
pub use solana_instruction::{AccountMeta, Instruction};
pub use solana_keypair::Keypair;
use solana_message::{Message, VersionedMessage};
pub use solana_signer::Signer;
use solana_slot_hashes::SlotHashes;
use solana_transaction::versioned::VersionedTransaction;

pub const PROGRAM: [u8; 32] = [7; 32];
pub const SOL: u64 = 1_000_000_000;
pub const MILLI: u64 = 1_000_000;
pub const DEVNET: &str = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";
pub const T0: i64 = 1_800_000_000; // divisible by 3600
pub const HOUR: i64 = 3600;
pub const DAY: i64 = 86_400;
pub const PACKET: usize = 1232;
pub const VAULT_LEN: usize = 432;
pub const KEY_LEN: usize = 5168;
pub const RECIPIENT_LEN: usize = 288;
pub const REQUEST_LEN: usize = 176;
pub const Z: [u8; 32] = [0; 32];

pub fn sha(parts: &[&[u8]]) -> [u8; 32] { let mut h = Sha256::new(); parts.iter().for_each(|p| h.update(p)); h.finalize().into() }
pub fn u64_at(d: &[u8], o: usize) -> u64 { u64::from_le_bytes(d[o..o + 8].try_into().unwrap()) }
pub fn b32(d: &[u8], o: usize) -> [u8; 32] { d[o..o + 32].try_into().unwrap() }
pub fn custom(code: u32) -> String { format!("Custom({code})") }
pub fn wallet() -> Address { Keypair::new().pubkey() }
pub fn network() -> [u8; 32] { DEVNET.parse::<Address>().unwrap().to_bytes() }

pub struct Key { pub public: Vec<u8>, secret: falcon::SecretKey }
impl Key {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self { let (p, secret) = falcon::keypair(); Key { public: p.as_bytes().to_vec(), secret } }
    pub fn hash(&self) -> [u8; 32] { sha(&[&self.public]) }
    pub fn sign(&self, digest: &[u8]) -> Vec<u8> { let s = falcon::detached_sign(digest, &self.secret).as_bytes().to_vec(); assert_eq!(s.len(), 666); s }
}

/// Everything a signature covers, as loose fields so that tests can change any of them.
#[derive(Clone)]
pub struct Msg { pub domain: [u8; 24], pub action: u8, pub network: [u8; 32], pub program: [u8; 32], pub vault: [u8; 32], pub origin: [u8; 32], pub key: [u8; 32], pub counter: u64, pub until: i64, pub body: Vec<u8> }
impl Msg {
    pub fn bytes(&self) -> Vec<u8> {
        let mut b = self.domain.to_vec();
        b.push(self.action);
        for f in [&self.network, &self.program, &self.vault, &self.origin, &self.key] { b.extend(f) }
        b.extend(self.counter.to_le_bytes()); b.extend(self.until.to_le_bytes()); b.extend(sha(&[&self.body]));
        assert_eq!(b.len(), 233);
        b
    }
    pub fn digest(&self) -> [u8; 32] { sha(&[&self.bytes()]) }
}
/// How far a stop moves the owner counter, on top of the one that a signature uses up.
pub const SKIP: u64 = 1 << 32;
pub const SET_RULES: u8 = 1; pub const SET_RECIPIENT: u8 = 2; pub const WITHDRAW: u8 = 3; pub const CLOSE: u8 = 4; pub const STOP: u8 = 5;
pub const RESUME: u8 = 6; pub const APPROVE: u8 = 7; pub const PAY: u8 = 16; pub const REQUEST: u8 = 17;

#[derive(Clone, Debug, PartialEq)]
pub struct Rules { pub agent: [u8; 32], pub stop_hash: [u8; 32], pub min: u64, pub max: u64, pub day: u64, pub recipient_day: u64, pub end: i64, pub listed_only: u8, pub running: u8 }
impl Rules {
    pub fn bytes(&self) -> Vec<u8> {
        let mut b = [self.agent, self.stop_hash].concat();
        for n in [self.min, self.max, self.day, self.recipient_day, self.end as u64] { b.extend(n.to_le_bytes()) }
        b.extend([self.listed_only, self.running]); b
    }
    pub fn read(d: &[u8]) -> Self { Rules { agent: b32(d, 0), stop_hash: b32(d, 32), min: u64_at(d, 64), max: u64_at(d, 72), day: u64_at(d, 80), recipient_day: u64_at(d, 88), end: u64_at(d, 96) as i64, listed_only: d[104], running: d[105] } }
}
#[derive(Clone, Debug, PartialEq)]
pub struct Record { pub counter: u64, pub agent_counter: u64, pub owner: [u8; 32], pub origin: [u8; 32], pub rules: Rules, pub latest: i64 }

#[derive(Clone)]
pub struct Ask { pub to: Address, pub amount: u64, pub until: i64, pub reason: [u8; 32], pub id: u64 }
impl Ask { pub fn body(&self) -> Vec<u8> { [self.to.as_ref(), &self.amount.to_le_bytes(), &self.until.to_le_bytes(), &self.reason, &self.id.to_le_bytes()].concat() } }

pub fn pda(p: &Address, seeds: &[&[u8]]) -> Address { Address::find_program_address(seeds, p).0 }
pub fn key_of(p: &Address, hash: &[u8; 32]) -> Address { pda(p, &[b"key", hash]) }
pub fn vault_of(p: &Address, owner: &[u8; 32], index: u32) -> Address { pda(p, &[b"guard", owner, &index.to_le_bytes()]) }
pub fn tally_of(p: &Address, vault: &Address, to: &Address) -> Address { pda(p, &[b"to", vault.as_ref(), to.as_ref()]) }
pub fn request_of(p: &Address, vault: &Address, body: &[u8]) -> Address { pda(p, &[b"request", vault.as_ref(), &sha(&[body])]) }
pub fn stop_hash(p: &Address, vault: &Address, origin: &[u8; 32], code: &[u8; 32]) -> [u8; 32] { sha(&[b"pq402-guard/stop", p.as_ref(), vault.as_ref(), origin, code]) }
pub fn budget(units: u32) -> Instruction { Instruction { program_id: "ComputeBudget111111111111111111111111111111".parse().unwrap(), accounts: vec![], data: [&[2u8][..], &units.to_le_bytes()].concat() } }

pub struct Env { pub svm: LiteSVM, pub payer: Keypair, pub program: Address, pub size: usize, pub cu: u64, pub logs: Vec<String> }
pub fn program_bytes() -> Vec<u8> {
    let path = std::env::var("GUARD_SO").unwrap_or(concat!(env!("CARGO_MANIFEST_DIR"), "/../program/target/deploy/pq_guard.so").into());
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}. Run program/build.sh first."))
}
const W: fn(Address) -> AccountMeta = |a| AccountMeta::new(a, false);
const R: fn(Address) -> AccountMeta = |a| AccountMeta::new_readonly(a, false);

impl Env {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self { Self::on_chain(1, PROGRAM) }
    /// `chain` picks the slot hashes, so two values stand for two clusters.
    pub fn on_chain(chain: u64, program: [u8; 32]) -> Self {
        let mut svm = LiteSVM::new();
        svm.add_program(program, &program_bytes()).unwrap();
        let mut e = Env { svm, payer: Keypair::new(), program: program.into(), size: 0, cu: 0, logs: vec![] };
        e.fund(e.payer.pubkey(), 1_000_000 * SOL);
        e.svm.set_sysvar(&SlotHashes::new(&[(999, Hash::new_from_array(sha(&[b"slot hash", &chain.to_le_bytes()])))]));
        e.at(T0);
        e
    }
    /// Sets the chain's clock.
    pub fn at(&mut self, t: i64) { let mut c: solana_clock::Clock = self.svm.get_sysvar(); c.slot = 1000; c.unix_timestamp = t; self.svm.set_sysvar(&c); }
    pub fn now(&self) -> i64 { self.svm.get_sysvar::<solana_clock::Clock>().unix_timestamp }

    pub fn send(&mut self, ix: &[Instruction]) -> Result<u64, String> { self.run(ix, &[], false) }
    pub fn send_with(&mut self, ix: &[Instruction], more: &[&Keypair]) -> Result<u64, String> { self.run(ix, more, false) }
    /// Without the packet limit, for combinations that only another program could make.
    pub fn send_big(&mut self, ix: &[Instruction]) -> Result<u64, String> { self.run(ix, &[], true) }
    fn run(&mut self, ix: &[Instruction], more: &[&Keypair], big: bool) -> Result<u64, String> {
        self.svm.expire_blockhash();
        let ix = [&[budget(1_400_000)], ix].concat();
        let m = Message::new_with_blockhash(&ix, Some(&self.payer.pubkey()), &self.svm.latest_blockhash());
        let signers: Vec<&Keypair> = [&self.payer].into_iter().chain(more.iter().copied()).collect();
        let tx = VersionedTransaction::try_new(VersionedMessage::Legacy(m), &signers).map_err(|e| format!("{e:?}"))?;
        self.size = bincode::serialize(&tx).unwrap().len();
        assert!(big || self.size <= PACKET, "a transaction of {} bytes", self.size);
        let (r, meta) = match self.svm.send_transaction(tx) { Ok(m) => (Ok(m.compute_units_consumed), m), Err(e) => (Err(format!("{:?}", e.err)), e.meta) };
        self.cu = meta.compute_units_consumed; self.logs = meta.logs;
        r
    }
    pub fn ok(&mut self, ix: Instruction) -> u64 { let r = self.send(&[ix]); r.unwrap_or_else(|e| panic!("{e}\n{}", self.logs.join("\n"))) }
    /// Expects a refusal with `code`, its line in the log, and that no account changed.
    pub fn no(&mut self, ix: Instruction, code: u32) {
        let look = |e: &Env| ix.accounts.iter().filter(|a| a.pubkey != e.payer.pubkey()).map(|a| (a.pubkey, e.svm.get_account(&a.pubkey))).collect::<Vec<_>>();
        let before = look(self);
        match self.run(std::slice::from_ref(&ix), &[], true) {
            Ok(_) => panic!("accepted, wanted {code}"),
            Err(e) => assert!(e.contains(&custom(code)), "refused with {e}, wanted {code}"),
        }
        assert!(self.logs.iter().any(|l| l.contains(&format!("REFUSED {code}: "))), "no reason in the log");
        assert_eq!(before, look(self), "a refused transaction changed an account");
    }

    pub fn balance(&self, a: &Address) -> u64 { self.svm.get_balance(a).unwrap_or(0) }
    pub fn rent(&self, len: usize) -> u64 { self.svm.minimum_balance_for_rent_exemption(len) }
    pub fn data(&self, a: &Address) -> Vec<u8> { self.svm.get_account(a).map(|x| x.data).unwrap_or_default() }
    pub fn put(&mut self, at: Address, owner: Address, lamports: u64, data: Vec<u8>, executable: bool) { self.svm.set_account_no_checks(at, Account { lamports, data, owner, executable, rent_epoch: u64::MAX }.into()); }
    pub fn fund(&mut self, a: Address, lamports: u64) { self.put(a, Address::default(), lamports, vec![], false) }
    pub fn record(&self, vault: &Address) -> Record {
        let a = self.svm.get_account(vault).expect("vault");
        assert_eq!((a.owner, a.data.len(), &a.data[..8]), (self.program, VAULT_LEN, &b"PQGUARD1"[..]));
        let d = &a.data;
        Record { counter: u64_at(d, 8), agent_counter: u64_at(d, 16), owner: b32(d, 24), origin: b32(d, 56), rules: Rules::read(&d[88..194]), latest: u64_at(d, 200) as i64 }
    }

    // Unsigned building blocks.
    pub fn ix(&self, accounts: Vec<AccountMeta>, tag: u8, parts: &[&[u8]]) -> Instruction { Instruction { program_id: self.program, accounts, data: [&[tag][..], &parts.concat()].concat() } }
    pub fn payer_meta(&self) -> AccountMeta { AccountMeta::new(self.payer.pubkey(), true) }
    pub fn transfer(&self, from: &Address, to: &Address, lamports: u64) -> Instruction {
        Instruction { program_id: Address::default(), accounts: vec![AccountMeta::new(*from, true), W(*to)], data: [&2u32.to_le_bytes()[..], &lamports.to_le_bytes()].concat() }
    }
    pub fn add_key(&self, public: &[u8]) -> Instruction { self.ix(vec![self.payer_meta(), W(key_of(&self.program, &sha(&[public]))), R(Address::default())], 0, &[public]) }
    pub fn create(&self, owner: &[u8; 32], index: u32) -> Instruction {
        self.ix(vec![self.payer_meta(), W(vault_of(&self.program, owner, index)), R(key_of(&self.program, owner)), R(Address::default())], 1, &[&network(), owner, &index.to_le_bytes()])
    }
    pub fn deposit(&self, v: &Address, n: u64) -> Instruction { self.ix(vec![self.payer_meta(), W(*v), R(Address::default())], 13, &[&n.to_le_bytes()]) }
    pub fn stop_code(&self, v: &Address, code: &[u8; 32]) -> Instruction { self.ix(vec![W(*v)], 7, &[code]) }
    pub fn clear(&self, request: &Address, refund: &Address) -> Instruction { self.ix(vec![W(*request), W(*refund)], 12, &[]) }

    /// The message for `action`, with the vault's current counter, good for 100 seconds.
    pub fn msg(&self, v: &Address, k: &Key, action: u8, body: &[u8]) -> Msg {
        let r = self.record(v);
        let mut domain = [0; 24]; domain[..14].copy_from_slice(b"pq402-guard/v1");
        Msg { domain, action, network: network(), program: self.program.to_bytes(), vault: v.to_bytes(), origin: r.origin, key: k.hash(), counter: if action >= 16 { r.agent_counter } else { r.counter }, until: self.now() + 100, body: body.to_vec() }
    }
    /// The instruction that carries `m`, with whatever signature. `m` decides counter, until and body, so tests can lie in either place.
    pub fn carry(&self, v: &Address, signer: &[u8; 32], m: &Msg, sig: &[u8]) -> Instruction {
        let p = &self.program; let key = R(key_of(p, signer)); let sys = R(Address::default());
        let end = [&m.counter.to_le_bytes()[..], &m.until.to_le_bytes(), sig].concat();
        let to = |o: usize| Address::from(b32(&m.body, o));
        match m.action {
            SET_RULES => { let a = b32(&m.body, 0); self.ix(vec![W(*v), key.clone(), if a == Z { key } else { R(key_of(p, &a)) }], 2, &[&m.body, &end]) }
            SET_RECIPIENT => self.ix(vec![self.payer_meta(), W(*v), key, W(tally_of(p, v, &to(0))), sys], 3, &[&m.body, &end]),
            WITHDRAW => self.ix(vec![W(*v), key, W(to(0))], 4, &[&m.body[32..], &end]),
            CLOSE => self.ix(vec![W(*v), key, W(to(0))], 5, &[&end]),
            STOP => self.ix(vec![W(*v), key], 6, &[&end]),
            RESUME => self.ix(vec![W(*v), key], 8, &[&m.body, &end]),
            APPROVE => self.ix(vec![W(*v), key, W(to(0)), W(to(32))], 11, &[&m.counter.to_le_bytes(), sig]),
            PAY => self.ix(vec![self.payer_meta(), W(*v), key, W(to(0)), W(tally_of(p, v, &to(0))), sys], 9, &[&m.body[32..], &end]),
            REQUEST => self.ix(vec![self.payer_meta(), R(*v), key, W(request_of(p, v, &m.body)), sys], 10, &[&m.body, sig]),
            _ => unreachable!(),
        }
    }
    pub fn signed(&self, v: &Address, k: &Key, m: &Msg) -> Instruction { self.carry(v, &k.hash(), m, &k.sign(&m.digest())) }
    pub fn act(&self, v: &Address, k: &Key, action: u8, body: &[u8]) -> Instruction { self.signed(v, k, &self.msg(v, k, action, body)) }

    pub fn set_rules(&self, v: &Address, k: &Key, r: &Rules) -> Instruction { self.act(v, k, SET_RULES, &r.bytes()) }
    pub fn set_recipient(&self, v: &Address, k: &Key, to: &Address, status: u8) -> Instruction { self.act(v, k, SET_RECIPIENT, &[to.as_ref(), &[status]].concat()) }
    pub fn withdraw(&self, v: &Address, k: &Key, to: &Address, n: u64) -> Instruction { self.act(v, k, WITHDRAW, &[to.as_ref(), &n.to_le_bytes()].concat()) }
    pub fn close(&self, v: &Address, k: &Key, to: &Address) -> Instruction { self.act(v, k, CLOSE, to.as_ref()) }
    pub fn stop(&self, v: &Address, k: &Key) -> Instruction { self.act(v, k, STOP, &[]) }
    pub fn resume(&self, v: &Address, k: &Key, new_stop: &[u8; 32]) -> Instruction { self.act(v, k, RESUME, new_stop) }
    pub fn pay(&self, v: &Address, k: &Key, to: &Address, n: u64) -> Instruction { self.act(v, k, PAY, &[to.as_ref(), &n.to_le_bytes(), &Z].concat()) }
    pub fn ask(&self, v: &Address, k: &Key, a: &Ask) -> Instruction { let mut m = self.msg(v, k, REQUEST, &a.body()); m.counter = 0; m.until = a.until; self.signed(v, k, &m) }
    pub fn approve_msg(&self, v: &Address, k: &Key, a: &Ask) -> Msg { let b = a.body(); let mut m = self.msg(v, k, APPROVE, &[request_of(&self.program, v, &b).as_ref(), &b[..]].concat()); m.until = a.until; m }
    pub fn approve(&self, v: &Address, k: &Key, a: &Ask) -> Instruction { self.signed(v, k, &self.approve_msg(v, k, a)) }

    /// A new vault with `deposit` above its rent minimum, still stopped and without an agent.
    pub fn bare(&mut self, owner: &Key, index: u32, deposit: u64) -> Address {
        let v = vault_of(&self.program, &owner.hash(), index);
        if self.data(&key_of(&self.program, &owner.hash())).is_empty() { self.ok(self.add_key(&owner.public)); }
        self.ok(self.create(&owner.hash(), index));
        if deposit > 0 { self.ok(self.deposit(&v, deposit)); }
        v
    }
}

/// The usual cast: a vault with 1 SOL, an agent, a shop that is listed, a stop code, and the rules of the demo.
pub struct Cast { pub e: Env, pub owner: Key, pub agent: Key, pub v: Address, pub shop: Address, pub code: [u8; 32], pub rules: Rules }
pub fn cast() -> Cast {
    let mut e = Env::new();
    let (owner, agent, shop, code) = (Key::new(), Key::new(), wallet(), [42; 32]);
    e.fund(shop, SOL);
    let v = e.bare(&owner, 0, SOL);
    e.ok(e.add_key(&agent.public));
    e.ok(e.set_recipient(&v, &owner, &shop, 1));
    let origin = e.record(&v).origin;
    let rules = Rules { agent: agent.hash(), stop_hash: stop_hash(&e.program, &v, &origin, &code), min: MILLI, max: 10 * MILLI, day: 50 * MILLI, recipient_day: 50 * MILLI, end: T0 + 7 * DAY, listed_only: 1, running: 1 };
    e.ok(e.set_rules(&v, &owner, &rules));
    Cast { e, owner, agent, v, shop, code, rules }
}
