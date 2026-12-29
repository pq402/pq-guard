//! Account layouts. Integers are little-endian. Only this program writes these accounts, and it writes a magic only after it
//! has derived the address, so owner, magic and length identify each kind.
//!
//! Key, at PDA ["key", SHA-256 of the public key]. 5,168 bytes. The same for everyone, never changed, never closed.
//!   0 8 magic | 8 8 zero | 16 32 SHA-256 of the public key | 48 5120 prepared form of the key
//!
//! Vault, at PDA ["guard", SHA-256 of the owner's public key, index u32]. 432 bytes. Never deleted: its counters must not start again.
//!   0 8 magic | 8 8 owner counter | 16 8 agent counter | 24 32 owner key hash | 56 32 origin | 88 106 rules | 194 6 zero
//!   200 8 latest second seen | 208 208 spending window | 416 4 index | 420 12 zero
//!
//! Recipient, at PDA ["to", vault, recipient]. 288 bytes. Never deleted: its window must not start again.
//!   0 8 magic | 8 1 status: 0 not listed, 1 listed, 2 blocked | 9 7 zero | 16 32 vault | 48 32 recipient | 80 208 spending window
//!
//! Request, at PDA ["request", vault, SHA-256 of its body]. 176 bytes. Deleted only after its last second, when no approval can work.
//!   0 8 magic | 8 1 paid | 9 7 zero | 16 32 vault | 48 32 who paid the rent | 80 88 body | 168 8 zero
//!
//! Spending window, 208 bytes: 0 8 newest hour (Unix time / 3600) | 8 200 what was spent in 25 hours, hour h at 8 + 8 * (h mod 25)
use crate::error::GuardError;
use pinocchio::{error::ProgramError, AccountView, Address};
use pq402_falcon512::PREPARED_KEY_LEN;

pub const KEY_SEED: &[u8] = b"key";
pub const VAULT_SEED: &[u8] = b"guard";
pub const RECIPIENT_SEED: &[u8] = b"to";
pub const REQUEST_SEED: &[u8] = b"request";
const KEY_MAGIC: &[u8; 8] = b"PQGKEY_1";
const VAULT_MAGIC: &[u8; 8] = b"PQGUARD1";
const RECIPIENT_MAGIC: &[u8; 8] = b"PQGTO__1";
const REQUEST_MAGIC: &[u8; 8] = b"PQGREQ_1";
pub const KEY_LEN: usize = 48 + PREPARED_KEY_LEN;
pub const VAULT_LEN: usize = 432;
pub const RECIPIENT_LEN: usize = 288;
pub const REQUEST_LEN: usize = 176;
pub const RULES_LEN: usize = 106;
pub const BODY_LEN: usize = 88;

pub fn bytes32(d: &[u8], at: usize) -> [u8; 32] { let mut o = [0; 32]; o.copy_from_slice(&d[at..at + 32]); o }
pub fn u64_at(d: &[u8], at: usize) -> u64 { let mut o = [0; 8]; o.copy_from_slice(&d[at..at + 8]); u64::from_le_bytes(o) }
pub fn i64_at(d: &[u8], at: usize) -> i64 { u64_at(d, at) as i64 }

fn check(program_id: &Address, account: &AccountView, magic: &[u8; 8], len: usize, e: GuardError) -> Result<(), ProgramError> {
    if !account.owned_by(program_id) { return Err(e.into()); }
    let d = account.try_borrow()?;
    if d.len() != len || &d[..8] != magic { return Err(e.into()); }
    Ok(())
}

// Keys.

pub fn store_key_head(d: &mut [u8], hash: &[u8; 32]) {
    d[..8].copy_from_slice(KEY_MAGIC);
    d[16..48].copy_from_slice(hash);
}
pub fn prepared(d: &[u8]) -> Result<&[u8; PREPARED_KEY_LEN], ProgramError> { d.get(48..).and_then(|k| k.try_into().ok()).ok_or(ProgramError::AccountDataTooSmall) }
pub fn prepared_mut(d: &mut [u8]) -> Result<&mut [u8; PREPARED_KEY_LEN], ProgramError> { d.get_mut(48..).and_then(|k| k.try_into().ok()).ok_or(ProgramError::AccountDataTooSmall) }
/// Checks that `account` holds the key with this hash.
pub fn check_key(program_id: &Address, account: &AccountView, hash: &[u8; 32]) -> Result<(), ProgramError> {
    check(program_id, account, KEY_MAGIC, KEY_LEN, GuardError::WrongKeyAccount)?;
    if &bytes32(&account.try_borrow()?, 16) != hash { return Err(GuardError::WrongKeyAccount.into()); }
    Ok(())
}

// Rules. The owner signs these 106 bytes as they are.

///   0 32 SHA-256 of the agent's public key, or zero for no agent
///   32 32 hash of the stop code, or zero for none
///   64 8 least per payment | 72 8 most per payment | 80 8 most in any 24 hours | 88 8 most per recipient in any 24 hours
///   96 8 last second in which the agent can pay | 104 1 only listed recipients | 105 1 running
#[derive(Clone)]
pub struct Rules {
    pub agent: [u8; 32],
    pub stop_hash: [u8; 32],
    pub min_payment: u64,
    pub max_payment: u64,
    pub max_day: u64,
    pub max_recipient_day: u64,
    pub end: i64,
    pub listed_only: bool,
    pub running: bool,
}

impl Rules {
    pub fn parse(d: &[u8; RULES_LEN]) -> Result<Self, ProgramError> {
        if d[104] > 1 || d[105] > 1 { return Err(GuardError::BadRules.into()); }
        Ok(Rules {
            agent: bytes32(d, 0), stop_hash: bytes32(d, 32), min_payment: u64_at(d, 64), max_payment: u64_at(d, 72), max_day: u64_at(d, 80),
            max_recipient_day: u64_at(d, 88), end: i64_at(d, 96), listed_only: d[104] == 1, running: d[105] == 1,
        })
    }
    pub fn bytes(&self) -> [u8; RULES_LEN] {
        let mut d = [0; RULES_LEN];
        d[..32].copy_from_slice(&self.agent);
        d[32..64].copy_from_slice(&self.stop_hash);
        for (at, n) in [(64, self.min_payment), (72, self.max_payment), (80, self.max_day), (88, self.max_recipient_day), (96, self.end as u64)] {
            d[at..at + 8].copy_from_slice(&n.to_le_bytes());
        }
        d[104] = self.listed_only as u8;
        d[105] = self.running as u8;
        d
    }
}

// The rolling 24 hours.

const HOUR: i64 = 3600;
const BUCKETS: usize = 25;
pub const WINDOW_LEN: usize = 8 + 8 * BUCKETS;

/// What was spent in the current clock hour and each of the 24 before it. A payment counts for at least 24 hours and at most 25,
/// so no stretch of 24 hours, wherever it starts, can hold more than the limit. There is no reset to wait for.
#[derive(Clone)]
pub struct Window { newest: i64, spent: [u64; BUCKETS] }

impl Window {
    fn load(d: &[u8]) -> Self {
        let mut w = Window { newest: i64_at(d, 0), spent: [0; BUCKETS] };
        for (i, s) in w.spent.iter_mut().enumerate() { *s = u64_at(d, 8 + 8 * i); }
        w
    }
    fn store(&self, d: &mut [u8]) {
        d[..8].copy_from_slice(&self.newest.to_le_bytes());
        for (i, s) in self.spent.iter().enumerate() { d[8 + 8 * i..16 + 8 * i].copy_from_slice(&s.to_le_bytes()); }
    }
    /// Books `amount` at `now` if the total stays within `limit`. `now` must not be negative.
    pub fn spend(&mut self, now: i64, amount: u64, limit: u64, over: GuardError) -> Result<(), ProgramError> {
        let hour = now / HOUR;
        // An hour that has gone by drops out. If the clock went back, nothing drops out and the newest hour is used.
        let mut gone = 0;
        while self.newest < hour && gone < BUCKETS {
            self.newest += 1;
            gone += 1;
            self.spent[self.newest as usize % BUCKETS] = 0;
        }
        self.newest = self.newest.max(hour);
        let mut total = amount;
        for s in self.spent {
            // A sum that does not fit into 64 bits is above every limit.
            total = match total.checked_add(s) { Some(t) if t <= limit => t, _ => return Err(over.into()) };
        }
        self.spent[self.newest as usize % BUCKETS] += amount;
        Ok(())
    }
}

// Vault.

pub struct Vault {
    pub nonce: u64,
    pub agent_nonce: u64,
    pub owner: [u8; 32],
    pub origin: [u8; 32],
    pub rules: Rules,
    pub latest: i64,
    pub window: Window,
    pub index: [u8; 4],
}

impl Vault {
    pub fn new(owner: [u8; 32], origin: [u8; 32], index: [u8; 4]) -> Result<Self, ProgramError> {
        Ok(Vault { nonce: 0, agent_nonce: 0, owner, origin, rules: Rules::parse(&[0; RULES_LEN])?, latest: 0, window: Window { newest: 0, spent: [0; BUCKETS] }, index })
    }
    #[inline(never)]
    pub fn load(program_id: &Address, account: &AccountView) -> Result<Self, ProgramError> {
        check(program_id, account, VAULT_MAGIC, VAULT_LEN, GuardError::NotAVault)?;
        let d = account.try_borrow()?;
        let rules: &[u8; RULES_LEN] = d[88..88 + RULES_LEN].try_into().map_err(|_| ProgramError::InvalidAccountData)?;
        Ok(Vault {
            nonce: u64_at(&d, 8), agent_nonce: u64_at(&d, 16), owner: bytes32(&d, 24), origin: bytes32(&d, 56), rules: Rules::parse(rules)?,
            latest: i64_at(&d, 200), window: Window::load(&d[208..208 + WINDOW_LEN]), index: [d[416], d[417], d[418], d[419]],
        })
    }
    #[inline(never)]
    pub fn store(&self, account: &mut AccountView) -> Result<(), ProgramError> {
        let mut d = account.try_borrow_mut()?;
        d[..8].copy_from_slice(VAULT_MAGIC);
        d[8..16].copy_from_slice(&self.nonce.to_le_bytes());
        d[16..24].copy_from_slice(&self.agent_nonce.to_le_bytes());
        d[24..56].copy_from_slice(&self.owner);
        d[56..88].copy_from_slice(&self.origin);
        d[88..88 + RULES_LEN].copy_from_slice(&self.rules.bytes());
        d[200..208].copy_from_slice(&self.latest.to_le_bytes());
        self.window.store(&mut d[208..208 + WINDOW_LEN]);
        d[416..420].copy_from_slice(&self.index);
        Ok(())
    }
    /// Uses up the owner counter's current value, and with it every owner signature made for it.
    pub fn bump(&mut self) -> Result<(), ProgramError> { self.nonce = self.nonce.checked_add(1).ok_or(GuardError::Overflow)?; Ok(()) }
    /// After a stop. A step of one could reach the counter of a signature that the owner made ahead of time, and bring that to life. This step leaves
    /// those behind. It does not help an owner who signed for exactly this far ahead, because somebody lied about the counter.
    pub fn skip(&mut self) -> Result<(), ProgramError> { self.nonce = self.nonce.checked_add(1 << 32).ok_or(GuardError::Overflow)?; Ok(()) }
}

// Recipient.

pub struct Recipient { pub status: u8, pub window: Window }

impl Recipient {
    pub fn load(program_id: &Address, account: &AccountView, vault: &Address, to: &[u8; 32]) -> Result<Self, ProgramError> {
        check(program_id, account, RECIPIENT_MAGIC, RECIPIENT_LEN, GuardError::WrongAddress)?;
        let d = account.try_borrow()?;
        if d[16..48] != *vault.as_ref() || &d[48..80] != to { return Err(GuardError::WrongAddress.into()); }
        Ok(Recipient { status: d[8], window: Window::load(&d[80..80 + WINDOW_LEN]) })
    }
    pub fn store(&self, account: &mut AccountView) -> Result<(), ProgramError> {
        let mut d = account.try_borrow_mut()?;
        d[8] = self.status;
        self.window.store(&mut d[80..80 + WINDOW_LEN]);
        Ok(())
    }
    /// Fills in a new account. Its window and status are zero.
    pub fn init(account: &mut AccountView, vault: &Address, to: &[u8; 32]) -> Result<(), ProgramError> {
        let mut d = account.try_borrow_mut()?;
        d[..8].copy_from_slice(RECIPIENT_MAGIC);
        d[16..48].copy_from_slice(vault.as_ref());
        d[48..80].copy_from_slice(to);
        Ok(())
    }
}

// Request.

pub struct Request { pub paid: bool, pub vault: [u8; 32], pub payer: [u8; 32], pub body: [u8; BODY_LEN] }

impl Request {
    pub fn recipient(&self) -> [u8; 32] { bytes32(&self.body, 0) }
    pub fn amount(&self) -> u64 { u64_at(&self.body, 32) }
    pub fn until(&self) -> i64 { i64_at(&self.body, 40) }
    pub fn load(program_id: &Address, account: &AccountView) -> Result<Self, ProgramError> {
        check(program_id, account, REQUEST_MAGIC, REQUEST_LEN, GuardError::WrongRequest)?;
        let d = account.try_borrow()?;
        let mut body = [0; BODY_LEN];
        body.copy_from_slice(&d[80..80 + BODY_LEN]);
        Ok(Request { paid: d[8] != 0, vault: bytes32(&d, 16), payer: bytes32(&d, 48), body })
    }
    pub fn store(&self, account: &mut AccountView) -> Result<(), ProgramError> {
        let mut d = account.try_borrow_mut()?;
        d[..8].copy_from_slice(REQUEST_MAGIC);
        d[8] = self.paid as u8;
        d[16..48].copy_from_slice(&self.vault);
        d[48..80].copy_from_slice(&self.payer);
        d[80..80 + BODY_LEN].copy_from_slice(&self.body);
        Ok(())
    }
}
