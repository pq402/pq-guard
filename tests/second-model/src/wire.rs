//! The byte formats of INTERFACE.md, written from that document only.
use sha2::{Digest, Sha256};
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};

pub const SIG: usize = 666;
pub const PK: usize = 897;
pub const GENESIS_B58: &str = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG"; // Devnet, public
pub const SYSTEM: Address = Address::new_from_array([0; 32]);
pub const DAY: i64 = 86_400;
pub const MAX_AHEAD: i64 = 172_800;

pub fn genesis() -> [u8; 32] {
    GENESIS_B58.parse::<Address>().unwrap().to_bytes()
}
pub fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rules {
    pub agent: [u8; 32],
    pub stop: [u8; 32],
    pub min: u64,
    pub max: u64,
    pub day: u64,
    pub per_to: u64,
    pub end: i64,
    pub only_listed: u8,
    pub running: u8,
}
impl Rules {
    pub const ZERO: Rules =
        Rules { agent: [0; 32], stop: [0; 32], min: 0, max: 0, day: 0, per_to: 0, end: 0, only_listed: 0, running: 0 };
    pub fn bytes(&self) -> [u8; 106] {
        let mut o = [0u8; 106];
        o[..32].copy_from_slice(&self.agent);
        o[32..64].copy_from_slice(&self.stop);
        o[64..72].copy_from_slice(&self.min.to_le_bytes());
        o[72..80].copy_from_slice(&self.max.to_le_bytes());
        o[80..88].copy_from_slice(&self.day.to_le_bytes());
        o[88..96].copy_from_slice(&self.per_to.to_le_bytes());
        o[96..104].copy_from_slice(&self.end.to_le_bytes());
        o[104] = self.only_listed;
        o[105] = self.running;
        o
    }
    pub fn read(b: &[u8]) -> Rules {
        Rules {
            agent: b[..32].try_into().unwrap(),
            stop: b[32..64].try_into().unwrap(),
            min: u64at(b, 64),
            max: u64at(b, 72),
            day: u64at(b, 80),
            per_to: u64at(b, 88),
            end: u64at(b, 96) as i64,
            only_listed: b[104],
            running: b[105],
        }
    }
}
pub fn u64at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

/// Signed actions
pub const A_RULES: u8 = 1;
pub const A_RECIPIENT: u8 = 2;
pub const A_WITHDRAW: u8 = 3;
pub const A_CLOSE: u8 = 4;
pub const A_STOP: u8 = 5;
pub const A_RESUME: u8 = 6;
pub const A_APPROVE: u8 = 7;
pub const A_PAY: u8 = 16;
pub const A_REQUEST: u8 = 17;

#[derive(Clone, Debug)]
pub struct Msg {
    pub action: u8,
    pub genesis: [u8; 32],
    pub program: Address,
    pub vault: Address,
    pub origin: [u8; 32],
    pub signer: [u8; 32],
    pub counter: u64,
    pub until: i64,
    pub body: Vec<u8>,
}
impl Msg {
    pub fn bytes(&self) -> [u8; 233] {
        let mut o = [0u8; 233];
        o[..14].copy_from_slice(b"pq402-guard/v1");
        o[24] = self.action;
        o[25..57].copy_from_slice(&self.genesis);
        o[57..89].copy_from_slice(self.program.as_ref());
        o[89..121].copy_from_slice(self.vault.as_ref());
        o[121..153].copy_from_slice(&self.origin);
        o[153..185].copy_from_slice(&self.signer);
        o[185..193].copy_from_slice(&self.counter.to_le_bytes());
        o[193..201].copy_from_slice(&self.until.to_le_bytes());
        o[201..].copy_from_slice(&sha(&[&self.body]));
        o
    }
    pub fn digest(&self) -> [u8; 32] {
        sha(&[&self.bytes()])
    }
}

pub fn key_pda(p: &Address, hash: &[u8; 32]) -> Address {
    Address::find_program_address(&[b"key", hash], p).0
}
pub fn vault_pda(p: &Address, owner: &[u8; 32], index: u32) -> Address {
    Address::find_program_address(&[b"guard", owner, &index.to_le_bytes()], p).0
}
pub fn to_pda(p: &Address, v: &Address, to: &Address) -> Address {
    Address::find_program_address(&[b"to", v.as_ref(), to.as_ref()], p).0
}
pub fn request_pda(p: &Address, v: &Address, body: &[u8]) -> Address {
    Address::find_program_address(&[b"request", v.as_ref(), &sha(&[body])], p).0
}
pub fn stop_hash(p: &Address, v: &Address, origin: &[u8; 32], code: &[u8; 32]) -> [u8; 32] {
    sha(&[b"pq402-guard/stop", p.as_ref(), v.as_ref(), origin, code])
}
pub fn request_body(to: &Address, amount: u64, last: i64, reason: &[u8; 32], id: u64) -> Vec<u8> {
    [to.as_ref(), &amount.to_le_bytes(), &last.to_le_bytes(), reason, &id.to_le_bytes()].concat()
}

pub fn sw(a: Address) -> AccountMeta {
    AccountMeta::new(a, true)
}
pub fn w(a: Address) -> AccountMeta {
    AccountMeta::new(a, false)
}
pub fn r(a: Address) -> AccountMeta {
    AccountMeta::new_readonly(a, false)
}
pub fn ix(p: &Address, tag: u8, data: &[&[u8]], accounts: Vec<AccountMeta>) -> Instruction {
    let mut d = vec![tag];
    for x in data {
        d.extend_from_slice(x);
    }
    Instruction { program_id: *p, accounts, data: d }
}
