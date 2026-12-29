//! What the Falcon keys sign. Every message has the same 233-byte layout, and the key signs its SHA-256.
//!
//!   0    24  domain and version
//!   24    1  action. 1 to 7 are the owner's, 16 and 17 the agent's
//!   25   32  network: genesis hash of the cluster this program was built for
//!   57   32  program id
//!   89   32  vault address
//!   121  32  origin: drawn from the chain's own history when the vault was created
//!   153  32  SHA-256 of the signing public key
//!   185   8  counter: the vault's owner counter, or its agent counter. Zero for a request
//!   193   8  last second (Unix time) in which the signature is good
//!   201  32  SHA-256 of the body
//!
//! Bodies, by action. Each has one fixed length.
//!   1 set rules      the 106 bytes of `Rules` (state.rs)
//!   2 set recipient  recipient 32, status 1
//!   3 withdraw       recipient 32, amount 8
//!   4 close          recipient 32
//!   5 stop           nothing
//!   6 resume         new stop-code hash 32
//!   7 approve        request address 32, then the request's 88-byte body
//!   16 pay           recipient 32, amount 8, reference 32
//!   17 request       recipient 32, amount 8, last second 8, reason 32, id 8
use crate::state::Vault;
use pinocchio::Address;
use solana_sha256_hasher::hashv;

pub const DOMAIN: &[u8; 24] = b"pq402-guard/v1\0\0\0\0\0\0\0\0\0\0";

/// The cluster this build is for, as its genesis hash. Set GUARD_GENESIS_HASH when building for a local validator.
/// The default is the Solana test network (devnet).
pub const NETWORK: Address = Address::from_str_const(match option_env!("GUARD_GENESIS_HASH") {
    Some(h) => h,
    None => "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG",
});

/// Test SOL only: a Mainnet build does not compile.
const _: () = {
    let mainnet = Address::from_str_const("5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d").to_bytes();
    let here = NETWORK.to_bytes();
    let (mut i, mut same) = (0, true);
    while i < 32 {
        same = same && here[i] == mainnet[i];
        i += 1;
    }
    assert!(!same, "this program must not be built for Mainnet");
};

#[repr(u8)]
#[derive(Clone, Copy)]
pub enum Action { SetRules = 1, SetRecipient = 2, Withdraw = 3, Close = 4, Stop = 5, Resume = 6, Approve = 7, Pay = 16, Request = 17 }

#[allow(clippy::too_many_arguments)]
pub fn digest(program_id: &Address, address: &Address, v: &Vault, key: &[u8; 32], action: Action, nonce: u64, until: i64, body: &[&[u8]]) -> [u8; 32] {
    let body = hashv(body).to_bytes();
    hashv(&[DOMAIN, &[action as u8], NETWORK.as_ref(), program_id.as_ref(), address.as_ref(), &v.origin, key, &nonce.to_le_bytes(), &until.to_le_bytes(), &body]).to_bytes()
}
