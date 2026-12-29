//! An agent's vault on Solana. The program itself enforces what the agent can spend.
//!
//! The owner's Falcon-512 key makes the rules. The agent's Falcon-512 key pays within them. No Ed25519 key has any say: whoever
//! signs and pays for a transaction only carries it. See README.md for what that does and does not protect.
//!
//! Unaudited. Test SOL only.
#![no_std]

mod error;
mod message;
mod state;

use error::GuardError;
use message::{digest, Action, NETWORK};
use pinocchio::{
    cpi::{Seed, Signer},
    error::ProgramError,
    no_allocator, nostd_panic_handler, program_entrypoint,
    sysvars::{clock::Clock, get_sysvar, rent::Rent, slot_hashes::SLOTHASHES_ID, Sysvar},
    AccountView, Address, ProgramResult,
};
use pinocchio_system::instructions::{Allocate, Assign, Transfer};
use pq402_falcon512::{prepare_key, verify, PUBLIC_KEY_LEN, SIGNATURE_LEN};
use solana_sha256_hasher::hashv;
use state::*;

const SYSTEM_PROGRAM_ID: Address = Address::new_from_array([0; 32]);
/// A signature may be good for at most two days.
const MAX_AHEAD: i64 = 172_800;
const LISTED: u8 = 1;
const BLOCKED: u8 = 2;

program_entrypoint!(process_instruction, 10);
no_allocator!();
nostd_panic_handler!();

pub fn process_instruction(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let (tag, args) = data.split_first().ok_or(ProgramError::InvalidInstructionData)?;
    let a = Args(args);
    match tag {
        0 => add_key(program_id, accounts, a),
        1 => create(program_id, accounts, a),
        2 => set_rules(program_id, accounts, a),
        3 => set_recipient(program_id, accounts, a),
        4 => withdraw(program_id, accounts, a),
        5 => close(program_id, accounts, a),
        6 => stop(program_id, accounts, a),
        7 => stop_with_code(program_id, accounts, a),
        8 => resume(program_id, accounts, a),
        9 => pay(program_id, accounts, a),
        10 => request(program_id, accounts, a),
        11 => approve(program_id, accounts, a),
        12 => clear_request(program_id, accounts, a),
        13 => deposit(program_id, accounts, a),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

// Reading instruction data. Every length is exact, so nothing is ever ignored.

struct Args<'a>(&'a [u8]);

impl<'a> Args<'a> {
    fn take<const N: usize>(&mut self) -> Result<&'a [u8; N], ProgramError> {
        let (head, rest) = self.0.split_first_chunk::<N>().ok_or(ProgramError::InvalidInstructionData)?;
        self.0 = rest;
        Ok(head)
    }
    fn u64(&mut self) -> Result<u64, ProgramError> { self.take().map(|b| u64::from_le_bytes(*b)) }
    fn i64(&mut self) -> Result<i64, ProgramError> { self.take().map(|b| i64::from_le_bytes(*b)) }
    fn end(self) -> ProgramResult { if self.0.is_empty() { Ok(()) } else { Err(ProgramError::InvalidInstructionData) } }
}

/// The three fields that end most signed instructions: counter, last second, signature.
struct Signed<'a> { nonce: u64, until: i64, signature: &'a [u8; SIGNATURE_LEN] }

fn signed<'a>(mut a: Args<'a>) -> Result<Signed<'a>, ProgramError> {
    let s = Signed { nonce: a.u64()?, until: a.i64()?, signature: a.take()? };
    a.end()?;
    Ok(s)
}

// Shared checks.

fn require_payer(payer: &AccountView, system_program: &AccountView) -> ProgramResult {
    if !payer.is_signer() { return Err(ProgramError::MissingRequiredSignature); }
    require_writable(payer)?;
    if system_program.address() != &SYSTEM_PROGRAM_ID { return Err(ProgramError::IncorrectProgramId); }
    Ok(())
}

fn require_writable(account: &AccountView) -> ProgramResult { if account.is_writable() { Ok(()) } else { Err(GuardError::NotWritable.into()) } }

/// The cluster's clock, never negative.
fn clock() -> Result<i64, ProgramError> { Ok(Clock::get()?.unix_timestamp.max(0)) }

fn check_until(until: i64) -> ProgramResult {
    let now = clock()?;
    if now > until { return Err(GuardError::Expired.into()); }
    if until - now > MAX_AHEAD { return Err(GuardError::ExpiryTooFar.into()); }
    Ok(())
}

/// The owner agreed to exactly this. Uses up the counter: the caller must store `v`.
#[inline(never)]
fn owner_agrees(program_id: &Address, vault: &AccountView, v: &mut Vault, key: &AccountView, s: &Signed, action: Action, body: &[&[u8]]) -> ProgramResult {
    check_key(program_id, key, &v.owner)?;
    let d = digest(program_id, vault.address(), v, &v.owner, action, s.nonce, s.until, body);
    if !verify(s.signature, &d, prepared(&key.try_borrow()?)?) { return Err(GuardError::BadSignature.into()); }
    check_until(s.until)?;
    if s.nonce != v.nonce { return Err(GuardError::WrongNonce.into()); }
    v.bump()
}

/// The agent signed exactly this. The caller must check the counter.
#[inline(never)]
fn agent_agrees(program_id: &Address, vault: &AccountView, v: &Vault, key: &AccountView, s: &Signed, action: Action, body: &[&[u8]]) -> ProgramResult {
    if !v.rules.running { return Err(GuardError::Stopped.into()); }
    check_key(program_id, key, &v.rules.agent)?;
    let d = digest(program_id, vault.address(), v, &v.rules.agent, action, s.nonce, s.until, body);
    if !verify(s.signature, &d, prepared(&key.try_borrow()?)?) { return Err(GuardError::BadSignature.into()); }
    check_until(s.until)
}

/// For recipients that nobody has listed: only an address that an ordinary wallet can have, so that a typing mistake is less likely to
/// lose money. On the Ed25519 curve, system-owned, no data, not a program.
fn check_wallet(to: &AccountView) -> ProgramResult {
    if to.executable() || !to.owned_by(&SYSTEM_PROGRAM_ID) || !to.is_data_empty() || !to.address().is_on_curve() { return Err(GuardError::BadRecipient.into()); }
    Ok(())
}

/// Moves lamports out of the vault, which keeps its rent minimum.
fn send(vault: &mut AccountView, to: &mut AccountView, amount: u64) -> ProgramResult {
    require_writable(to)?;
    if vault.address() == to.address() { return Err(GuardError::BadRecipient.into()); }
    if amount == 0 { return Err(GuardError::ZeroAmount.into()); }
    let rent = Rent::get()?;
    let left = vault.lamports().checked_sub(amount).ok_or(GuardError::InsufficientFunds)?;
    if left < rent.try_minimum_balance(VAULT_LEN)? { return Err(GuardError::InsufficientFunds.into()); }
    let after = to.lamports().checked_add(amount).ok_or(GuardError::Overflow)?;
    if after < rent.try_minimum_balance(to.data_len())? { return Err(GuardError::RecipientBelowRent.into()); }
    vault.set_lamports(left);
    to.set_lamports(after);
    Ok(())
}

/// Makes a program account at a derived address. Works when someone has already sent lamports there, which would make the System
/// program's one-step CreateAccount fail.
fn create_account(program_id: &Address, payer: &AccountView, account: &AccountView, len: usize, seeds: &[Seed]) -> ProgramResult {
    if !account.owned_by(&SYSTEM_PROGRAM_ID) || !account.is_data_empty() { return Err(GuardError::AlreadyExists.into()); }
    require_writable(account)?;
    let missing = Rent::get()?.try_minimum_balance(len)?.saturating_sub(account.lamports());
    if missing > 0 { Transfer { from: payer, to: account, lamports: missing }.invoke()?; }
    let signer = [Signer::from(seeds)];
    Allocate { account, space: len as u64 }.invoke_signed(&signer)?;
    Assign { account, owner: program_id }.invoke_signed(&signer)
}

/// A value for this vault that no other chain has: the newest slot hash, which depends on the whole history of the cluster, and the
/// current slot. Every signature covers it, so it is worthless on another cluster, even for the same program id, address and counter.
/// A copy of this very account on another chain, as `solana-test-validator --clone` makes it, has the same value: never sign there with a real key.
fn origin(address: &Address) -> Result<[u8; 32], ProgramError> {
    let mut newest = [0u8; 48]; // entry count, slot, hash
    get_sysvar(&mut newest, &SLOTHASHES_ID, 0)?;
    if newest[..8] == [0; 8] { return Err(ProgramError::UnsupportedSysvar); }
    Ok(hashv(&[b"pq402-guard/origin", address.as_ref(), &newest[8..], &Clock::get()?.slot.to_le_bytes()]).to_bytes())
}

/// What the rules hold for a stop code: bound to this vault, so a code shown for one vault does nothing for another.
fn stop_hash(program_id: &Address, vault: &Address, v: &Vault, code: &[u8; 32]) -> [u8; 32] {
    hashv(&[b"pq402-guard/stop", program_id.as_ref(), vault.as_ref(), &v.origin, code]).to_bytes()
}

/// The tally account of one recipient. Makes it if it does not exist.
#[inline(never)]
fn open_recipient(program_id: &Address, payer: &AccountView, tally: &mut AccountView, vault: &Address, to: &[u8; 32]) -> Result<Recipient, ProgramError> {
    require_writable(tally)?;
    if tally.owned_by(&SYSTEM_PROGRAM_ID) {
        let (expected, bump) = Address::find_program_address(&[RECIPIENT_SEED, vault.as_ref(), to], program_id);
        if tally.address() != &expected { return Err(GuardError::WrongAddress.into()); }
        create_account(program_id, payer, tally, RECIPIENT_LEN, &[Seed::from(RECIPIENT_SEED), Seed::from(vault.as_ref()), Seed::from(to), Seed::from(core::slice::from_ref(&bump))])?;
        Recipient::init(tally, vault, to)?;
    }
    Recipient::load(program_id, tally, vault, to)
}

// Setting up. Anyone can do these, for anyone's key. They give no power over anything.

/// add_key(public_key [897])
/// accounts: payer (signer, writable), key (writable), system program
///
/// The account's address and content depend only on the public key, so it does not matter who makes it, and nobody can get in the way.
fn add_key(program_id: &Address, accounts: &mut [AccountView], mut a: Args) -> ProgramResult {
    let [payer, key, system_program] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
    let public_key = a.take::<PUBLIC_KEY_LEN>()?;
    a.end()?;
    require_payer(payer, system_program)?;
    let hash = hashv(&[public_key]).to_bytes();
    let (expected, bump) = Address::find_program_address(&[KEY_SEED, &hash], program_id);
    if key.address() != &expected { return Err(GuardError::WrongAddress.into()); }
    create_account(program_id, payer, key, KEY_LEN, &[Seed::from(KEY_SEED), Seed::from(&hash), Seed::from(&[bump])])?;
    let mut d = key.try_borrow_mut()?;
    store_key_head(&mut d, &hash);
    if prepare_key(public_key, prepared_mut(&mut d)?) { Ok(()) } else { Err(GuardError::BadPublicKey.into()) }
}

/// create(network [32], owner key hash [32], index u32)
/// accounts: payer (signer, writable), vault (writable), owner key, system program
///
/// A new vault is stopped and has no agent. Only the owner's signature changes that.
fn create(program_id: &Address, accounts: &mut [AccountView], mut a: Args) -> ProgramResult {
    let [payer, vault, key, system_program] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
    let (network, owner, index) = (a.take::<32>()?, a.take::<32>()?, a.take::<4>()?);
    a.end()?;
    require_payer(payer, system_program)?;
    if network != NETWORK.as_array() { return Err(GuardError::WrongNetwork.into()); }
    check_key(program_id, key, owner)?;
    let (expected, bump) = Address::find_program_address(&[VAULT_SEED, owner, index], program_id);
    if vault.address() != &expected { return Err(GuardError::WrongAddress.into()); }
    create_account(program_id, payer, vault, VAULT_LEN, &[Seed::from(VAULT_SEED), Seed::from(owner), Seed::from(index), Seed::from(&[bump])])?;
    Vault::new(*owner, origin(&expected)?, *index)?.store(vault)
}

/// deposit(amount u64)
/// accounts: from (signer, writable), vault (writable), system program
///
/// The same as a plain transfer, except that it goes through only where this program and this vault exist.
fn deposit(program_id: &Address, accounts: &mut [AccountView], mut a: Args) -> ProgramResult {
    let [from, vault, system_program] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
    let amount = a.u64()?;
    a.end()?;
    require_payer(from, system_program)?;
    require_writable(vault)?;
    Vault::load(program_id, vault)?;
    if amount == 0 { return Err(GuardError::ZeroAmount.into()); }
    Transfer { from, to: vault, lamports: amount }.invoke()
}

// The owner. All need the owner's Falcon signature. Anyone can submit them.

/// set_rules(rules [106], counter, last second, signature)
/// accounts: vault (writable), owner key, agent key (the owner key again if the rules name no agent)
///
/// Replaces all rules at once. What was spent in the last 24 hours still counts.
fn set_rules(program_id: &Address, accounts: &mut [AccountView], mut a: Args) -> ProgramResult {
    let [vault, key, agent_key] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
    let bytes = a.take::<RULES_LEN>()?;
    let s = signed(a)?;
    require_writable(vault)?;
    let mut v = Vault::load(program_id, vault)?;
    owner_agrees(program_id, vault, &mut v, key, &s, Action::SetRules, &[bytes])?;
    let rules = Rules::parse(bytes)?;
    if rules.agent == [0; 32] {
        if rules.running { return Err(GuardError::BadRules.into()); }
        // Not needed for safety. It leaves no account that anybody could swap without being refused.
        if agent_key.address() != key.address() { return Err(GuardError::WrongKeyAccount.into()); }
    } else {
        // The agent's key must be on chain already, so that a mistyped hash cannot lock the agent out. It must not be the owner's.
        check_key(program_id, agent_key, &rules.agent)?;
        if rules.agent == v.owner { return Err(GuardError::BadRules.into()); }
    }
    if rules.min_payment > rules.max_payment { return Err(GuardError::BadRules.into()); }
    v.rules = rules;
    v.store(vault)
}

/// set_recipient(recipient [32], status u8, counter, last second, signature)
/// accounts: payer (signer, writable), vault (writable), owner key, tally (writable), system program
fn set_recipient(program_id: &Address, accounts: &mut [AccountView], mut a: Args) -> ProgramResult {
    let [payer, vault, key, tally, system_program] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
    let (to, status) = (a.take::<32>()?, a.take::<1>()?);
    let s = signed(a)?;
    require_payer(payer, system_program)?;
    require_writable(vault)?;
    let mut v = Vault::load(program_id, vault)?;
    owner_agrees(program_id, vault, &mut v, key, &s, Action::SetRecipient, &[to, status])?;
    if status[0] > BLOCKED { return Err(GuardError::BadRules.into()); }
    let mut r = open_recipient(program_id, payer, tally, vault.address(), to)?;
    r.status = status[0];
    r.store(tally)?;
    v.store(vault)
}

/// withdraw(amount u64, counter, last second, signature)
/// accounts: vault (writable), owner key, recipient (writable)
fn withdraw(program_id: &Address, accounts: &mut [AccountView], mut a: Args) -> ProgramResult {
    let [vault, key, to] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
    let amount = a.u64()?;
    let s = signed(a)?;
    require_writable(vault)?;
    let mut v = Vault::load(program_id, vault)?;
    owner_agrees(program_id, vault, &mut v, key, &s, Action::Withdraw, &[to.address().as_ref(), &amount.to_le_bytes()])?;
    check_wallet(to)?;
    v.store(vault)?;
    send(vault, to, amount)
}

/// close(counter, last second, signature)
/// accounts: vault (writable), owner key, recipient (writable)
///
/// Pays out everything above the rent minimum and removes the agent. The account stays, with its counters and its 24-hour window: if it
/// could be deleted and made again, old signatures would work again. The owner can bring it back with new rules.
fn close(program_id: &Address, accounts: &mut [AccountView], a: Args) -> ProgramResult {
    let [vault, key, to] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
    let s = signed(a)?;
    require_writable(vault)?;
    let mut v = Vault::load(program_id, vault)?;
    owner_agrees(program_id, vault, &mut v, key, &s, Action::Close, &[to.address().as_ref()])?;
    check_wallet(to)?;
    v.rules = Rules::parse(&[0; RULES_LEN])?;
    v.store(vault)?;
    require_writable(to)?;
    let rent = Rent::get()?;
    let all = vault.lamports().saturating_sub(rent.try_minimum_balance(VAULT_LEN)?);
    // Dust that a still empty wallet could not receive stays here. Otherwise anyone could hold up a close by sending one lamport.
    if all == 0 || to.lamports().saturating_add(all) < rent.try_minimum_balance(0)? { return Ok(()); }
    send(vault, to, all)
}

/// stop(counter, last second, signature)
/// accounts: vault (writable), owner key
fn stop(program_id: &Address, accounts: &mut [AccountView], a: Args) -> ProgramResult {
    let [vault, key] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
    let s = signed(a)?;
    require_writable(vault)?;
    let mut v = Vault::load(program_id, vault)?;
    owner_agrees(program_id, vault, &mut v, key, &s, Action::Stop, &[])?;
    if !v.rules.running { return Err(GuardError::AlreadyStopped.into()); }
    v.rules.running = false;
    v.skip()?;
    v.store(vault)
}

/// stop_with_code(code [32])
/// accounts: vault (writable)
///
/// Whoever has the 32-byte code can stop the vault, once, from any wallet, and can do nothing else with it. The code is public afterwards,
/// so it is used up, even if the vault was stopped already. The owner counter jumps by 2^32, past every signature that the owner may have made for one of the next counters.
fn stop_with_code(program_id: &Address, accounts: &mut [AccountView], mut a: Args) -> ProgramResult {
    let [vault] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
    let code = a.take::<32>()?;
    a.end()?;
    require_writable(vault)?;
    let mut v = Vault::load(program_id, vault)?;
    if v.rules.stop_hash == [0; 32] || stop_hash(program_id, vault.address(), &v, code) != v.rules.stop_hash { return Err(GuardError::WrongStopCode.into()); }
    v.rules.running = false;
    v.rules.stop_hash = [0; 32];
    v.skip()?;
    v.store(vault)
}

/// resume(new stop-code hash [32], counter, last second, signature)
/// accounts: vault (writable), owner key
fn resume(program_id: &Address, accounts: &mut [AccountView], mut a: Args) -> ProgramResult {
    let [vault, key] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
    let new_hash = a.take::<32>()?;
    let s = signed(a)?;
    require_writable(vault)?;
    let mut v = Vault::load(program_id, vault)?;
    owner_agrees(program_id, vault, &mut v, key, &s, Action::Resume, &[new_hash])?;
    if v.rules.agent == [0; 32] { return Err(GuardError::BadRules.into()); }
    v.rules.running = true;
    v.rules.stop_hash = *new_hash;
    v.store(vault)
}

// The agent.

/// pay(amount u64, reference [32], agent counter u64, last second i64, agent signature)
/// accounts: payer (signer, writable), vault (writable), agent key, recipient (writable), tally (writable), system program
///
/// The signature is checked first and the counter last. So a refusal over a limit shows that the key was right, and an attempt over a
/// limit gets that reason even if someone else's payment used up the counter a moment before.
/// The payer pays for the recipient's tally account if there is none yet. That cannot happen while only listed recipients are allowed.
fn pay(program_id: &Address, accounts: &mut [AccountView], mut a: Args) -> ProgramResult {
    let [payer, vault, key, to, tally, system_program] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
    let (amount, reference) = (a.u64()?, a.take::<32>()?);
    let s = signed(a)?;
    require_payer(payer, system_program)?;
    require_writable(vault)?;
    let mut v = Vault::load(program_id, vault)?;
    agent_agrees(program_id, vault, &v, key, &s, Action::Pay, &[to.address().as_ref(), &amount.to_le_bytes(), reference])?;
    let now = clock()?.max(v.latest);
    if now > v.rules.end { return Err(GuardError::AgentEnded.into()); }
    if amount == 0 { return Err(GuardError::ZeroAmount.into()); }
    // Only an account of this program can say that a recipient is listed, so look before making one.
    if v.rules.listed_only && tally.owned_by(&SYSTEM_PROGRAM_ID) { return Err(GuardError::RecipientNotListed.into()); }
    let recipient = to.address().to_bytes();
    let mut r = open_recipient(program_id, payer, tally, vault.address(), &recipient)?;
    if r.status == BLOCKED || (v.rules.listed_only && r.status != LISTED) { return Err(GuardError::RecipientNotListed.into()); }
    if r.status != LISTED { check_wallet(to)?; }
    if amount < v.rules.min_payment { return Err(GuardError::UnderMinimum.into()); }
    if amount > v.rules.max_payment { return Err(GuardError::OverPayment.into()); }
    v.window.spend(now, amount, v.rules.max_day, GuardError::OverDay)?;
    r.window.spend(now, amount, v.rules.max_recipient_day, GuardError::OverRecipient)?;
    if s.nonce != v.agent_nonce { return Err(GuardError::WrongNonce.into()); }
    v.agent_nonce = v.agent_nonce.checked_add(1).ok_or(GuardError::Overflow)?;
    v.latest = now;
    v.store(vault)?;
    r.store(tally)?;
    send(vault, to, amount)
}

/// request(body [88]: recipient 32, amount 8, last second 8, reason 32, id 8; agent signature)
/// accounts: payer (signer, writable), vault, agent key, request (writable), system program
///
/// The agent asks for one payment that its limits do not allow. This only writes the question down. The vault is not even writable here.
/// The address comes from the content, so nobody can take a request's place, and there is no list that could fill up.
fn request(program_id: &Address, accounts: &mut [AccountView], mut a: Args) -> ProgramResult {
    let [payer, vault, key, account, system_program] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
    let (body, signature) = (a.take::<BODY_LEN>()?, a.take::<SIGNATURE_LEN>()?);
    a.end()?;
    require_payer(payer, system_program)?;
    let v = Vault::load(program_id, vault)?;
    let r = Request { paid: false, vault: vault.address().to_bytes(), payer: payer.address().to_bytes(), body: *body };
    agent_agrees(program_id, vault, &v, key, &Signed { nonce: 0, until: r.until(), signature }, Action::Request, &[body])?;
    if r.amount() == 0 { return Err(GuardError::ZeroAmount.into()); }
    let id = hashv(&[body]).to_bytes();
    let (expected, bump) = Address::find_program_address(&[REQUEST_SEED, vault.address().as_ref(), &id], program_id);
    if account.address() != &expected { return Err(GuardError::WrongAddress.into()); }
    create_account(program_id, payer, account, REQUEST_LEN, &[Seed::from(REQUEST_SEED), Seed::from(vault.address().as_ref()), Seed::from(&id), Seed::from(&[bump])])?;
    r.store(account)
}

/// approve(owner counter u64, owner signature)
/// accounts: vault (writable), owner key, request (writable), recipient (writable)
///
/// The owner says yes to one request, and the payment happens here, once. It changes no limit and does not count toward one.
fn approve(program_id: &Address, accounts: &mut [AccountView], mut a: Args) -> ProgramResult {
    let [vault, key, account, to] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
    let (nonce, signature) = (a.u64()?, a.take::<SIGNATURE_LEN>()?);
    a.end()?;
    require_writable(vault)?;
    require_writable(account)?;
    let mut v = Vault::load(program_id, vault)?;
    let mut r = Request::load(program_id, account)?;
    if &r.vault != vault.address().as_array() { return Err(GuardError::WrongRequest.into()); }
    owner_agrees(program_id, vault, &mut v, key, &Signed { nonce, until: r.until(), signature }, Action::Approve, &[account.address().as_ref(), &r.body])?;
    if !v.rules.running { return Err(GuardError::Stopped.into()); }
    if r.paid { return Err(GuardError::RequestPaid.into()); }
    if to.address().as_array() != &r.recipient() { return Err(GuardError::BadRecipient.into()); }
    check_wallet(to)?;
    r.paid = true;
    r.store(account)?;
    v.store(vault)?;
    send(vault, to, r.amount())
}

/// clear_request()
/// accounts: request (writable), refund (writable, the wallet that paid for the request)
///
/// Anyone can clear a request once its last second has passed. Not earlier: the wallet that paid for it may be in the wrong hands, and a paid
/// request that was deleted too early could be filed and paid again.
fn clear_request(program_id: &Address, accounts: &mut [AccountView], a: Args) -> ProgramResult {
    let [account, refund] = accounts else { return Err(ProgramError::NotEnoughAccountKeys) };
    a.end()?;
    require_writable(account)?;
    require_writable(refund)?;
    let r = Request::load(program_id, account)?;
    if clock()? <= r.until() { return Err(GuardError::RequestStillOpen.into()); }
    if refund.address().as_array() != &r.payer { return Err(GuardError::WrongRefundAccount.into()); }
    let total = refund.lamports().checked_add(account.lamports()).ok_or(GuardError::Overflow)?;
    account.set_lamports(0);
    refund.set_lamports(total);
    account.close()
}
