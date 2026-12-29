//! Attacker's program. accounts: target program, then anything. data: repeated [n][n places][len u16][data]: calls the target for each.
#![no_std]
use pinocchio::{cpi::invoke_with_bounds, error::ProgramError, instruction::{InstructionAccount, InstructionView}, no_allocator, nostd_panic_handler, program_entrypoint, AccountView, Address, ProgramResult};
program_entrypoint!(go, 32);
no_allocator!();
nostd_panic_handler!();
pub fn go(_: &Address, accounts: &mut [AccountView], mut d: &[u8]) -> ProgramResult {
    let target = accounts[0].address();
    while !d.is_empty() {
        let n = d[0] as usize;
        if n > 6 || n == 0 { return Err(ProgramError::InvalidArgument); }
        let at = &d[1..1 + n];
        let len = u16::from_le_bytes([d[1 + n], d[2 + n]]) as usize;
        let data = &d[3 + n..3 + n + len];
        let pick = |i: usize| &accounts[at[i.min(n - 1)] as usize];
        let views: [&AccountView; 6] = core::array::from_fn(pick);
        let metas: [InstructionAccount; 6] = core::array::from_fn(|i| { let a = pick(i); InstructionAccount::new(a.address(), a.is_writable(), a.is_signer()) });
        invoke_with_bounds::<6, _>(&InstructionView { program_id: target, accounts: &metas[..n], data }, &views[..n])?;
        d = &d[3 + n + len..];
    }
    Ok(())
}
