#!/usr/bin/env python3
"""Do the tests notice when a check is missing? Breaks one thing at a time in a copy of the program, builds it, and expects the tests to fail.
Needs cargo and cargo-build-sbf on PATH, a built program and a built tests/proxy. Usage: mutants.py [part of a name]"""
import os, re, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
L, S = 'lib.rs', 'state.rs'
gone = ''
M = [  # name, file, old, new, which occurrence (default: the only one)
 ('owner signature', L, 'if !verify(s.signature, &d, prepared(&key.try_borrow()?)?) { return Err(GuardError::BadSignature.into()); }\n    check_until(s.until)?;', 'check_until(s.until)?;'),
 ('agent signature', L, 'if !verify(s.signature, &d, prepared(&key.try_borrow()?)?) { return Err(GuardError::BadSignature.into()); }\n    check_until(s.until)\n', 'check_until(s.until)\n'),
 ('owner key account', L, 'check_key(program_id, key, &v.owner)?;', gone), ('agent key account', L, 'check_key(program_id, key, &v.rules.agent)?;', gone),
 ('owner counter compared', L, 'if s.nonce != v.nonce { return Err(GuardError::WrongNonce.into()); }', gone),
 ('agent counter compared', L, 'if s.nonce != v.agent_nonce { return Err(GuardError::WrongNonce.into()); }', gone),
 ('agent counter raised', L, 'v.agent_nonce = v.agent_nonce.checked_add(1).ok_or(GuardError::Overflow)?;', gone),
 ('owner counter raised', S, 'self.nonce = self.nonce.checked_add(1).ok_or(GuardError::Overflow)?; Ok(())', 'Ok(())'),
 ('counter raised by stop code', L, 'v.rules.stop_hash = [0; 32];\n    v.skip()?;', 'v.rules.stop_hash = [0; 32];'),
 ('stop code raises by one', L, 'v.rules.stop_hash = [0; 32];\n    v.skip()?;', 'v.rules.stop_hash = [0; 32];\n    v.bump()?;'), ('owner stop raises by one', L, 'v.rules.running = false;\n    v.skip()?;\n    v.store', 'v.rules.running = false;\n    v.store'),
 ('stop code used up', L, 'v.rules.stop_hash = [0; 32];\n', gone), ('stop code compared', L, '|| stop_hash(program_id, vault.address(), &v, code) != v.rules.stop_hash', gone),
 ('empty stop code', L, 'v.rules.stop_hash == [0; 32] || ', gone), ('stop code bound to vault', L, 'b"pq402-guard/stop", program_id.as_ref(), vault.as_ref(), &v.origin', 'b"pq402-guard/stop", program_id.as_ref()'),
 ('date passed', L, 'if now > until { return Err(GuardError::Expired.into()); }', gone), ('date too far', L, 'if until - now > MAX_AHEAD', 'if false'),
 ('stopped, agent', L, 'if !v.rules.running { return Err(GuardError::Stopped.into()); }\n    check_key', 'check_key'), ('stopped, approve', L, 'if !v.rules.running { return Err(GuardError::Stopped.into()); }\n    if r.paid', 'if r.paid'),
 ('end date', L, 'if now > v.rules.end { return Err(GuardError::AgentEnded.into()); }', gone), ('end date exclusive', L, 'now > v.rules.end', 'now >= v.rules.end'),
 ('clock back', L, 'clock()?.max(v.latest)', 'clock()?'), ('minimum', L, 'if amount < v.rules.min_payment { return Err(GuardError::UnderMinimum.into()); }', gone),
 ('per payment', L, 'if amount > v.rules.max_payment { return Err(GuardError::OverPayment.into()); }', gone), ('zero payment', L, 'if amount == 0 { return Err(GuardError::ZeroAmount.into()); }\n    // Only', '// Only'),
 ('not listed, no account', L, 'if v.rules.listed_only && tally.owned_by(&SYSTEM_PROGRAM_ID) { return Err(GuardError::RecipientNotListed.into()); }', gone),
 ('blocked', L, 'r.status == BLOCKED || ', gone), ('not listed', L, ' || (v.rules.listed_only && r.status != LISTED)', gone), ('wallet, pay', L, 'if r.status != LISTED { check_wallet(to)?; }', gone),
 ('per day', L, 'v.window.spend(now, amount, v.rules.max_day, GuardError::OverDay)?;', gone), ('per recipient', L, 'r.window.spend(now, amount, v.rules.max_recipient_day, GuardError::OverRecipient)?;', gone),
 ('recipient window kept', L, 'v.store(vault)?;\n    r.store(tally)?;\n    send', 'v.store(vault)?;\n    send'), ('24 buckets', S, 'BUCKETS: usize = 25', 'BUCKETS: usize = 24'), ('limit off by one', S, 'if t <= limit', 'if t < limit'),
 ('sum does not fit', S, '_ => return Err(over.into())', 'Some(_) => return Err(over.into()), None => return Err(GuardError::Overflow.into())'), ('no agent, other account', L, 'if agent_key.address() != key.address() { return Err(GuardError::WrongKeyAccount.into()); }', gone),
 ('window forgets on new rules', L, 'v.rules = rules;', 'v.rules = rules; v.window = Vault::new(v.owner, v.origin, v.index)?.window;'), ('agent is owner', L, 'if rules.agent == v.owner { return Err(GuardError::BadRules.into()); }', gone),
 ('running without agent', L, 'if rules.running { return Err(GuardError::BadRules.into()); }', gone), ('minimum over maximum', L, 'if rules.min_payment > rules.max_payment { return Err(GuardError::BadRules.into()); }', gone), ('agent key on chain', L, 'check_key(program_id, agent_key, &rules.agent)?;', gone),
 ('resume without agent', L, 'if v.rules.agent == [0; 32] { return Err(GuardError::BadRules.into()); }', gone), ('flags', S, 'if d[104] > 1 || d[105] > 1', 'if false'), ('status range', L, 'if status[0] > BLOCKED', 'if false'),
 ('request of this vault', L, 'if &r.vault != vault.address().as_array() { return Err(GuardError::WrongRequest.into()); }', gone), ('request paid once', L, 'if r.paid { return Err(GuardError::RequestPaid.into()); }', gone), ('request marked paid', L, 'r.paid = true;', gone),
 ('request recipient', L, 'if to.address().as_array() != &r.recipient() { return Err(GuardError::BadRecipient.into()); }', gone), ('request cleared early', L, 'if clock()? <= r.until() { return Err(GuardError::RequestStillOpen.into()); }', gone), ('request refund', L, 'if refund.address().as_array() != &r.payer { return Err(GuardError::WrongRefundAccount.into()); }', gone),
 ('request address', L, 'if account.address() != &expected { return Err(GuardError::WrongAddress.into()); }', gone), ('wallet, approve', L, 'check_wallet(to)?;\n    r.paid', 'r.paid'), ('wallet, withdraw', L, 'check_wallet(to)?;\n    v.store', 'v.store'), ('wallet, close', L, 'check_wallet(to)?;\n    v.rules', 'v.rules'),
 ('close keeps rules', L, 'v.rules = Rules::parse(&[0; RULES_LEN])?;\n    v.store', 'v.store'), ('close with dust', L, 'if all == 0 || to.lamports().saturating_add(all) < rent.try_minimum_balance(0)? {', 'if all == 0 {'), ('vault keeps rent', L, 'if left < rent.try_minimum_balance(VAULT_LEN)? { return Err(GuardError::InsufficientFunds.into()); }', gone),
 ('vault pays itself', L, 'if vault.address() == to.address() { return Err(GuardError::BadRecipient.into()); }', gone), ('network at create', L, 'if network != NETWORK.as_array() { return Err(GuardError::WrongNetwork.into()); }', gone), ('origin differs', L, '&newest[8..], ', gone),
 ('payer signs', L, 'if !payer.is_signer() { return Err(ProgramError::MissingRequiredSignature); }', gone), ('system program', L, 'if system_program.address() != &SYSTEM_PROGRAM_ID { return Err(ProgramError::IncorrectProgramId); }', gone), ('owner program', S, 'if !account.owned_by(program_id) { return Err(e.into()); }', gone),
 ('account kind', S, 'if d.len() != len || &d[..8] != magic', 'if false'), ('key hash compared', S, 'if &bytes32(&account.try_borrow()?, 16) != hash { return Err(GuardError::WrongKeyAccount.into()); }', gone), ('recipient account of this vault', S, 'd[16..48] != *vault.as_ref() || ', gone), ('recipient account of this recipient', S, ' || &d[48..80] != to', gone),
]
def run(m):
    name, f, old, new = m
    d = tempfile.mkdtemp(prefix='guard-mutant-')
    try:
        [shutil.copy(f'{ROOT}/{x}', d) for x in ('Cargo.toml', 'Cargo.lock')]; shutil.copytree(f'{ROOT}/falcon512', f'{d}/falcon512'); shutil.copytree(f'{ROOT}/program', f'{d}/program', ignore=shutil.ignore_patterns('target'))
        p = f'{d}/program/src/{f}'; s = open(p).read()
        if s.count(old) != 1: return name, f'EDIT DOES NOT APPLY ({s.count(old)})'
        open(p, 'w').write(s.replace(old, new))
        b = subprocess.run([f'{d}/program/build.sh', '', f'{d}/out'], capture_output=True, text=True)
        if b.returncode: return name, 'DOES NOT BUILD ' + b.stderr[-400:]
        for t in TESTS:
            r = subprocess.run([t, '--skip', 'sizes_and_compute', '--skip', 'every_signed_bit', '--skip', 'dump_for_limits'], capture_output=True, text=True, env={**os.environ, 'GUARD_SO': f'{d}/out/pq_guard.so'}, cwd=f'{ROOT}/tests')
            if r.returncode: return name, 'noticed: ' + ', '.join(re.findall(r'^test (\S+) \.\.\. FAILED', r.stdout, re.M)[:4])
        return name, 'MISSED'
    finally: shutil.rmtree(d)
out = subprocess.run(['cargo', 'test', '-j4', '--no-run'], cwd=f'{ROOT}/tests', capture_output=True, text=True).stderr
TESTS = sorted((f'{ROOT}/tests/{t}' if not t.startswith('/') else t for t in re.findall(r'Executable tests\S* \((.*)\)', out)), key=lambda t: 'simulation' in t)
assert len(TESTS) == 3, out
for t in TESTS: subprocess.run([t], check=True, capture_output=True, cwd=f'{ROOT}/tests')
print('the real program passes', flush=True)
todo = [m for m in M if len(sys.argv) < 2 or sys.argv[1] in m[0]]; bad = 0
with ThreadPoolExecutor(int(os.environ.get('WORKERS', 3))) as ex:
    for name, r in ex.map(run, todo): bad += not r.startswith('noticed'); print(f'{name:<36} {r}', flush=True)
print(f'{len(todo)} broken programs, {bad} not noticed'); sys.exit(bad > 0)
