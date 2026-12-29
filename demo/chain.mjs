/**
 * A Solana validator on this computer with everything the page and the server need. Nothing leaves the machine.
 *
 *   node demo/chain.mjs [folder] [port]     default: .local and 18999. Runs until Ctrl-C.
 *
 * Makes a new chain and new throwaway keys each time, builds the program for that chain, deploys it as final, and sets up two vaults and a shop.
 * Refuses to use a folder that exists, unless this script made it. When it is ready it writes <folder>/chain.json and prints READY.
 */
import { execFile, spawn } from 'node:child_process';
import { existsSync, mkdirSync, openSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { randomBytes } from 'node:crypto';
import { join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { connect, loadWallet, sleep } from '../client/rpc.mjs';
import * as g from '../client/guard.mjs';

const root = join(import.meta.dirname, '..');
export const SOL = 1_000_000_000n, MILLI = 1_000_000n;
const run = async (cmd, args, env = {}) => (await promisify(execFile)(cmd, args, { encoding: 'utf8', maxBuffer: 1 << 26, env: { ...process.env, ...env } })).stdout.trim();
const hex = (b) => Buffer.from(b).toString('hex');
const secret = (path, content) => writeFileSync(path, typeof content === 'string' ? content : JSON.stringify(content), { mode: 0o600, flag: 'wx' });
export const saveKey = (path, k) => secret(path, { publicKey: hex(k.publicKey), secretKey: hex(k.secretKey) });
export const loadKey = (path) => { const k = JSON.parse(readFileSync(path, 'utf8')); return g.keyFrom(Uint8Array.from(Buffer.from(k.publicKey, 'hex')), Uint8Array.from(Buffer.from(k.secretKey, 'hex'))); };
export const ok = async (p) => { const r = await p; if (r.err) throw new Error(`failed: ${JSON.stringify(r.err)}\n${r.tx.meta.logMessages.join('\n')}`); return r; };

export async function startChain(folder = join(root, '.local'), port = 18999, log = console.log) {
  const dir = resolve(folder), at = (...f) => join(dir, ...f);
  if (existsSync(dir)) {
    if (!existsSync(at('made-by-guard-demo'))) throw new Error(`${dir} exists and was not made by this script`);
    // Keep the build cache. Everything else is from an earlier run.
    for (const f of ['ledger', 'keys', 'leaked', 'talking', 'owner-device', 'build', 'chain.json', 'validator.log']) rmSync(at(f), { recursive: true, force: true });
  }
  for (const d of ['', 'keys', 'leaked', 'talking', 'owner-device']) mkdirSync(at(d), { recursive: true, mode: 0o700 });
  writeFileSync(at('made-by-guard-demo'), 'demo/chain.mjs may delete what is in this folder\n');
  if (!(await new Promise((r) => { const s = createServer().once('error', () => r(false)).listen(port, '127.0.0.1', () => s.close(() => r(true))); }))) throw new Error(`port ${port} is in use`);

  for (const k of ['funder', 'deployer', 'creator', 'program', 'fee-wallet', 'shop']) await run('solana-keygen', ['new', '--no-bip39-passphrase', '--silent', '-o', at('keys', `${k}.json`)]);
  const wallet = Object.fromEntries(await Promise.all(['funder', 'deployer', 'creator', 'program', 'fee-wallet', 'shop'].map(async (k) => [k, await loadWallet(at('keys', `${k}.json`))])));

  const out = openSync(at('validator.log'), 'w'), url = `http://127.0.0.1:${port}`;
  const validator = spawn('solana-test-validator', ['--ledger', at('ledger'), '--mint', wallet.funder.address, '--bind-address', '127.0.0.1', '--rpc-port', String(port), '--faucet-port', String(port + 2), '--gossip-port', String(port + 3), '--dynamic-port-range', `${port + 4}-${port + 40}`, '--log'], { stdio: ['ignore', out, out] });
  const gone = new Promise((r) => validator.once('exit', r));
  const stop = async () => { validator.kill('SIGTERM'); await Promise.race([gone, sleep(5000)]); if (validator.exitCode === null) validator.kill('SIGKILL'); await gone; };
  try {
    const rpc = connect(url);
    let genesis;
    for (let i = 0; i < 120 && !genesis; i++) {
      if (validator.exitCode !== null) throw new Error(`the validator stopped: ${readFileSync(at('validator.log'), 'utf8').slice(-1500)}`);
      try { if ((await rpc.call('getSlot', { commitment: 'confirmed' })) > 2) genesis = await rpc.call('getGenesisHash'); } catch { /* not up yet */ }
      if (!genesis) await sleep(500);
    }
    if (!genesis) throw new Error('the validator did not start');
    log(`validator up, genesis ${genesis}. Building the program for it`);
    await run(join(root, 'program/build.sh'), [genesis, at('build')], { CARGO_TARGET_DIR: at('target'), CARGO_NET_OFFLINE: 'true' });

    const transfer = (from, to, n) => ({ programAddress: g.SYSTEM, accounts: [{ address: from, role: 3 }, { address: to, role: 1 }], data: g.concat(Uint8Array.of(2, 0, 0, 0), g.u64(n)) });
    const f = wallet.funder;
    await ok(rpc.send(f, [transfer(f.address, wallet.deployer.address, 10n * SOL), transfer(f.address, wallet.creator.address, 5n * SOL), transfer(f.address, wallet['fee-wallet'].address, 5n * SOL), transfer(f.address, wallet.shop.address, SOL / 100n)]));
    await run('solana', ['-u', url, '-k', at('keys', 'deployer.json'), 'program', 'deploy', '--final', '--program-id', at('keys', 'program.json'), at('build', 'pq_guard.so')]);
    const program = wallet.program.address;
    log(`program ${program} deployed as final`);

    const owner = g.newKey(), codes = {}, pinned = {}, payer = wallet.creator, shop = wallet.shop.address, made = {};
    saveKey(at('owner-device', 'owner.falcon.json'), owner);
    await ok(rpc.send(payer, [await g.addKey(program, payer.address, owner.publicKey)]));
    for (const [index, name] of ['leaked', 'talking'].entries()) {
      const agent = g.newKey(), vault = await g.vaultAddress(program, owner.hash, index);
      saveKey(at(name, 'agent.falcon.json'), agent);
      await ok(rpc.send(payer, [await g.addKey(program, payer.address, agent.publicKey)]));
      await ok(rpc.send(payer, [await g.create(program, payer.address, genesis, owner.hash, index)]));
      await ok(rpc.send(payer, [g.deposit(program, payer.address, vault, SOL)]));
      const w = { genesis, program, vault, origin: (await rpc.vault(vault, program)).origin }, code = randomBytes(32), now = await rpc.clock();
      codes[name] = hex(code); pinned[vault] = { name, origin: hex(w.origin) };
      await ok(rpc.send(payer, [await g.owner.setRecipient(owner, w, { counter: 0n, until: now + 300n }, payer.address, shop, 1)]));
      await ok(rpc.send(payer, [await g.owner.setRules(owner, w, { counter: 1n, until: now + 300n }, { agent: agent.hash, stopHash: g.stopHash(w, code), minPayment: MILLI, maxPayment: 10n * MILLI, maxDay: 50n * MILLI, maxRecipientDay: 50n * MILLI, end: now + 604_800n, listedOnly: true, running: true }, await rpc.shownStopCodes(program, vault))]));
      made[name] = { vault, index, agentHash: hex(agent.hash), keyFile: at(name, 'agent.falcon.json') };
    }
    secret(at('owner-device', 'stop-codes.json'), codes);
    // What the owner's device was told when the vaults were made. It believes nobody about these later.
    secret(at('owner-device', 'pinned.json'), { rpc: url, genesis, program, vaults: pinned });
    const pub = (k) => ({ address: wallet[k].address, keyFile: at('keys', `${k}.json`) });
    const chain = { rpc: url, genesis, program, ownerHash: hex(owner.hash), shop, ...made, feeWallet: pub('fee-wallet'), published: { funder: pub('funder'), deployer: pub('deployer'), creator: pub('creator'), program: pub('program') } };
    writeFileSync(at('chain.json'), JSON.stringify(chain, null, 2));
    return { chain, rpc, dir, stop };
  } catch (e) { await stop(); throw e; }
}

if (import.meta.filename === process.argv[1]) {
  const c = await startChain(process.argv[2], process.argv[3] ? Number(process.argv[3]) : undefined);
  console.log(JSON.stringify(c.chain, null, 2) + `\nREADY. Ctrl-C stops it.`);
  for (const s of ['SIGINT', 'SIGTERM']) process.once(s, () => c.stop().then(() => process.exit(0)));
}
