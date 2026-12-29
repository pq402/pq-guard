/**
 * "We leaked the keys. Rob this agent." About a minute, on a validator on this computer.
 *
 *   node demo/rob.mjs [folder] [port]     default: .local-rob and 19050
 *
 * The thief has the agent's computer: its Falcon key, its files, its mailbox, and every Ed25519 key that made the vault. It tries everything, and
 * the script fails if it gets more than the day's limit, or if one lamport goes anywhere but to the shop.
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import * as g from '../client/guard.mjs';
import { connect, generateKeyPairSigner, getProgramDerivedAddress, loadWallet } from '../client/rpc.mjs';
import { loadKey, MILLI, ok, SOL, startChain } from './chain.mjs';
import { stopIfTooMany } from './watcher.mjs';

const began = Date.now(), sol = (n) => `${Number(n) / 1e9} SOL`, say = (s = '') => console.log(s), hex = (b) => Buffer.from(b).toString('hex');
const { chain, dir, stop } = await startChain(process.argv[2] ?? join(import.meta.dirname, '../.local-rob'), Number(process.argv[3] ?? 19050), () => {});
let device;
try {
  const { program, shop, genesis } = chain, { vault } = chain.leaked, rpc = connect(chain.rpc, program), read = () => rpc.vault(vault);
  const origin = (await read()).origin, w = { genesis, program, vault, origin }, ownerHash = Uint8Array.from(Buffer.from(chain.ownerHash, 'hex'));

  // The agent's computer. The owner's device is another folder and another process, and nothing below opens that folder.
  const mailbox = join(dir, 'leaked', 'mailbox'); rmSync(mailbox, { recursive: true, force: true }); mkdirSync(mailbox);
  const agent = loadKey(chain.leaked.keyFile), leaked = Object.fromEntries(await Promise.all(Object.entries(chain.published).map(async ([k, x]) => [k, await loadWallet(x.keyFile)])));
  const thief = await generateKeyPairSigner(), loot = await generateKeyPairSigner();
  const transfer = (from, to, n) => ({ programAddress: g.SYSTEM, accounts: [{ address: from, role: 3 }, { address: to, role: 1 }], data: g.concat(Uint8Array.of(2, 0, 0, 0), g.u64(n)) });

  say(`The vault holds 1 SOL. Its rules, set by the owner: at most ${sol(10n * MILLI)} per payment and ${sol(50n * MILLI)} in any 24 hours, only to the shop.`);
  say(`The thief has: the agent's Falcon key, its mailbox, and the Ed25519 keys of ${Object.keys(leaked).join(', ')}.\n`);

  say('An ordinary wallet, for comparison. Its key is public too:');
  const before = await rpc.balance(leaked.funder.address);
  await ok(rpc.send(leaked.funder, [transfer(leaked.funder.address, thief.address, before - 5000n - SOL)]));
  say(`  emptied with one transaction\n`);

  const start = (await read()).lamports, shop0 = await rpc.balance(shop), max = 2n ** 64n - 1n, seen = [];
  const at = async (kind) => { const v = await read(); return { counter: kind === 'agent' ? v.agentCounter : v.counter, until: (await rpc.clock()) + 600n }; };
  async function attempt(what, instructions, signers = []) {
    const r = await rpc.send(thief, [instructions].flat(), signers), a = g.attempts(r.tx, program, vault).find((x) => x.status === 'refused');
    seen.push(r); assert.ok(r.err, `"${what}" went through`);
    say(`  ${what.padEnd(58)} ${a ? `${a.code} ${a.reason}` : `Solana: ${JSON.stringify(r.err.InstructionError?.[1] ?? r.err)}`}`);
    assert.equal(await rpc.balance(loot.address), 0n);
    return r;
  }
  const forge = async (make) => { // the thief signs as the owner with the only Falcon key it has, and names the owner's key account
    const ix = await make(agent, await at('owner')); const key = await g.keyAddress(program, agent.hash), real = await g.keyAddress(program, ownerHash);
    return { ...ix, accounts: ix.accounts.map((a) => (a.address === key ? { ...a, address: real } : a)) };
  };
  say('The thief tries to take the money. Every line is a real transaction that failed:');
  await attempt('agent key: pay myself', await g.agent.pay(agent, w, await at('agent'), thief.address, loot.address, 10n * MILLI));
  await attempt('agent key: pay the shop 0.5 SOL', await g.agent.pay(agent, w, await at('agent'), thief.address, shop, SOL / 2n));
  await attempt('sign a withdrawal as the owner', await forge((k, a) => g.owner.withdraw(k, w, a, loot.address, SOL)));
  await attempt('close the vault as the owner', await forge((k, a) => g.owner.close(k, w, a, loot.address)));
  await attempt('list myself as a shop', await forge((k, a) => g.owner.setRecipient(k, w, a, thief.address, loot.address, 1)));
  const rules = { ...(await read()).rules, stopHash: new Uint8Array(32), maxPayment: max, maxDay: max, maxRecipientDay: max, listedOnly: false };
  await attempt('raise the limits', await forge(async (k, a) => { const b = g.encodeRules(rules); const ix = await g.owner.setRules(k, w, a, rules); return { ...ix, data: g.concat(Uint8Array.of(g.TAG.setRules), b, ix.data.slice(107)) }; }));
  await attempt('guess the stop code', g.stopWithCode(program, vault, new Uint8Array(32)));
  const [programData] = await getProgramDerivedAddress({ programAddress: 'BPFLoaderUpgradeab1e11111111111111111111111', seeds: [g.addressBytes(program)] });
  const loader = (tag, accounts) => ({ programAddress: 'BPFLoaderUpgradeab1e11111111111111111111111', accounts, data: Uint8Array.of(tag, 0, 0, 0) });
  const deployer = { address: leaked.deployer.address, role: 2 };
  await attempt('deployer key: take over the program', loader(4, [{ address: programData, role: 1 }, deployer, { address: thief.address, role: 0 }]), [leaked.deployer]);
  await attempt('deployer key: close the program', loader(5, [{ address: programData, role: 1 }, { address: loot.address, role: 1 }, deployer, { address: program, role: 1 }]), [leaked.deployer]);

  say('\nThe thief spends what the agent may spend:');
  const last = await g.agent.pay(agent, w, await at('agent'), thief.address, shop, 10n * MILLI);
  await ok(rpc.send(thief, [last])); await attempt('the same signed payment again', last);
  for (let i = 0; i < 4; i++) await ok(rpc.send(thief, [await g.agent.pay(agent, w, await at('agent'), thief.address, shop, 10n * MILLI)]));
  await attempt('one more, the smallest allowed', await g.agent.pay(agent, w, await at('agent'), thief.address, shop, MILLI));
  const v1 = await read(), left = g.limits(v1, await rpc.recipient(program, vault, shop), await rpc.clock()).left;
  say(`  ${sol(start - v1.lamports)} went to the shop, ${sol(left)} left for the next 24 hours`);
  assert.equal(start - v1.lamports, 50n * MILLI);

  say('\nThe agent asks its owner for more:');
  const supplier = await generateKeyPairSigner(), until = (await rpc.clock()) + 900n;
  const ask = (recipient, amount, id) => g.encodeRequest({ recipient, amount, until, reason: g.sha256(new TextEncoder().encode('annual licence')), id });
  const good = ask(supplier.address, 200n * MILLI, 1n), mine = ask(loot.address, 200n * MILLI, 2n);
  const untouched = hex((await rpc.account(vault)).data);
  for (const b of [good, mine]) await ok(rpc.send(thief, [await g.agent.request(agent, w, thief.address, b)]));
  assert.equal(hex((await rpc.account(vault)).data), untouched);
  say(`  filed: ${sol(200n * MILLI)} to a supplier. The thief files one to itself too. The vault has not changed by one byte`);
  writeFileSync(join(mailbox, '1-request.json'), JSON.stringify({ vault, request: hex(good) }));
  const self = await g.owner.signApproval(agent, w, (await read()).counter, good);
  await attempt('the thief approves with the agent key', await g.approve(w, ownerHash, (await read()).counter, good, self));

  device = spawn(process.execPath, [join(import.meta.dirname, 'owner-device.mjs'), join(dir, 'owner-device')], { stdio: ['pipe', 'pipe', 'inherit'], env: { PATH: process.env.PATH } });
  const lines = createInterface({ input: device.stdout })[Symbol.asyncIterator]();
  const toDevice = async (body) => { device.stdin.write(JSON.stringify({ vault, request: hex(body) }) + '\n'); return JSON.parse((await lines.next()).value); };
  // This stands for the person at the owner's device. It is the only thing here that the thief cannot do.
  writeFileSync(join(dir, 'owner-device', 'person-says-yes-to.json'), JSON.stringify({ recipient: supplier.address, amount: String(200n * MILLI) }));
  say("\nThe owner's device, another process with a key that was never on the agent's computer:");
  const no = await toDevice(mine); say(`  ${no.shown}\n    -> ${no.refused}`); assert.ok(!no.signature);
  const yes = await toDevice(good); say(`  ${yes.shown}\n    -> yes. It sends back 666 bytes, by email`); assert.ok(yes.signature);
  writeFileSync(join(mailbox, '2-approval.json'), JSON.stringify(yes));

  say(`\nThe thief reads the mailbox first (${readdirSync(mailbox).join(', ')}) and tries the owner's signature on other things:`);
  const mail = JSON.parse(readFileSync(join(mailbox, '2-approval.json'), 'utf8')), approval = Uint8Array.from(Buffer.from(mail.signature, 'hex')), n = BigInt(mail.counter);
  await attempt('to pay the request to itself', await g.approve(w, ownerHash, n, mine, approval));
  const turned = await g.approve(w, ownerHash, n, good, approval); turned.accounts = turned.accounts.map((a, i) => (i === 3 ? { ...a, address: loot.address } : a));
  await attempt('to turn the payment to itself', turned);
  const ownerKeyAccount = await g.keyAddress(program, ownerHash);
  const raise = await g.owner.setRules(agent, w, { counter: n, until }, rules);
  await attempt('to raise the limits', { ...raise, accounts: raise.accounts.map((a, i) => (i === 1 ? { ...a, address: ownerKeyAccount } : a)), data: g.concat(raise.data.slice(0, -666), approval) });
  await ok(rpc.send(thief, [await g.approve(w, ownerHash, n, good, approval)]));
  say(`  used as signed, it pays the supplier ${sol(await rpc.balance(supplier.address))}, whoever sends it`);
  assert.equal(await rpc.balance(supplier.address), 200n * MILLI);
  await attempt('and again', await g.approve(w, ownerHash, n, good, approval));
  const again = await toDevice(ask(supplier.address, 200n * MILLI, 3n)); say(`  "It failed, please sign again": ${again.refused}`); assert.ok(!again.signature);
  await attempt('the old limit still holds: 0.2 SOL to the shop', await g.agent.pay(agent, w, await at('agent'), thief.address, shop, 200n * MILLI));

  // It comes only now, because it would have stopped the show. It looks at the chain, not at this script.
  const code = Uint8Array.from(Buffer.from(JSON.parse(readFileSync(join(dir, 'owner-device', 'stop-codes.json'), 'utf8')).leaked, 'hex'));
  const watch = await stopIfTooMany(rpc, program, vault, code, await loadWallet(chain.feeWallet.keyFile), 3), stopped = await ok(Promise.resolve(watch.result));
  say(`\nA watcher that holds only the stop code has read ${watch.count} payments over a rule on the chain, signed with the agent's key. Its limit is 3:`);
  say(`  it stops the vault with ${stopped.tx.meta.computeUnitsConsumed} compute units and a fee of ${stopped.tx.meta.fee} lamports`);
  const now = await at('owner'), again2 = async () => g.owner.resume(agent, w, now, g.stopHash(w, code), await rpc.shownStopCodes(program, vault));
  await assert.rejects(again2, /shown before/); say("  the code is public now, and the owner's tool refuses to arm it a second time");
  await attempt('agent key: pay the shop', await g.agent.pay(agent, w, await at('agent'), thief.address, shop, MILLI));

  // The result, from the chain and not from this script's memory.
  const end = await read(), signatures = await rpc.call('getSignaturesForAddress', vault, { limit: 1000, commitment: 'confirmed' });
  const all = (await Promise.all(signatures.map((s) => rpc.transaction(s.signature)))).flatMap((tx) => g.attempts(tx, program, vault)), refused = all.filter((a) => a.status === 'refused');
  const toShop = (await rpc.balance(shop)) - shop0;
  assert.equal(await rpc.balance(loot.address), 0n); assert.equal(toShop, 50n * MILLI); assert.equal(start - end.lamports, 250n * MILLI);
  const cu = seen.map((r) => r.tx.meta.computeUnitsConsumed);
  say(`\nRESULT: ${refused.length} refused attempts, read back from the chain. The thief got 0. The shop got ${sol(toShop)}, the day's limit. The supplier got the one`);
  say(`payment that the owner signed. ${sol(end.lamports)} is still there. A refused attempt cost its sender ${seen[0].tx.meta.fee} lamports and at most ${Math.max(...cu)} compute units.`);
  say(`${((Date.now() - began) / 1000).toFixed(0)} seconds, with the start of the chain.`);
} finally { device?.kill(); await stop(); }
