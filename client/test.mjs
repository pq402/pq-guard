// The client's own reading of accounts and transactions. What it encodes is tested by every run of demo/chain.mjs and demo/rob.mjs.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { existsSync, readFileSync } from 'node:fs';
import { getBase58Decoder } from '@solana/kit';
import * as g from './guard.mjs';

const bytes = (h) => Uint8Array.from(Buffer.from(h, 'hex')), b58 = (d) => getBase58Decoder().decode(d);
const P = b58(new Uint8Array(32).fill(7)), V = b58(new Uint8Array(32).fill(8)), X = b58(new Uint8Array(32).fill(9)), SHOP = b58(new Uint8Array(32).fill(10));

test('limits() says what the program really allows', { skip: !existsSync(new URL('../states.jsonl', import.meta.url)) && 'run the Rust test attack first: it writes states.jsonl' }, () => {
  const lines = readFileSync(new URL('../states.jsonl', import.meta.url), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  for (const s of lines) assert.equal(g.limits(g.parseVault(bytes(s.vault)), g.parseRecipient(bytes(s.tally)), BigInt(s.clock), BigInt(s.balance), BigInt(s.rent)).next, BigInt(s.top));
  assert.ok(lines.length > 500 && lines.some((s) => s.top === 0) && lines.some((s) => s.top > 0));
});

const pay = (n) => { const d = new Uint8Array(723); d[0] = 9; d.set(g.u64(n), 1); return b58(d); }, deposit = b58(g.concat(Uint8Array.of(13), g.u64(0)));
const ours = (data) => ({ programIdIndex: 0, accounts: [3, 1, 3, 4, 3, 3], data }), other = { programIdIndex: 2, accounts: [1], data: '' };
const tx = (instructions, err = null, innerInstructions = []) => ({ transaction: { message: { accountKeys: [P, V, X, X, SHOP], instructions } }, meta: { err, innerInstructions } });
const at = (i, code) => ({ InstructionError: [i, { Custom: code }] });
const look = (t) => g.attempts(t, P, V).map((a) => [a.name, a.amount, a.status, a.code]);

test('attempts() tells what happened from what did not', () => {
  assert.deepEqual(look(tx([ours(pay(5n))])), [['pay', 5n, 'succeeded', null]]);
  assert.deepEqual(look(tx([other, ours(pay(5n))], at(1, 7124))), [['pay', 5n, 'refused', 7124]]);
  assert.deepEqual(look(tx([ours(pay(5n)), other], at(1, 1))), [['pay', 5n, 'rolled back', null]]);
  assert.deepEqual(look(tx([other, ours(pay(5n))], at(0, 7124))), [['pay', 5n, 'not run', null]]);
  assert.deepEqual(look(tx([ours(pay(5n))], { InstructionError: [0, 'ComputationalBudgetExceeded'] })), [['pay', 5n, 'failed', null]]);
  assert.deepEqual(look(tx([ours(pay(5n))], { InsufficientFundsForRent: { account_index: 0 } })), [['pay', 5n, 'rolled back', null]]);
  assert.deepEqual(look(tx([other], at(0, 7124), [{ index: 0, instructions: [ours(pay(5n))] }])), [['pay', 5n, 'rolled back', null]]);
  assert.deepEqual(look(tx([other], null, [{ index: 0, instructions: [ours(pay(5n))] }])), [['pay', 5n, 'succeeded', null]]);
});
test('attempts() ignores what is not one', () => {
  for (const t of [null, undefined, {}, { transaction: { message: {} }, meta: null }]) assert.deepEqual(g.attempts(t, P, V), []);
  assert.deepEqual(look(tx([other])), []);
  assert.deepEqual(look(tx([{ ...ours(pay(5n)), data: b58(new Uint8Array([9, 1])) }], at(0, 7124))), []);
  assert.deepEqual(look(tx([{ ...ours(pay(5n)), accounts: [] }], at(0, 7124))), []);
  assert.deepEqual(g.attempts(tx([ours(pay(5n))]), P, SHOP), []);
  const d = { programIdIndex: 0, accounts: [3, 1, 3], data: deposit };
  assert.ok(!g.TAKES.has(g.attempts(tx([d], at(0, 7111)), P, V)[0].name));
});

test('a stop code that was shown is refused, also one from a failed transaction or another program call', async () => {
  const key = g.newKey(), w = { genesis: X, program: P, vault: V, origin: new Uint8Array(32).fill(1) }, at = { counter: 1n, until: 9n }, none = new Uint8Array(32);
  const c = [1, 2, 3, 4].map((n) => new Uint8Array(32).fill(n)), stop = (code) => ({ programIdIndex: 0, accounts: [1], data: b58(g.concat(Uint8Array.of(7), code)) });
  const codes = g.stopCodesIn([tx([stop(c[0])]), tx([stop(c[1])], at0(7119)), tx([other], null, [{ index: 0, instructions: [stop(c[2])] }])], P);
  const rules = (stopHash) => ({ agent: none, stopHash, minPayment: 0n, maxPayment: 0n, maxDay: 0n, maxRecipientDay: 0n, end: 0n, listedOnly: true, running: false });
  for (const code of c.slice(0, 3)) {
    await assert.rejects(g.owner.resume(key, w, at, g.stopHash(w, code), codes), /shown before/);
    await assert.rejects(g.owner.setRules(key, w, at, rules(g.stopHash(w, code)), codes), /shown before/);
  }
  await g.owner.resume(key, w, at, g.stopHash(w, c[3]), codes); await g.owner.setRules(key, w, at, rules(g.stopHash(w, c[3])), codes);
  await assert.rejects(g.owner.resume(key, w, at, g.stopHash(w, c[3]), g.stopCodesIn([], P, [c[3]])), /shown before/); // known from elsewhere
  await assert.rejects(g.owner.resume(key, w, at, g.stopHash(w, c[3])), /first read/); await assert.rejects(g.owner.resume(key, w, at, g.stopHash(w, c[3]), []), /first read/);
  await g.owner.resume(key, w, at, none); // no code at all needs no list
  assert.throws(() => g.stopCodesIn([null], P), /missing/);
});
const at0 = (code) => at(0, code);
