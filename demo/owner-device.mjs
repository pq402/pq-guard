/**
 * The owner's device: the only place where the owner's Falcon key is. In real life a phone or a second computer, here a process of its own.
 *
 *   node demo/owner-device.mjs <its folder>
 *
 * Reads one line of JSON at a time from its input: { "vault": address, "request": hex of the 88-byte body }. Everything on that line is untrusted.
 * Answers with one line: { "shown": what the screen says, "signature": hex } or { "shown", "refused": why }.
 * It gets the counter, the clock and the vault's state from its own connection to the network, never from the line, and the network, program, vault and
 * origin from what it was told when the vault was made. DEMO ONLY: the person's answer comes from the file `person-says-yes-to.json`.
 */
import { appendFileSync, existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { connect } from '../client/rpc.mjs';
import * as g from '../client/guard.mjs';
import { loadKey } from './chain.mjs';

const dir = process.argv[2], at = (f) => join(dir, f), json = (f) => JSON.parse(readFileSync(at(f), 'utf8'));
const pinned = json('pinned.json'), owner = loadKey(at('owner.falcon.json')), rpc = connect(pinned.rpc, pinned.program);
const signed = () => (existsSync(at('signed.jsonl')) ? readFileSync(at('signed.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l)) : []);

async function answer(line) {
  const { vault, request } = JSON.parse(line), pin = pinned.vaults[vault];
  if (!pin) return { shown: '', refused: 'I do not know this vault' };
  if (!/^[0-9a-f]{176}$/.test(request)) return { shown: '', refused: 'this is not a request' };
  const body = Uint8Array.from(Buffer.from(request, 'hex')), r = g.parseRequestBody(body), now = await rpc.clock(), v = await rpc.vault(vault);
  const shown = `Pay ${Number(r.amount) / 1e9} SOL from "${pin.name}" to ${r.recipient}? Good until ${new Date(Number(r.until) * 1000).toISOString()}. Request number ${r.id}.`;
  if (r.until < now || r.until - now > g.MAX_AHEAD) return { shown, refused: 'its date is wrong' };
  if (Buffer.from(v.origin).toString('hex') !== pin.origin) return { shown, refused: 'this is not the vault I know' };
  if (signed().some((s) => s.vault === vault && s.recipient === r.recipient && s.amount === String(r.amount))) return { shown, refused: 'I have signed the same payment before. A second one has to be a new decision' };
  const yes = existsSync(at('person-says-yes-to.json')) ? json('person-says-yes-to.json') : {};
  if (yes.recipient !== r.recipient || yes.amount !== String(r.amount)) return { shown, refused: 'the person said no' };
  const w = { genesis: pinned.genesis, program: pinned.program, vault, origin: v.origin };
  appendFileSync(at('signed.jsonl'), JSON.stringify({ vault, recipient: r.recipient, amount: String(r.amount), counter: String(v.counter) }) + '\n', { mode: 0o600 });
  return { shown, counter: String(v.counter), signature: Buffer.from(await g.owner.signApproval(owner, w, v.counter, body)).toString('hex') };
}
for await (const line of createInterface({ input: process.stdin })) {
  try { console.log(JSON.stringify(await answer(line))); } catch { console.log(JSON.stringify({ shown: '', refused: 'I could not read this' })); }
}
