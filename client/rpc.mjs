// A few JSON-RPC calls to a validator on this computer. Refuses any other address.
import { appendTransactionMessageInstructions, assertIsFullySignedTransaction, compileTransaction, createKeyPairSignerFromBytes, createTransactionMessage, getBase64EncodedWireTransaction, getSignatureFromTransaction, partiallySignTransaction, pipe, setTransactionMessageFeePayer, setTransactionMessageLifetimeUsingBlockhash } from '@solana/kit';
import { readFileSync } from 'node:fs';
import { CLOCK, computeLimit, parseClock, parseRecipient, parseVault, recipientAddress, stopCodesIn } from './guard.mjs';

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
export const loadWallet = async (path) => createKeyPairSignerFromBytes(Uint8Array.from(JSON.parse(readFileSync(path, 'utf8'))));

/** With `program`, `vault` and `recipient` refuse accounts that the program does not own. */
export function connect(url, program) {
  if (!/^http:\/\/127\.0\.0\.1:\d+$/.test(url)) throw new Error('only a validator on this computer');
  let n = 0;
  const call = async (method, ...params) => {
    const r = await (await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: ++n, method, params }) })).json();
    if (r.error) throw Object.assign(new Error(`${method}: ${r.error.message}`), { data: r.error.data });
    return r.result;
  };
  const c = { commitment: 'confirmed' };
  const rpc = {
    call,
    account: async (a) => { const v = (await call('getAccountInfo', a, { ...c, encoding: 'base64' })).value; return v && { lamports: BigInt(v.lamports), owner: v.owner, data: Uint8Array.from(Buffer.from(v.data[0], 'base64')) }; },
    balance: async (a) => BigInt((await call('getBalance', a, c)).value),
    rent: async (bytes) => BigInt(await call('getMinimumBalanceForRentExemption', bytes)),
    clock: async () => parseClock((await rpc.account(CLOCK)).data),
    vault: async (a, owner = program) => { const x = await rpc.account(a), v = x && x.owner === owner && parseVault(x.data); return v ? { ...v, lamports: x.lamports } : null; },
    recipient: async (owner, vault, to) => { const x = await rpc.account(await recipientAddress(owner, vault, to)); return x && x.owner === owner ? parseRecipient(x.data) : null; },
    transaction: (s) => call('getTransaction', s, { ...c, encoding: 'json', maxSupportedTransactionVersion: 0 }),
    /** The stop codes that this vault's whole history shows. For owner.setRules and owner.resume. `more`: codes you know were shown, for example of another vault. */
    async shownStopCodes(owner, vault, more = []) {
      const all = [];
      for (let before; ;) {
        const page = await call('getSignaturesForAddress', vault, { ...c, limit: 1000, ...(before && { before }) });
        for (const { signature } of page) all.push(await rpc.transaction(signature));
        if (page.length < 1000) return stopCodesIn(all, owner, more);
        before = page.at(-1).signature;
      }
    },
    /** Sends without a trial run, so that a refused attempt lands on chain. Resolves with { signature, err, tx, bytes }. */
    async send(feePayer, instructions, signers = [], { limit = 300_000 } = {}) {
      const { blockhash, lastValidBlockHeight } = (await call('getLatestBlockhash', c)).value;
      const m = pipe(createTransactionMessage({ version: 'legacy' }), (x) => setTransactionMessageFeePayer(feePayer.address, x), (x) => setTransactionMessageLifetimeUsingBlockhash({ blockhash, lastValidBlockHeight: BigInt(lastValidBlockHeight) }, x), (x) => appendTransactionMessageInstructions([computeLimit(limit), ...instructions], x));
      const signed = await partiallySignTransaction([feePayer, ...signers].map((s) => s.keyPair), compileTransaction(m));
      assertIsFullySignedTransaction(signed);
      const wire = getBase64EncodedWireTransaction(signed), signature = getSignatureFromTransaction(signed);
      await call('sendTransaction', wire, { encoding: 'base64', skipPreflight: true, maxRetries: 20 });
      for (let i = 0; i < 200; i++) {
        const s = (await call('getSignatureStatuses', [signature])).value[0];
        if (s && s.confirmationStatus !== 'processed') { const tx = await rpc.transaction(signature); if (tx) return { signature, err: s.err, tx, bytes: Buffer.from(wire, 'base64').length }; }
        await sleep(100);
      }
      throw new Error(`no result for ${signature}`);
    },
  };
  return rpc;
}
export { generateKeyPairSigner, getProgramDerivedAddress } from '@solana/kit';
