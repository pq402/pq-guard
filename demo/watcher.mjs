/**
 * Freeze after repeated refused attempts. The program cannot count them: a failed transaction changes nothing on Solana except the fee payer's
 * balance. But failed transactions are on chain for everyone to read. So this watcher reads them, and holds one thing: the stop code. With that it can
 * stop the vault, once, and do nothing else. It counts only attempts that the agent's own key signed and that went over a rule.
 *
 * What it does not do: a thief who tries things out on a simulator first never shows up here, and there are a few seconds between the attempt and the stop.
 * The limits hold with or without it. Do not run it for a vault whose agent key is public: anyone could make it stop the vault.
 */
import * as g from '../client/guard.mjs';

const OVER_A_RULE = new Set([7122, 7123, 7124, 7125, 7126]);
/** The number of different signed attempts that went over a rule, among the vault's last 1,000 transactions. */
export async function countOverRules(rpc, program, vault) {
  const list = await rpc.call('getSignaturesForAddress', vault, { limit: 1000, commitment: 'confirmed' }), different = new Set();
  for (const { signature } of list.filter((s) => s.err)) {
    const tx = await rpc.transaction(signature);
    // One old signature can be sent again and again, so count what was signed, not what was sent.
    for (const a of g.attempts(tx, program, vault)) if (a.name === 'pay' && a.status === 'refused' && OVER_A_RULE.has(a.code)) different.add(tx.transaction.message.instructions[tx.meta.err.InstructionError[0]].data);
  }
  return different.size;
}
/** Stops the vault if there were `limit` or more. `wallet` only pays the fee. */
export async function stopIfTooMany(rpc, program, vault, code, wallet, limit) {
  const count = await countOverRules(rpc, program, vault);
  return { count, result: count >= limit ? await rpc.send(wallet, [g.stopWithCode(program, vault, code)]) : null };
}
