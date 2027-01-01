// Types for the parts of guard.mjs that the plugin and its tests use.
import type { Address, Instruction } from '@solana/kit';

export type GuardKey = { hash: Uint8Array; publicKey: Uint8Array; secretKey: Uint8Array };
export type GuardWindow = { newest: bigint; spent: bigint[] };
export type GuardRules = {
    agent: Uint8Array; end: bigint; listedOnly: boolean; maxDay: bigint; maxPayment: bigint;
    maxRecipientDay: bigint; minPayment: bigint; running: boolean; stopHash: Uint8Array;
};
export type GuardVault = {
    agentCounter: bigint; counter: bigint; index: number; latest: bigint; origin: Uint8Array;
    owner: Uint8Array; rules: GuardRules; window: GuardWindow;
};
export type GuardRecipient = { recipient: Address; status: number; vault: Address; window: GuardWindow };
export type GuardRequest = { amount: bigint; id: bigint; reason: Uint8Array; recipient: Address; until: bigint };
export type GuardLimits = { ended: boolean; left: bigint; leftThere: bigint; next: bigint; running: boolean; spent: bigint; spentThere: bigint };
type Where = { genesis: Address; origin: Uint8Array; program: Address; vault: Address };
type At = { counter: bigint; until: bigint };
type GuardInstruction = Instruction & { accounts: NonNullable<Instruction['accounts']>; data: Uint8Array };

export const CLOCK: Address, SYSTEM: Address, VAULT_LEN: number, ERRORS: Record<number, string>;
export function newKey(): GuardKey;
export function keyFrom(publicKey: Uint8Array, secretKey: Uint8Array): GuardKey;
export function vaultAddress(program: Address, ownerHash: Uint8Array, index?: number): Promise<Address>;
export function recipientAddress(program: Address, vault: Address, to: Address): Promise<Address>;
export function requestAddress(program: Address, vault: Address, body: Uint8Array): Promise<Address>;
export function parseVault(data: Uint8Array): GuardVault | null;
export function parseRecipient(data: Uint8Array): GuardRecipient | null;
export function parseRequest(data: Uint8Array): (GuardRequest & { body: Uint8Array; paid: boolean; payer: Address; vault: Address }) | null;
export function parseClock(data: Uint8Array): bigint;
export function encodeRequest(request: GuardRequest): Uint8Array;
export function limits(vault: GuardVault, recipient: GuardRecipient | null, clock: bigint, balance?: bigint, rentMinimum?: bigint): GuardLimits;
export function stopCodesIn(transactions: unknown[], program: Address): Uint8Array[];
export function addKey(program: Address, payer: Address, publicKey: Uint8Array): Promise<GuardInstruction>;
export function create(program: Address, payer: Address, genesis: Address, ownerHash: Uint8Array, index?: number): Promise<GuardInstruction>;
export function deposit(program: Address, from: Address, vault: Address, amount: bigint): GuardInstruction;
export function approve(where: Where, ownerHash: Uint8Array, counter: bigint, body: Uint8Array, signature: Uint8Array): Promise<GuardInstruction>;
export const owner: {
    setRules(key: GuardKey, where: Where, at: At, rules: GuardRules, codes?: Uint8Array[]): Promise<GuardInstruction>;
    signApproval(key: GuardKey, where: Where, counter: bigint, body: Uint8Array): Promise<Uint8Array>;
    stop(key: GuardKey, where: Where, at: At): Promise<GuardInstruction>;
};
export const agent: {
    pay(key: GuardKey, where: Where, at: At, payer: Address, to: Address, amount: bigint, reference?: Uint8Array): Promise<GuardInstruction>;
    request(key: GuardKey, where: Where, payer: Address, body: Uint8Array): Promise<GuardInstruction>;
};
