import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { describe, expect, it } from 'vitest';

import { toHex } from '../src/bytes.ts';
import {
  LEANSPHINCS_VERIFIER,
  MLDSA44_VERIFIER,
  encodeMldsa44VerifierInput,
  mldsa44VerifierModel,
  signMldsa44Frame,
} from '../src/eip8141.ts';
import { StealthError } from '../src/errors.ts';
import {
  EMPTY_CODE_HASH,
  PQ_PARAM_SET_IDS,
  assertVerifierPinned,
  parseVerifierWord,
  type VerifierKat,
} from '../src/verifier-pin.ts';

const word = (b: boolean) => '0x' + (b ? '1' : '0').padStart(64, '0');
const CODE_A = '0x6080604052600160005260206000f3';
const CODE_B = '0x6080604052600060005260206000f3';
const hashOf = (code: string) => toHex(keccak_256(Uint8Array.from(Buffer.from(code.slice(2), 'hex'))));

const refused = async (p: Promise<unknown>, msg: RegExp) => {
  const e = await p.then(() => null, (x: unknown) => x);
  expect(e).toBeInstanceOf(StealthError);
  expect((e as StealthError).code).toBe('unpinned-verifier');
  expect((e as StealthError).message).toMatch(msg);
};

// Real ML-DSA-44 KATs through the off-chain verifier model.
const keys = ml_dsa44.keygen(new Uint8Array(32).fill(7));
const msg = new Uint8Array(32).fill(1);
const frame = signMldsa44Frame(keys.secretKey, keys.publicKey, msg);
const good = encodeMldsa44VerifierInput(frame.key, msg, frame.proof);
const bad = good.slice();
bad[bad.length - 1]! ^= 1;
const KATS: VerifierKat[] = [{ input: good, valid: true }, { input: bad, valid: false }];
const hexToBytes = (h: string) => Uint8Array.from(Buffer.from(h.slice(2), 'hex'));
const precompile = (model: (i: Uint8Array) => boolean) => ({
  getCode: async () => '0x',
  call: async (_a: string, data: string) => word(model(hexToBytes(data))),
});

describe('verifier pin: address + code hash + parameter set', () => {
  it('parameter set ids carry the lengths', () => {
    expect(PQ_PARAM_SET_IDS['ml-dsa-44']).toBe('ml-dsa-44/pk1312/sig2420');
    expect(PQ_PARAM_SET_IDS.leansphincs).toBe('leansphincs/pk40/sig6772');
    expect(EMPTY_CODE_HASH).toBe('0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');
  });

  it('contract verifier: accepted only with a pinned code hash', async () => {
    const io = { getCode: async () => CODE_A };
    const ok = await assertVerifierPinned({ scheme: 'leansphincs', paramSet: PQ_PARAM_SET_IDS.leansphincs, codeHashes: [hashOf(CODE_A)] }, io);
    expect(ok).toEqual({ kind: 'contract', address: LEANSPHINCS_VERIFIER, codeHash: hashOf(CODE_A), paramSet: 'leansphincs/pk40/sig6772' });
  });

  it('in-place replacement at the same address is refused (0x81a3, 11 Dec)', async () => {
    const pin = { scheme: 'leansphincs' as const, paramSet: PQ_PARAM_SET_IDS.leansphincs, codeHashes: [hashOf(CODE_A)] };
    await refused(assertVerifierPinned(pin, { getCode: async () => CODE_B }), /not pinned/);
  });

  it('code at the address but no pins: refused, never trusted by address', async () => {
    await refused(assertVerifierPinned({ scheme: 'leansphincs', paramSet: PQ_PARAM_SET_IDS.leansphincs }, { getCode: async () => CODE_A }), /not pinned/);
  });

  it('a delegated EOA at the verifier address is refused', async () => {
    const io = { getCode: async () => '0xef0100' + '11'.repeat(20) };
    await refused(assertVerifierPinned({ scheme: 'leansphincs', paramSet: PQ_PARAM_SET_IDS.leansphincs, codeHashes: [hashOf('0xef0100' + '11'.repeat(20))] }, io), /delegated EOA/);
  });

  it('reviewed parameter set must match the one encoded here (old 32-byte leanSPHINCS key)', async () => {
    await refused(assertVerifierPinned({ scheme: 'leansphincs', paramSet: 'leansphincs/pk32/sig5646', codeHashes: [hashOf(CODE_A)] }, { getCode: async () => CODE_A }), /parameter set/);
  });

  it('no code: refused unless precompiles are allowed', async () => {
    await refused(assertVerifierPinned({ scheme: 'ml-dsa-44', paramSet: PQ_PARAM_SET_IDS['ml-dsa-44'] }, precompile(mldsa44VerifierModel), KATS), /precompiles are not allowed/);
  });

  it('precompile: pinned by real ML-DSA-44 known-answer tests', async () => {
    const ok = await assertVerifierPinned({ scheme: 'ml-dsa-44', paramSet: PQ_PARAM_SET_IDS['ml-dsa-44'], allowPrecompile: true }, precompile(mldsa44VerifierModel), KATS);
    expect(ok).toEqual({ kind: 'precompile', address: MLDSA44_VERIFIER, katsPassed: 2, paramSet: 'ml-dsa-44/pk1312/sig2420' });
  });

  it('precompile replaced in place (verifies something else): the valid KAT fails', async () => {
    await refused(assertVerifierPinned({ scheme: 'ml-dsa-44', paramSet: PQ_PARAM_SET_IDS['ml-dsa-44'], allowPrecompile: true }, precompile(() => false), KATS), /expected true, got false/);
  });

  it('precompile that accepts everything: the invalid KAT fails', async () => {
    await refused(assertVerifierPinned({ scheme: 'ml-dsa-44', paramSet: PQ_PARAM_SET_IDS['ml-dsa-44'], allowPrecompile: true }, precompile(() => true), KATS), /expected false, got true/);
  });

  it('precompile needs both a valid and an invalid KAT, and eth_call', async () => {
    const pin = { scheme: 'ml-dsa-44' as const, paramSet: PQ_PARAM_SET_IDS['ml-dsa-44'], allowPrecompile: true };
    await refused(assertVerifierPinned(pin, precompile(mldsa44VerifierModel), [KATS[0]!]), /one valid and one invalid/);
    await refused(assertVerifierPinned(pin, { getCode: async () => '0x' }, KATS), /needs eth_call/);
  });

  it('malformed or failing output is a failure, not a verdict', async () => {
    const pin = { scheme: 'ml-dsa-44' as const, paramSet: PQ_PARAM_SET_IDS['ml-dsa-44'], allowPrecompile: true };
    await refused(assertVerifierPinned(pin, { getCode: async () => '0x', call: async () => '0x' }, KATS), /not a 0\/1 word/);
    await refused(assertVerifierPinned(pin, { getCode: async () => '0x', call: async () => '0x' + '0'.repeat(63) + '2' }, KATS), /not a 0\/1 word/);
    await refused(assertVerifierPinned(pin, { getCode: async () => '0x', call: async () => { throw new Error('rpc down'); } }, KATS), /call failed/);
    expect(parseVerifierWord(word(true))).toBe(true);
    expect(parseVerifierWord(word(false))).toBe(false);
    expect(parseVerifierWord(word(true) + '00')).toBe(null);
  });

  it('unknown scheme names are refused, including prototype keys', async () => {
    for (const s of ['toString', 'constructor', '__proto__', 'slh-dsa']) {
      const e = await assertVerifierPinned({ scheme: s as never, paramSet: 'x' }, { getCode: async () => CODE_A }).catch((x: unknown) => x);
      expect((e as StealthError).code).toBe('invalid-suite');
    }
  });
});
