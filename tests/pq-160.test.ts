import { ml_dsa44, ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { describe, expect, it } from 'vitest';

import {
  assertVerifierPinned,
  buildLeanSphincsFrameProof,
  buildMldsa44FrameProof,
  buildPqFrameProof,
  DEFAULT_PQ_FRAME_SCHEME,
  encodePqVerifierInput,
  LEANSPHINCS160_CONTEXT,
  LEANSPHINCS160_MSG_LENGTH,
  LEANSPHINCS160_PK_LENGTH,
  LEANSPHINCS160_SIG_LENGTH,
  LEANSPHINCS_VERIFIER,
  leanSphincsSignedMessage,
  MLDSA65_PK_LENGTH,
  MLDSA65_SIG_LENGTH,
  mldsa65VerifierModel,
  parsePqFrameProof,
  PQ_FRAME_SCHEMES,
  PQ_PARAM_SET_IDS,
  pqClaimKey,
  signMldsa44Frame,
  signMldsa65Frame,
  StealthError,
  type PqFrameScheme,
} from '../src/index.ts';

const msg32 = keccak_256(new TextEncoder().encode('160-bit frame'));
const msg40 = Uint8Array.from({ length: 40 }, (_, i) => (i * 5 + 1) & 0xff);
const ls160Pk = Uint8Array.from({ length: 40 }, (_, i) => i + 1);
const ls160Sig = Uint8Array.from({ length: 6772 }, (_, i) => (i * 11) & 0xff);
const ls144Pk = Uint8Array.from({ length: 36 }, (_, i) => i + 1);
const ls144Sig = Uint8Array.from({ length: 5646 }, (_, i) => (i * 7) & 0xff);

function code(fn: () => unknown): string | undefined {
  try {
    fn();
  } catch (e) {
    return e instanceof StealthError ? e.code : 'other';
  }
  return undefined;
}

describe('160-bit defaults for EIP-8141 proof frames (Hegota devnet-1 & Magicians 30775)', () => {
  it('leanSPHINCS 160-bit sizes match ethereum/lean-sphincs (N = 20, FORS 17x10, layers 5, 5, 20, WOTS+C v = 40)', () => {
    const N = 20;
    const K = 17;
    const A = 10;
    const V = 40;
    const layers = [5, 5, 20];
    expect(LEANSPHINCS160_PK_LENGTH).toBe(2 * N);
    expect(LEANSPHINCS160_SIG_LENGTH).toBe(N + K * (A + 1) * N + layers.reduce((s, h) => s + 4 + V * N + h * N, 0));
    expect(LEANSPHINCS160_SIG_LENGTH).toBe(6772);
    expect(LEANSPHINCS160_MSG_LENGTH).toBe(40);
    expect(LEANSPHINCS160_CONTEXT).toBe('leanSPHINCS:160-v1');
  });

  it('default scheme is the 160-bit leanSPHINCS set on 0x81a3, and every set says whether it meets 160', () => {
    expect(DEFAULT_PQ_FRAME_SCHEME).toBe('leansphincs-160');
    for (const [scheme, p] of Object.entries(PQ_FRAME_SCHEMES)) {
      expect(p.meets160, scheme).toBe(p.securityBits >= 159);
    }
    expect(PQ_FRAME_SCHEMES['leansphincs-160'].verifier).toBe(LEANSPHINCS_VERIFIER);
    expect(PQ_FRAME_SCHEMES.leansphincs.verifier).toBe(LEANSPHINCS_VERIFIER);
    expect(PQ_FRAME_SCHEMES.leansphincs.meets160).toBe(true);
    expect(PQ_FRAME_SCHEMES['ml-dsa-65']).toMatchObject({ verifier: null, pkLength: 1952, sigLength: 3309, meets160: true });
    expect(PQ_FRAME_SCHEMES['ml-dsa-44'].meets160).toBe(false);
  });

  it('buildLeanSphincsFrameProof uses Hegota devnet-1 layout (full 40B PK in key, 6772B sig proof, 6854B verifier input)', () => {
    const f = buildLeanSphincsFrameProof(ls160Pk, ls160Sig);
    expect(f.key).toEqual(ls160Pk);
    expect(f.proof.length).toBe(6772);
    expect(parsePqFrameProof('leansphincs-160', f.proof)).toEqual({ pk: new Uint8Array(0), sig: ls160Sig });
    expect(encodePqVerifierInput('leansphincs-160', f.key, msg40, f.proof).length).toBe(2 + 40 + 40 + 6772);
    expect(code(() => buildLeanSphincsFrameProof(ls144Pk, ls144Sig))).toBe('invalid-length');
  });

  it('ML-DSA-44 still needs explicit allowBelow160 opt-in', () => {
    expect(code(() => buildPqFrameProof('ml-dsa-44', new Uint8Array(1312), new Uint8Array(2420)))).toBe('invalid-suite');
    const { publicKey, secretKey } = ml_dsa44.keygen(new Uint8Array(32).fill(2));
    const f = signMldsa44Frame(secretKey, publicKey, msg32);
    expect(buildMldsa44FrameProof(publicKey, f.proof.subarray(1312))).toEqual(f);
  });

  it('rejects legacy 36-byte PK / 5646-byte sig and invalid schemes', () => {
    expect(code(() => pqClaimKey('leansphincs-160', ls144Pk))).toBe('invalid-length');
    expect(code(() => pqClaimKey('leansphincs', ls144Pk))).toBe('invalid-length');
    expect(code(() => buildLeanSphincsFrameProof(ls160Pk, ls160Sig.slice(1)))).toBe('invalid-length');
    expect(code(() => buildLeanSphincsFrameProof(ls160Pk, ls160Sig, { scheme: 'ml-dsa-65' as never }))).toBe('invalid-suite');
    expect(code(() => pqClaimKey('leansphincs-128' as PqFrameScheme, ls160Pk))).toBe('invalid-suite');
  });

  it('signed message pads 32-byte msg to 40 bytes', () => {
    const m160 = leanSphincsSignedMessage(msg32);
    expect(m160.length).toBe(40);
    expect(m160.subarray(0, 32)).toEqual(msg32);
    expect(m160.subarray(32)).toEqual(new Uint8Array(8));
    expect(leanSphincsSignedMessage(msg32, { scheme: 'leansphincs' }).length).toBe(40);
  });

  it('ML-DSA-65 frame: sign, encode and verify with the PR 12902 layout; tampering fails', () => {
    const { publicKey, secretKey } = ml_dsa65.keygen(new Uint8Array(32).fill(6));
    expect(publicKey.length).toBe(MLDSA65_PK_LENGTH);
    const f = signMldsa65Frame(secretKey, publicKey, msg32);
    expect(f.proof.length).toBe(MLDSA65_PK_LENGTH + MLDSA65_SIG_LENGTH);
    const input = encodePqVerifierInput('ml-dsa-65', f.key, msg32, f.proof);
    expect(mldsa65VerifierModel(input)).toBe(true);
    const flipped = input.slice();
    flipped[flipped.length - 1]! ^= 1;
    expect(mldsa65VerifierModel(flipped)).toBe(false);
    const wrongKey = input.slice();
    wrongKey[0]! ^= 1;
    expect(mldsa65VerifierModel(wrongKey)).toBe(false);
    expect(mldsa65VerifierModel(input.subarray(1))).toBe(false);
  });

  it('parameter set ids reflect Hegota devnet-1 (pk40/sig6772), and ml-dsa-65 has no default verifier address', async () => {
    expect(PQ_PARAM_SET_IDS['leansphincs-160']).toBe('leansphincs-160/pk40/sig6772');
    expect(PQ_PARAM_SET_IDS.leansphincs).toBe('leansphincs/pk40/sig6772');
    expect(PQ_PARAM_SET_IDS['ml-dsa-65']).toBe('ml-dsa-65/pk1952/sig3309');
    const io = { getCode: async () => '0x6000' };
    await expect(assertVerifierPinned({ scheme: 'ml-dsa-65', paramSet: PQ_PARAM_SET_IDS['ml-dsa-65'] }, io)).rejects.toThrow(/20-byte address/);
  });
});
