import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { describe, expect, it } from 'vitest';

import {
  buildLeanSphincsFrameProof,
  buildMldsa44FrameProof,
  buildPqFrameProof,
  encodeLeanSphincsVerifierInput,
  encodeMldsa44VerifierInput,
  encodePqVerifierInput,
  LEANSPHINCS_CLAIM_LENGTHS,
  LEANSPHINCS_INPUT_LENGTH,
  LEANSPHINCS_MSG_LENGTH,
  LEANSPHINCS_PK_LENGTH,
  LEANSPHINCS_PROOF_LENGTH,
  LEANSPHINCS_SIG_LENGTH,
  LEANSPHINCS_VERIFIER,
  leanSphincsSignedMessage,
  MLDSA44_VERIFIER,
  mldsa44VerifierModel,
  parseLeanSphincsVerifierInput,
  parsePqFrameProof,
  PQ_FRAME_SCHEMES,
  pqClaimKey,
  StealthError,
  type PqFrameScheme,
} from '../src/index.ts';

const msg32 = keccak_256(new TextEncoder().encode('eip-8141 claim key'));
const msg40 = Uint8Array.from({ length: 40 }, (_, i) => (i * 13 + 3) & 0xff);
const { publicKey: mldsaPk, secretKey: mldsaSk } = ml_dsa44.keygen(new Uint8Array(32).fill(9));
// leanSPHINCS (Hegota devnet-1): 40B PK, 40B msg, 6772B sig. Length-correct placeholder bytes.
const lsPk = Uint8Array.from({ length: 40 }, (_, i) => i + 1);
const lsSig = Uint8Array.from({ length: 6772 }, (_, i) => (i * 7) & 0xff);
// ML-DSA-44 is below 160 bits and requires allowBelow160.
const OPT = { allowBelow160: true } as const;

function code(fn: () => unknown): string | undefined {
  try {
    fn();
  } catch (e) {
    return e instanceof StealthError ? e.code : 'other';
  }
  return undefined;
}

describe('EIP-8141 claim key: Hegota devnet-1 leanSPHINCS (full 40B PK) and ML-DSA-44 (keccak256(pk))', () => {
  it('leanSPHINCS constants match Hegota devnet-1 (tests-hegota-devnet@v1.0.0)', () => {
    expect(LEANSPHINCS_VERIFIER).toMatch(/^0x0{36}81a3$/);
    expect(LEANSPHINCS_PK_LENGTH).toBe(40);
    expect(LEANSPHINCS_MSG_LENGTH).toBe(40);
    expect(LEANSPHINCS_SIG_LENGTH).toBe(6772);
    expect(LEANSPHINCS_PROOF_LENGTH).toBe(6772);
    expect(Array.from(LEANSPHINCS_CLAIM_LENGTHS)).toEqual([40, 40]);
    expect(LEANSPHINCS_INPUT_LENGTH).toBe(2 + 40 + 40 + 6772);
    expect(LEANSPHINCS_INPUT_LENGTH).toBe(6854);
    expect(PQ_FRAME_SCHEMES['ml-dsa-44'].verifier).toBe(MLDSA44_VERIFIER);
    expect(PQ_FRAME_SCHEMES.leansphincs.verifier).toBe(LEANSPHINCS_VERIFIER);
  });

  it('claim key is keccak256(pk) for ML-DSA-44 and full 40-byte pk for leanSPHINCS', () => {
    expect(pqClaimKey('ml-dsa-44', mldsaPk, OPT)).toEqual(keccak_256(mldsaPk));
    expect(pqClaimKey('leansphincs', lsPk)).toEqual(lsPk);
    expect(pqClaimKey('leansphincs', lsPk).length).toBe(40);
    expect(code(() => pqClaimKey('leansphincs', new Uint8Array(40)))).toBe('invalid-key');
  });

  it('the ML-DSA-44 builder and the generic builder give the same bytes', () => {
    const sig = ml_dsa44.sign(msg32, mldsaSk);
    expect(buildMldsa44FrameProof(mldsaPk, sig)).toEqual(buildPqFrameProof('ml-dsa-44', mldsaPk, sig, OPT));
    const f = buildPqFrameProof('ml-dsa-44', mldsaPk, sig, OPT);
    const input = encodePqVerifierInput('ml-dsa-44', f.key, msg32, f.proof, OPT);
    expect(input).toEqual(encodeMldsa44VerifierInput(f.key, msg32, f.proof));
    expect(mldsa44VerifierModel(input)).toBe(true);
  });

  it('leanSPHINCS proof is sig (6772 B) and verifier input is k||m||pk||msg||sig (6854 B)', () => {
    const f = buildLeanSphincsFrameProof(lsPk, lsSig, { scheme: 'leansphincs' });
    expect(f.key).toEqual(lsPk);
    expect(f.proof.length).toBe(6772);
    expect(parsePqFrameProof('leansphincs', f.proof)).toEqual({ pk: new Uint8Array(0), sig: lsSig });
    const input = encodePqVerifierInput('leansphincs', f.key, msg40, f.proof);
    expect(input).toEqual(encodeLeanSphincsVerifierInput(lsPk, msg40, lsSig));
    expect(input.length).toBe(6854);
    expect(input[0]).toBe(40);
    expect(input[1]).toBe(40);
    expect(input.subarray(2, 42)).toEqual(lsPk);
    expect(input.subarray(42, 82)).toEqual(msg40);
    expect(input.subarray(82)).toEqual(lsSig);
    expect(parseLeanSphincsVerifierInput(input)).toEqual({ pk: lsPk, msg: msg40, sig: lsSig });
  });

  it('a key of one scheme cannot be used as the other (pk length checked first)', () => {
    expect(code(() => pqClaimKey('leansphincs', mldsaPk))).toBe('invalid-length');
    expect(code(() => pqClaimKey('ml-dsa-44', lsPk, OPT))).toBe('invalid-length');
    expect(code(() => buildPqFrameProof('leansphincs', lsPk, lsSig.slice(1)))).toBe('invalid-length');
    expect(code(() => parsePqFrameProof('leansphincs', new Uint8Array(6773)))).toBe('invalid-length');
  });

  it('refuses a claim key that is not keccak256(pk) for ML-DSA-44, and an unknown scheme', () => {
    const sig = ml_dsa44.sign(msg32, mldsaSk);
    const f = buildPqFrameProof('ml-dsa-44', mldsaPk, sig, OPT);
    const wrong = f.key.slice();
    wrong[0]! ^= 1;
    expect(code(() => encodePqVerifierInput('ml-dsa-44', wrong, msg32, f.proof, OPT))).toBe('key-mismatch');
    expect(code(() => pqClaimKey('slh-dsa' as PqFrameScheme, lsPk))).toBe('invalid-suite');
  });

  it('leanSphincsSignedMessage zero-pads a 32-byte msg to 40 bytes', () => {
    const padded = leanSphincsSignedMessage(msg32);
    expect(padded.length).toBe(40);
    expect(padded.subarray(0, 32)).toEqual(msg32);
    expect(padded.subarray(32)).toEqual(new Uint8Array(8));
  });
});
