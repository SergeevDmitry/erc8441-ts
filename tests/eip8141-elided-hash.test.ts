import { keccak_256 } from '@noble/hashes/sha3.js';
import { describe, expect, it } from 'vitest';

import {
  ATOMIC_BATCH_FLAG,
  assertRevertingProofVerifier,
  ELIDED_FLAG,
  ERC7913_VERIFY_SELECTOR,
  FRAME_TX_TYPE,
  LEANSPHINCS_VERIFIER,
  MLDSA44_VERIFIER,
  StealthError,
  eip8141ElidedSigPreimage,
  eip8141ElidedTxPreimage,
  elideProofFrameData,
  validateWireFrameFlags,
} from '../src/index.ts';
import type { Eip8141FrameMode } from '../src/index.ts';

// EIP-8141 PR 12882 (soispoke, merged 2026-12-19): proof-elided tx & sig hash preimage
// + Ethereum Magicians EIP-8141 #215 (ernestognw & bernalli): fail-closed PROOF-frame verifier guard.

const key = new Uint8Array(32).fill(0xaa);
const msg = new Uint8Array(32).fill(0xbb);
const ALL_MODES: readonly Eip8141FrameMode[] = ['DEFAULT', 'VERIFY', 'SENDER', 'PROOF'];

describe('elideProofFrameData (EIP-8141 PR 12882)', () => {
  it('outputs k(1) || m(1) || key(32) || msg(32) || uint32be(proof.length) (70 bytes) with no raw proof bytes', () => {
    const proof = new Uint8Array(3732).fill(0xde);
    const elided = elideProofFrameData(key, msg, proof);

    expect(elided).toHaveLength(70);
    expect(elided[0]).toBe(32);
    expect(elided[1]).toBe(32);
    expect(elided.subarray(2, 34)).toEqual(key);
    expect(elided.subarray(34, 66)).toEqual(msg);
    // 3732 = 0x00000e94
    expect(Array.from(elided.subarray(66, 70))).toEqual([0x00, 0x00, 0x0e, 0x94]);
    // Raw proof sentinel byte 0xde must not appear anywhere in the elided output
    expect(elided.includes(0xde)).toBe(false);
  });

  it('proof-substitution hash invariance: different proof bytes of equal length yield the exact same elided digest', () => {
    const proofA = new Uint8Array(5682).fill(0x11);
    const proofB = new Uint8Array(5682).fill(0x99);
    proofB[0] = 0x42;
    proofB[5681] = 0x7f;

    const elidedA = elideProofFrameData(key, msg, proofA);
    const elidedB = elideProofFrameData(key, msg, proofB);

    expect(elidedA).toEqual(elidedB);
    expect(keccak_256(elidedA)).toEqual(keccak_256(elidedB));
  });

  it('length-change hash sensitivity: changing proof.length by +/-1 byte produces a distinct elided digest', () => {
    const baseLen = 3732;
    const elidedMinus = elideProofFrameData(key, msg, new Uint8Array(baseLen - 1).fill(0x55));
    const elidedBase = elideProofFrameData(key, msg, new Uint8Array(baseLen).fill(0x55));
    const elidedPlus = elideProofFrameData(key, msg, new Uint8Array(baseLen + 1).fill(0x55));

    expect(elidedMinus).toHaveLength(70);
    expect(elidedBase).toHaveLength(70);
    expect(elidedPlus).toHaveLength(70);

    const dMinus = Buffer.from(keccak_256(elidedMinus)).toString('hex');
    const dBase = Buffer.from(keccak_256(elidedBase)).toString('hex');
    const dPlus = Buffer.from(keccak_256(elidedPlus)).toString('hex');

    expect(dMinus).not.toBe(dBase);
    expect(dPlus).not.toBe(dBase);
    expect(dMinus).not.toBe(dPlus);
  });

  it('handles empty proof (length 0) and rejects invalid key/msg lengths', () => {
    const elidedEmpty = elideProofFrameData(key, msg, new Uint8Array(0));
    expect(elidedEmpty).toHaveLength(70);
    expect(Array.from(elidedEmpty.subarray(66, 70))).toEqual([0, 0, 0, 0]);

    expect(() => elideProofFrameData(new Uint8Array(31), msg, new Uint8Array(10))).toThrow(StealthError);
    expect(() => elideProofFrameData(key, new Uint8Array(65), new Uint8Array(10))).toThrow(StealthError);
    expect(() => elideProofFrameData(key, msg, 'not-bytes' as unknown as Uint8Array)).toThrow(StealthError);
  });
});

describe('validateWireFrameFlags (EIP-8141 PR 12882)', () => {
  it('constants match EIP-8141 specification', () => {
    expect(FRAME_TX_TYPE).toBe(0x06);
    expect(ATOMIC_BATCH_FLAG).toBe(0x04);
    expect(ELIDED_FLAG).toBe(0x40);
  });

  it('rejects ELIDED_FLAG (0x40) across all frame modes, standalone or combined with valid flags', () => {
    for (const mode of ALL_MODES) {
      expect(() => validateWireFrameFlags(mode, ELIDED_FLAG)).toThrow(StealthError);
      expect(() => validateWireFrameFlags(mode, ELIDED_FLAG | 0x01)).toThrow(StealthError);
      expect(() => validateWireFrameFlags(mode, ELIDED_FLAG | ATOMIC_BATCH_FLAG)).toThrow(StealthError);
    }
  });

  it('rejects reserved bits (3..5 and 7+) across all frame modes', () => {
    const reservedBits = [1 << 3, 1 << 4, 1 << 5, 1 << 7, 0x08 | 0x10, 0xff];
    for (const mode of ALL_MODES) {
      for (const flag of reservedBits) {
        expect(() => validateWireFrameFlags(mode, flag)).toThrow(StealthError);
      }
    }
  });

  it('accepts valid wire flags per mode and rejects mode-incompatible flags', () => {
    // DEFAULT & SENDER allow bits 0..2 (0x00..0x07)
    for (const mode of ['DEFAULT', 'SENDER'] as const) {
      for (let f = 0; f <= 0x07; f++) {
        expect(() => validateWireFrameFlags(mode, f)).not.toThrow();
      }
    }

    // VERIFY allows bits 0..1 (0x00..0x03) only; ATOMIC_BATCH_FLAG (0x04) is forbidden
    for (let f = 0; f <= 0x03; f++) {
      expect(() => validateWireFrameFlags('VERIFY', f)).not.toThrow();
    }
    expect(() => validateWireFrameFlags('VERIFY', ATOMIC_BATCH_FLAG)).toThrow(StealthError);
    expect(() => validateWireFrameFlags('VERIFY', 0x05)).toThrow(StealthError);

    // PROOF allows only 0x00 on the wire
    expect(() => validateWireFrameFlags('PROOF', 0x00)).not.toThrow();
    for (let f = 1; f <= 0x07; f++) {
      expect(() => validateWireFrameFlags('PROOF', f)).toThrow(StealthError);
    }
  });

  it('rejects non-integer, negative, out-of-byte, and unknown mode inputs', () => {
    expect(() => validateWireFrameFlags('DEFAULT', -1)).toThrow(StealthError);
    expect(() => validateWireFrameFlags('DEFAULT', 256)).toThrow(StealthError);
    expect(() => validateWireFrameFlags('DEFAULT', 1.5)).toThrow(StealthError);
    expect(() => validateWireFrameFlags('DEFAULT', Number.NaN)).toThrow(StealthError);
    expect(() => validateWireFrameFlags('UNKNOWN' as Eip8141FrameMode, 0)).toThrow(StealthError);
  });
});

describe('elided preimages (Hegota devnet-1: 0x06 || rlp(elided))', () => {
  // Minimal valid RLP list payload (0xf8 ... or 0xc4 0x01 0x02 0x03 0x04)
  const sampleRlpList = Uint8Array.of(0xc4, 0x01, 0x02, 0x03, 0x04);

  it('tx-hash and sig-hash preimages both start with 0x06 || rlp(elided)', () => {
    const txPre = eip8141ElidedTxPreimage(sampleRlpList);
    const sigPre = eip8141ElidedSigPreimage(sampleRlpList);

    expect(txPre[0]).toBe(FRAME_TX_TYPE);
    expect(txPre.subarray(1)).toEqual(sampleRlpList);
    expect(sigPre).toEqual(txPre);
  });

  it('rejects empty or non-RLP-list payloads so domain separation cannot be bypassed', () => {
    expect(() => eip8141ElidedTxPreimage(new Uint8Array(0))).toThrow(StealthError);
    expect(() => eip8141ElidedSigPreimage(new Uint8Array(0))).toThrow(StealthError);
    // A payload starting with 0x00 would break domain separation if allowed
    expect(() => eip8141ElidedTxPreimage(Uint8Array.of(0x00, 0xc0))).toThrow(StealthError);
    expect(() => eip8141ElidedSigPreimage(Uint8Array.of(0x00, 0xc0))).toThrow(StealthError);
    expect(() => eip8141ElidedTxPreimage(Uint8Array.of(0xbf, 0x01))).toThrow(StealthError);
  });
});

describe('assertRevertingProofVerifier (Magicians EIP-8141 #215 fail-closed guard)', () => {
  it('accepts protocol verifiers and reverting adapters', () => {
    expect(() =>
      assertRevertingProofVerifier({ address: MLDSA44_VERIFIER, revertsOnInvalid: true }),
    ).not.toThrow();
    expect(() =>
      assertRevertingProofVerifier({ address: LEANSPHINCS_VERIFIER, revertsOnInvalid: true }),
    ).not.toThrow();
    expect(() =>
      assertRevertingProofVerifier({
        address: '0x1111111111111111111111111111111111111111',
        revertsOnInvalid: true,
        returnsBoolean: false,
      }),
    ).not.toThrow();
  });

  it('blocks raw ERC-7913 (0x024ad318) verifiers even if caller mistakenly marks revertsOnInvalid', () => {
    expect(ERC7913_VERIFY_SELECTOR).toBe('0x024ad318');
    expect(() =>
      assertRevertingProofVerifier({
        address: '0x2222222222222222222222222222222222222222',
        revertsOnInvalid: true,
        selector: '0x024ad318',
      }),
    ).toThrow(StealthError);
    expect(() =>
      assertRevertingProofVerifier({
        address: '0x2222222222222222222222222222222222222222',
        revertsOnInvalid: false,
        selector: '0x024AD318',
      }),
    ).toThrow(StealthError);
  });

  it('blocks boolean non-reverting verifiers and any verifier without revertsOnInvalid: true', () => {
    expect(() =>
      assertRevertingProofVerifier({
        address: '0x3333333333333333333333333333333333333333',
        revertsOnInvalid: true,
        returnsBoolean: true,
      }),
    ).toThrow(StealthError);
    expect(() =>
      assertRevertingProofVerifier({
        address: '0x4444444444444444444444444444444444444444',
        revertsOnInvalid: false,
      }),
    ).toThrow(StealthError);
  });

  it('rejects malformed verifier addresses', () => {
    expect(() =>
      assertRevertingProofVerifier({
        address: '0x1234' as `0x${string}`,
        revertsOnInvalid: true,
      }),
    ).toThrow(StealthError);
  });
});
