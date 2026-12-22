import { keccak_256 } from '@noble/hashes/sha3.js';
import { describe, expect, it } from 'vitest';

import {
  encodeProofClaim,
  keccak40,
  LEANSPHINCS40_DEFAULT_PROFILE,
  leanSphincs160Message,
  leanSphincsSignedMessage,
  proofClaimLength,
  resolveProofClaim,
  StealthError,
} from '../src/index.ts';

// 40-byte leanSPHINCS profile behind a flag (ethereum/EIPs PRs 12930, 12931, 12932, open).
const preimage = new TextEncoder().encode('frame tx signing preimage');
const msg32 = new Uint8Array(32).fill(0x11);
const key = new Uint8Array(32).fill(0x22);

describe('keccak40', () => {
  it('first 32 bytes are keccak256 of the same preimage, 40 bytes long', () => {
    const h = keccak40(preimage);
    expect(h).toHaveLength(40);
    expect(Buffer.from(h.subarray(0, 32)).toString('hex')).toBe(Buffer.from(keccak_256(preimage)).toString('hex'));
  });

  it('empty input: first 32 bytes are the well-known keccak256 of ""', () => {
    expect(Buffer.from(keccak40(new Uint8Array()).subarray(0, 32)).toString('hex')).toBe('c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');
  });

  it('the 8 extra bytes are not zero padding', () => {
    expect(keccak40(preimage).subarray(32).every((b) => b === 0)).toBe(false);
  });
});

describe('leanSphincs160Message: flag off by default', () => {
  it('default profile is sighash40 (Hegota devnet-1); pad8 remains explicit opt-in', () => {
    expect(LEANSPHINCS40_DEFAULT_PROFILE).toBe('sighash40');
    const h = keccak40(preimage);
    expect(leanSphincs160Message({ sigHash40: h })).toEqual(h);
    expect(leanSphincs160Message({ profile: 'pad8', msg: msg32 })).toEqual(leanSphincsSignedMessage(msg32));
  });

  it('sighash40 uses the 40-byte signature hash as is', () => {
    const h = keccak40(preimage);
    expect(leanSphincs160Message({ profile: 'sighash40', sigHash40: h })).toEqual(h);
    expect(leanSphincs160Message({ profile: 'sighash40', sigHash40: h })).not.toEqual(leanSphincs160Message({ profile: 'pad8', msg: h.subarray(0, 32) }));
  });

  it('sighash40 refuses a 32-byte digest and a missing hash; unknown profiles throw', () => {
    expect(() => leanSphincs160Message({ profile: 'sighash40', sigHash40: msg32 })).toThrow(StealthError);
    expect(() => leanSphincs160Message({ profile: 'sighash40', msg: msg32 })).toThrow(StealthError);
    expect(() => leanSphincs160Message({})).toThrow(StealthError);
    expect(() => leanSphincs160Message({ profile: 'pad4' as never, msg: msg32 })).toThrow(StealthError);
  });
});

describe('variable-length claims (PR 12930) and resolve_claim (PR 12931)', () => {
  it('encodes k || m || key || msg and measures it', () => {
    const c = encodeProofClaim(new Uint8Array(40).fill(1), new Uint8Array(40));
    expect(c[0]).toBe(40);
    expect(c[1]).toBe(40);
    expect(proofClaimLength(c)).toBe(82);
    expect(proofClaimLength(new Uint8Array([...c, 9, 9, 9]))).toBe(82);
  });

  it('32 and 40 zero bytes stand for the signature hash of that length', () => {
    const h = keccak40(preimage);
    const r32 = resolveProofClaim(encodeProofClaim(key, new Uint8Array(32)), h);
    const r40 = resolveProofClaim(encodeProofClaim(key, new Uint8Array(40)), h);
    expect(r32.subarray(34)).toEqual(h.subarray(0, 32));
    expect(r40.subarray(34)).toEqual(h);
  });

  it('all-zero messages of other lengths and non-zero messages are literal', () => {
    const h = keccak40(preimage);
    for (const m of [new Uint8Array(33), new Uint8Array(39), new Uint8Array(64), msg32]) {
      const c = encodeProofClaim(key, m);
      expect(resolveProofClaim(c, h)).toEqual(c);
    }
  });

  it('rejects bad lengths, an all-zero key and truncation', () => {
    expect(() => encodeProofClaim(new Uint8Array(31).fill(1), msg32)).toThrow(StealthError);
    expect(() => encodeProofClaim(key, new Uint8Array(65))).toThrow(StealthError);
    expect(() => encodeProofClaim(new Uint8Array(32), msg32)).toThrow(StealthError);
    expect(() => proofClaimLength(Uint8Array.of(32, 32, 1))).toThrow(StealthError);
    expect(() => proofClaimLength(Uint8Array.of(31, 32))).toThrow(StealthError);
    expect(() => resolveProofClaim(encodeProofClaim(key, msg32), msg32)).toThrow(StealthError);
  });
});
