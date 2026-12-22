import { describe, expect, it } from 'vitest';

import { DS_COMBINER, DS_OFFSET, DS_VIEW_TAG, SHARED_SECRET_LENGTH } from '../src/constants.ts';
import { SCHEME_3 } from '../src/index.ts';

// FIPS 180-4: one SHA-256 compression holds at most 55 message bytes (1 byte 0x80 + 8 byte length).
const sha256Blocks = (n: number): number => Math.ceil((n + 9) / 64);
// FIPS 202 pad10*1: a sponge with rate r bytes absorbs n bytes in floor(n / r) + 1 permutations.
const spongePerms = (n: number, rate: number): number => Math.floor(n / rate) + 1;

describe('hash input sizes (docs/view-tag-hash-length.md)', () => {
  it('view tag and offset inputs fit one SHA-256 compression; a 48-byte ss would not', () => {
    const vt = DS_VIEW_TAG.length + SHARED_SECRET_LENGTH;
    const off = DS_OFFSET.length + SHARED_SECRET_LENGTH;
    expect(vt).toBe(54);
    expect(off).toBe(52);
    expect(sha256Blocks(vt)).toBe(1);
    expect(sha256Blocks(off)).toBe(1);
    expect(sha256Blocks(55)).toBe(1);
    expect(sha256Blocks(56)).toBe(2);
    expect(sha256Blocks(DS_VIEW_TAG.length + 48)).toBe(2);
    expect(spongePerms(DS_VIEW_TAG.length + 48, 104)).toBe(1); // SHA3-384
    expect(spongePerms(DS_VIEW_TAG.length + 48, 136)).toBe(1); // SHAKE256
  });

  it('combiner input: 25 permutations at rate 136, 32 at SHA3-384 rate 104 (ML-KEM-1024)', () => {
    const k = SCHEME_3.kem;
    const n = DS_COMBINER.length + 32 + k.sharedSecretLength + 33 + k.ciphertextLength + 33 + k.encapsulationKeyLength;
    expect(n).toBe(3294);
    expect(spongePerms(n, 136)).toBe(25);
    expect(spongePerms(n, 104)).toBe(32);
  });
});
