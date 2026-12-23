/**
 * Edge cases behind docs/SPEC-COVERAGE.md: the requirements of ERC-8441 sections 1 to 3 that no
 * other test file pins, plus a check that keeps the document honest (last describe).
 *
 * `H(ss)` fails its range check with probability below 2^-127, so no real `ss` reaches that path.
 * To test the callers (sender, scanner, methods) this file wraps SHA-256 and can force the digest
 * of `"pq-stealth/offset/v1" || ss`. Every other hash input passes through unchanged.
 */
import { readFileSync } from 'node:fs';

import { secp256k1 } from '@noble/curves/secp256k1.js';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { bigIntToBytes, concatBytes, toHex } from '../src/bytes.ts';
import { hybridCombine, type CombinerInput } from '../src/combiner.ts';
import { addressOfPoint, CURVE_ORDER, parseCompressedPoint, publicKeyOf } from '../src/curve.ts';
import { StealthError } from '../src/errors.ts';
import { generateKeys, generateRandomKeys } from '../src/keys.ts';
import { decodeMetaAddress } from '../src/meta.ts';
import { checkStealthAddress, computeStealthKey, spendKey } from '../src/methods.ts';
import { offsetFromBase, viewTag } from '../src/offset.ts';
import { chooseScheme } from '../src/privacy.ts';
import { createReceiver } from '../src/receiver.ts';
import { bindScanner, createScanner, scanAnnouncement, scanAnnouncements, sharedSecretOf } from '../src/scanner.ts';
import { createScannerSet, scanLog, selectSuite } from '../src/selection.ts';
import { generateStealthAddress } from '../src/sender.ts';
import { deriveStealthAddress } from '../src/stealth.ts';
import { defineSuite } from '../src/suite.ts';
import { ML_KEM_1024 } from '../src/kem.ts';
import { b, section2 } from './vectors.ts';

/** Forced `base` digests: `queue` is used up one per offset hash, `sticky` applies until cleared. */
const forced = vi.hoisted(() => ({ queue: [] as Uint8Array[], sticky: null as Uint8Array | null, offsetHashes: 0 }));

vi.mock('@noble/hashes/sha2.js', async (importOriginal) => {
  const real = await importOriginal<typeof import('@noble/hashes/sha2.js')>();
  const prefix = new TextEncoder().encode('pq-stealth/offset/v1');
  const wrapped = (data: Uint8Array): Uint8Array => {
    if (data.length === prefix.length + 32 && prefix.every((byte, i) => data[i] === byte)) {
      forced.offsetHashes++;

      const base = forced.queue.shift() ?? forced.sticky;

      if (base !== null) {
        return base.slice();
      }
    }

    return real.sha256(data);
  };

  return { ...real, sha256: Object.assign(wrapped, real.sha256) };
});

afterEach(() => {
  forced.queue = [];
  forced.sticky = null;
  forced.offsetHashes = 0;
  vi.restoreAllMocks();
});

const rows = section2.vectors;
const N = CURVE_ORDER;
const MAX = (1n << 256n) - 1n;
const scalar = (value: bigint): Uint8Array => bigIntToBytes(value, 32);
const BLINDING_LENGTH = 16;
const filled = (byte: number, length: number = 32): Uint8Array => new Uint8Array(length).fill(byte);

const SEED = b(rows['V3-01'].given.seeds['128']);
const alice = generateKeys(SEED);
const bob = generateKeys(Uint8Array.from({ length: 128 }, (_, i) => (i * 7 + 3) & 0xff));
const meta = decodeMetaAddress(alice.metaAddress);
const spendingPk = meta.spendingPublicKey;
const scanner = bindScanner(alice.trackingKey, meta);
const FIXED = { ephemeralSecretKey: b(rows['V3-04'].given.esk), encapsulationRandomness: filled(0x5a) };

function pay(metaAddress: Uint8Array = alice.metaAddress) {
  const generated = generateStealthAddress(metaAddress, FIXED);

  return { stealthAddress: generated.stealthAddress, ephemeralPubKey: generated.ephemeralPubKey, metadata: Uint8Array.of(generated.viewTag) };
}

const good = pay();

/** The `StealthError` code a call throws, or `'no error'`. */
function codeOf(fn: () => unknown): unknown {
  try {
    fn();
  } catch (error) {
    return error instanceof StealthError ? error.code : error;
  }

  return 'no error';
}

/**
 * Make `crypto.getRandomValues` fill each request with one byte from `fills`, in order, and return
 * the lengths asked for. The 16-byte requests are left out: they are the scalar blinding of
 * `@noble/curves`, which does not change any result.
 */
function fixRandom(fills: number[]): number[] {
  const lengths: number[] = [];

  vi.spyOn(globalThis.crypto, 'getRandomValues').mockImplementation(((array: Uint8Array) => {
    if (array.length === BLINDING_LENGTH) {
      return array.fill(0x77);
    }

    array.fill(fills[lengths.length] ?? 0x77);
    lengths.push(array.length);

    return array;
  }) as typeof globalThis.crypto.getRandomValues);

  return lengths;
}

describe('section 1: scalars and the offset range check', () => {
  const invalid = [0n, N, N + 1n, MAX];
  const valid = [1n, N - 1n];
  const trackingWith = (viewing: bigint) => concatBytes(scalar(viewing), alice.trackingKey.slice(32));

  it('viewing_ec of 0, n, n + 1 and 2^256 - 1 is refused, 1 and n - 1 are accepted', () => {
    for (const value of invalid) {
      expect(codeOf(() => createScanner(trackingWith(value), spendingPk)), String(value)).toBe('invalid-scalar');
      expect(codeOf(() => checkStealthAddress(good.stealthAddress, good.ephemeralPubKey, trackingWith(value), spendingPk))).toBe('invalid-scalar');
      expect(codeOf(() => computeStealthKey(good.stealthAddress, good.ephemeralPubKey, trackingWith(value), alice.masterKey))).toBe('invalid-scalar');
    }

    for (const value of valid) {
      expect(createScanner(trackingWith(value), spendingPk).viewingPublicKey).toEqual(publicKeyOf(scalar(value)));
      expect(checkStealthAddress(good.stealthAddress, good.ephemeralPubKey, trackingWith(value), spendingPk)).toBe(false);
    }
  });

  it('spendingKey of 0, n, n + 1, 2^256 - 1, 31 bytes or 33 bytes makes computeStealthKey throw', () => {
    for (const value of invalid) {
      expect(codeOf(() => computeStealthKey(good.stealthAddress, good.ephemeralPubKey, alice.trackingKey, scalar(value))), String(value)).toBe('invalid-scalar');
    }

    expect(codeOf(() => computeStealthKey(good.stealthAddress, good.ephemeralPubKey, alice.trackingKey, alice.masterKey.slice(1)))).toBe('invalid-length');
    expect(codeOf(() => computeStealthKey(good.stealthAddress, good.ephemeralPubKey, alice.trackingKey, concatBytes(alice.masterKey, Uint8Array.of(0))))).toBe('invalid-length');
    expect(computeStealthKey(good.stealthAddress, good.ephemeralPubKey, alice.trackingKey, alice.masterKey)).toHaveLength(32);
  });

  it('keygen: viewing_ec_seed n, n + 1 and 2^256 - 1 fail, 1 and n - 1 pass; spending_seed n + 1 and 2^256 - 1 fail, 1 passes', () => {
    const seedWith = (spending: Uint8Array, viewing: Uint8Array) => concatBytes(spending, viewing, SEED.slice(64));

    for (const value of [N, N + 1n, MAX]) {
      expect(codeOf(() => generateKeys(seedWith(SEED.slice(0, 32), scalar(value)))), String(value)).toBe('invalid-scalar');
    }

    for (const value of valid) {
      expect(generateKeys(seedWith(SEED.slice(0, 32), scalar(value))).trackingKey.slice(0, 32)).toEqual(scalar(value));
    }

    for (const value of [N + 1n, MAX]) {
      expect(codeOf(() => generateKeys(seedWith(scalar(value), SEED.slice(32, 64)))), String(value)).toBe('invalid-scalar');
    }

    expect(generateKeys(seedWith(scalar(1n), SEED.slice(32, 64))).masterKey).toEqual(scalar(1n));
  });

  it('keygen: a seed of 0, 129 or 256 bytes is an error', () => {
    for (const seed of [new Uint8Array(0), concatBytes(SEED, Uint8Array.of(1)), concatBytes(SEED, SEED)]) {
      expect(codeOf(() => generateKeys(seed)), String(seed.length)).toBe('invalid-length');
    }
  });

  it('offsetFromBase: n + 1 and 2^256 - 1 fail (a reduction mod n would accept them), 1 is valid, 33 bytes throws', () => {
    expect(offsetFromBase(scalar(N + 1n))).toBeNull();
    expect(offsetFromBase(scalar(MAX))).toBeNull();
    expect(offsetFromBase(scalar(1n))).toBe(1n);
    expect(codeOf(() => offsetFromBase(new Uint8Array(33)))).toBe('invalid-length');
  });
});

describe('section 1 and 2.7: what the callers do when H(ss) fails its range check (forced base)', () => {
  const spendingPoint = secp256k1.Point.fromBytes(spendingPk);
  const addressPlus = (k: bigint) => addressOfPoint(k === 0n ? spendingPoint : spendingPoint.add(secp256k1.Point.BASE.multiply(k)));
  /** A failing `base`, and the address a reduction mod n would derive from it. */
  const failing: [bigint, bigint][] = [[0n, 0n], [N, 0n], [N + 1n, 1n], [MAX, MAX % N]];

  it('the forcing works: base 1 and n - 1 give spending_pk + G and spending_pk + (n - 1)G', () => {
    const ss = filled(0x42);

    for (const k of [1n, N - 1n]) {
      forced.sticky = scalar(k);
      expect(deriveStealthAddress(spendingPk, ss)).toBe(addressPlus(k));
    }
  });

  it('deriveStealthAddress returns null for base 0, n, n + 1 and 2^256 - 1', () => {
    for (const [base] of failing) {
      forced.sticky = scalar(base);
      expect(deriveStealthAddress(spendingPk, filled(0x42)), String(base)).toBeNull();
    }
  });

  it('a scanner skips the announcement, also when it announces the address a reduction mod n would give', () => {
    for (const [base, reduced] of failing) {
      forced.sticky = scalar(base);

      expect(scanAnnouncement(scanner, good), String(base)).toBeNull();
      expect(scanAnnouncement(scanner, { ...good, stealthAddress: addressPlus(reduced) }), String(base)).toBeNull();
      expect(scanAnnouncements(scanner, [{ ...good, stealthAddress: addressPlus(reduced) }])).toEqual([]);
    }

    for (const k of [1n, N - 1n]) {
      forced.sticky = scalar(k);
      expect(scanAnnouncement(scanner, { ...good, stealthAddress: addressPlus(k) })!.stealthAddress).toBe(addressPlus(k));
    }
  });

  it('checkStealthAddress returns false and computeStealthKey throws, never the master key', () => {
    for (const [base, reduced] of failing) {
      forced.sticky = scalar(base);

      expect(checkStealthAddress(addressPlus(reduced), good.ephemeralPubKey, alice.trackingKey, spendingPk), String(base)).toBe(false);
      expect(codeOf(() => computeStealthKey(addressPlus(reduced), good.ephemeralPubKey, alice.trackingKey, alice.masterKey)), String(base)).toBe('no-valid-offset');
    }

    forced.sticky = scalar(1n);
    expect(checkStealthAddress(addressPlus(1n), good.ephemeralPubKey, alice.trackingKey, spendingPk)).toBe(true);
  });

  it('the sender throws both draws away and draws again, with one offset hash per attempt', () => {
    forced.queue = [scalar(N)];

    const lengths = fixRandom([0x11, 0x22, 0x33, 0x44]);
    const generated = generateStealthAddress(alice.metaAddress);

    vi.restoreAllMocks();

    expect(lengths).toEqual([32, 32, 32, 32]);
    expect(forced.offsetHashes).toBe(2);
    expect(generated).toEqual(generateStealthAddress(alice.metaAddress, { ephemeralSecretKey: filled(0x33), encapsulationRandomness: filled(0x44) }));
    expect(scanAnnouncement(scanner, { stealthAddress: generated.stealthAddress, ephemeralPubKey: generated.ephemeralPubKey, metadata: Uint8Array.of(generated.viewTag) })).not.toBeNull();
  });

  it('with fixed randomness the sender fails and derives no second candidate', () => {
    for (const base of [0n, N]) {
      forced.offsetHashes = 0;
      forced.queue = [scalar(base)];

      expect(codeOf(() => generateStealthAddress(alice.metaAddress, FIXED))).toBe('no-valid-offset');
      expect(forced.offsetHashes).toBe(1);
    }
  });
});

describe('section 1.1: every combiner field has one length', () => {
  const parts = rows['V3-06'].given.parts;
  const base: CombinerInput = {
    ssEc: b(parts.ss_ec),
    ssPq: b(parts.ss_pq),
    epk: b(parts.epk),
    ct: b(parts.ct),
    viewingPublicKey: b(parts.viewing_pk_ec),
    encapsulationKey: b(parts.ek),
  };

  it.each(['ssEc', 'ssPq', 'epk', 'ct', 'viewingPublicKey', 'encapsulationKey'] as const)('%s one byte short or one byte long is refused', (field) => {
    expect(codeOf(() => hybridCombine({ ...base, [field]: base[field].slice(1) }))).toBe('invalid-length');
    expect(codeOf(() => hybridCombine({ ...base, [field]: concatBytes(base[field], Uint8Array.of(0)) }))).toBe('invalid-length');
    expect(hybridCombine(base)).toHaveLength(32);
  });
});

describe('section 2.1 and 2.4: where the randomness comes from', () => {
  it('generateRandomKeys takes its 128-byte seed from crypto.getRandomValues', () => {
    const pattern = Uint8Array.from({ length: 128 }, (_, i) => (i * 5 + 9) & 0xff);
    const lengths: number[] = [];

    vi.spyOn(globalThis.crypto, 'getRandomValues').mockImplementation(((array: Uint8Array) => {
      if (array.length !== BLINDING_LENGTH) {
        lengths.push(array.length);
      }

      array.set(pattern.slice(0, array.length));

      return array;
    }) as typeof globalThis.crypto.getRandomValues);

    const random = generateRandomKeys();

    vi.restoreAllMocks();

    expect(lengths).toEqual([128]);
    expect(random.seed).toEqual(pattern);
    expect(random.metaAddress).toEqual(generateKeys(pattern).metaAddress);
  });

  it('esk and the encapsulation randomness are two 32-byte draws from crypto.getRandomValues', () => {
    const lengths = fixRandom([0x11, 0x22]);
    const generated = generateStealthAddress(alice.metaAddress);

    vi.restoreAllMocks();

    expect(lengths).toEqual([32, 32]);
    expect(generated).toEqual(generateStealthAddress(alice.metaAddress, { ephemeralSecretKey: filled(0x11), encapsulationRandomness: filled(0x22) }));
  });
});

describe('section 2.2: only compressed SEC1 points', () => {
  const point = secp256k1.Point.BASE.multiply(7n);
  const compressed = point.toBytes(true);
  const uncompressed = point.toBytes(false);
  const hybrid = (tag: number) => concatBytes(Uint8Array.of(tag), uncompressed.slice(1));
  const BAD_TAGS = [0x00, 0x01, 0x04, 0x05, 0x06, 0x07, 0xff];

  it('parseCompressedPoint: of the 256 tag bytes only 0x02 and 0x03 decode', () => {
    for (let tag = 0; tag < 256; tag++) {
      const candidate = concatBytes(Uint8Array.of(tag), compressed.slice(1));

      expect(parseCompressedPoint(candidate) !== null, `tag ${tag}`).toBe(tag === 0x02 || tag === 0x03);
    }
  });

  it('parseCompressedPoint: uncompressed 0x04, hybrid 0x06 and 0x07, the 0x00 point and 32 or 34 bytes are refused', () => {
    expect(parseCompressedPoint(compressed)!.equals(point)).toBe(true);

    for (const other of [uncompressed, hybrid(0x06), hybrid(0x07), Uint8Array.of(0x00), compressed.slice(0, 32), concatBytes(compressed, Uint8Array.of(0)), uncompressed.slice(0, 33)]) {
      expect(parseCompressedPoint(other), toHex(other.slice(0, 1))).toBeNull();
    }
  });

  it.each([['spending_pk', 0], ['viewing_pk_ec', 33]] as const)('decodeMetaAddress: %s with tag 0x00, 0x01, 0x04, 0x05, 0x06, 0x07 or 0xff is an error', (_field, at) => {
    for (const tag of BAD_TAGS) {
      const bytes = alice.metaAddress.slice();

      bytes[at] = tag;
      expect(codeOf(() => decodeMetaAddress(bytes)), `tag ${tag}`).toBe('invalid-point');
      expect(codeOf(() => generateStealthAddress(bytes, FIXED)), `tag ${tag}`).toBe('invalid-point');
    }
  });

  it('decodeMetaAddress: a spending_pk whose x is not on the curve is an error', () => {
    const offCurve = b(rows['V3-12'].given.meta_address_nonpoint).slice(33, 66);
    const bytes = alice.metaAddress.slice();

    bytes.set(offCurve, 0);
    expect(parseCompressedPoint(offCurve)).toBeNull();
    expect(codeOf(() => decodeMetaAddress(bytes))).toBe('invalid-point');
  });

  it('spendingPubKey in another SEC1 form makes createScanner and checkStealthAddress throw', () => {
    const own = secp256k1.Point.fromBytes(spendingPk).toBytes(false);

    for (const other of [own, concatBytes(Uint8Array.of(0x06), own.slice(1)), concatBytes(Uint8Array.of(0x07), own.slice(1)), own.slice(0, 33), Uint8Array.of(0x00), spendingPk.slice(0, 32)]) {
      expect(codeOf(() => createScanner(alice.trackingKey, other)), toHex(other.slice(0, 1))).toBe('invalid-point');
      expect(codeOf(() => checkStealthAddress(good.stealthAddress, good.ephemeralPubKey, alice.trackingKey, other))).toBe('invalid-point');
    }
  });
});

describe('section 2.3: empty entries and the schemeId an announcement carries', () => {
  const empty = new Uint8Array(0);
  const classical = concatBytes(publicKeyOf(filled(5)), publicKeyOf(filled(6)));

  it('an empty scheme 3 entry is unregistered for chooseScheme and selectSuite, and so is an empty scheme 1 entry', () => {
    expect(chooseScheme(new Map([[3, empty], [1, classical]]))?.schemeId).toBe(1);
    expect(chooseScheme(new Map([[3, empty], [1, empty]]))).toBeNull();
    expect(chooseScheme(new Map([[3, alice.metaAddress], [1, empty]]))?.schemeId).toBe(3);
    expect(selectSuite(new Map([[3, empty], [1, classical]]))).toBeNull();
    expect(selectSuite(new Map([[3, empty], [1, empty]]), undefined, { allowClassicalFallback: true })).toBeNull();
    expect(selectSuite(new Map([[3, empty], [1, classical]]), undefined, { allowClassicalFallback: true })?.schemeId).toBe(1);
  });

  it('schemeId 0, 2, 4, 255, 259, 2^32 + 3, 2^64 + 3 and 2^256 - 1 are not processed; 3 is', () => {
    const set = createScannerSet([scanner]);

    for (const schemeId of [0, 2, 4, 255, 259, 2 ** 32 + 3, 0n, 4n, (1n << 64n) + 3n, MAX]) {
      expect(scanAnnouncement(scanner, { ...good, schemeId }), String(schemeId)).toBeNull();
      expect(scanLog(set, [{ ...good, schemeId }]), String(schemeId)).toEqual([]);
    }

    expect(scanLog(set, [good])).toEqual([]);
    expect(scanLog(set, [{ ...good, schemeId: 3 }, { ...good, schemeId: 3n }])).toHaveLength(1);
  });

  it('a payment made under another suite with the same lengths is not found under schemeId 3, and the reverse', () => {
    const clone = defineSuite({ schemeId: 844_103, name: 'spec-coverage clone', kem: ML_KEM_1024, combinerDomain: 'spec-coverage/clone/v1' });
    const cloneScanner = bindScanner(alice.trackingKey, meta, clone);
    const generated = generateStealthAddress(alice.metaAddress, FIXED, clone);
    const paid = { stealthAddress: generated.stealthAddress, ephemeralPubKey: generated.ephemeralPubKey, metadata: Uint8Array.of(generated.viewTag) };
    const tagUnder3 = Uint8Array.of(viewTag(sharedSecretOf(scanner, paid.ephemeralPubKey)!));
    const tagUnderClone = Uint8Array.of(viewTag(sharedSecretOf(cloneScanner, good.ephemeralPubKey)!));

    expect(paid.ephemeralPubKey).toEqual(good.ephemeralPubKey);
    expect(paid.stealthAddress).not.toBe(good.stealthAddress);

    expect(scanAnnouncement(cloneScanner, { ...paid, schemeId: clone.schemeId })!.stealthAddress).toBe(paid.stealthAddress);
    expect(scanAnnouncement(cloneScanner, { ...paid, schemeId: 3 })).toBeNull();
    expect(scanAnnouncement(scanner, { ...paid, schemeId: clone.schemeId })).toBeNull();
    expect(scanAnnouncement(scanner, paid)).toBeNull();
    expect(scanAnnouncement(scanner, { ...paid, metadata: tagUnder3 })).toBeNull();
    expect(scanAnnouncement(cloneScanner, { ...good, metadata: tagUnderClone })).toBeNull();
    expect(scanLog(createScannerSet([scanner, cloneScanner]), [{ ...paid, schemeId: 3 }, { ...good, schemeId: clone.schemeId }])).toEqual([]);
  });
});

describe('section 2.5: the tracking key check and implicit rejection', () => {
  it('bindScanner refuses a tracking key with only viewing_ec changed, and one with only d changed', () => {
    const otherViewing = concatBytes(bob.trackingKey.slice(0, 32), alice.trackingKey.slice(32));
    const otherD = alice.trackingKey.slice();

    otherD[32] ^= 0x01;
    expect(codeOf(() => bindScanner(otherViewing, meta))).toBe('key-mismatch');
    expect(codeOf(() => bindScanner(otherD, meta))).toBe('key-mismatch');
    expect(codeOf(() => bindScanner(alice.trackingKey, meta))).toBe('no error');
  });

  it('a changed ct decapsulates to a secret, and announcing the view tag of that secret is still no match', () => {
    const tampered = good.ephemeralPubKey.slice();

    tampered[33 + 100] ^= 0x01;

    const rejected = sharedSecretOf(scanner, tampered)!;
    const forgedTag = Uint8Array.of(viewTag(rejected));

    expect(rejected).toHaveLength(32);
    expect(rejected).not.toEqual(sharedSecretOf(scanner, good.ephemeralPubKey));
    expect(scanAnnouncement(scanner, { ...good, ephemeralPubKey: tampered, metadata: forgedTag })).toBeNull();
    expect(scanAnnouncements(scanner, [{ ...good, ephemeralPubKey: tampered, metadata: forgedTag }])).toEqual([]);
    expect(checkStealthAddress(good.stealthAddress, tampered, alice.trackingKey, spendingPk)).toBe(false);
    expect(codeOf(() => computeStealthKey(good.stealthAddress, tampered, alice.trackingKey, alice.masterKey))).toBe('key-mismatch');
  });

  it("another recipient's payment decapsulates too, and its forged view tag is still no match", () => {
    const foreign = pay(bob.metaAddress);
    const rejected = sharedSecretOf(scanner, foreign.ephemeralPubKey)!;

    expect(rejected).toHaveLength(32);
    expect(scanAnnouncement(scanner, { ...foreign, metadata: Uint8Array.of(viewTag(rejected)) })).toBeNull();
    expect(checkStealthAddress(foreign.stealthAddress, foreign.ephemeralPubKey, alice.trackingKey, spendingPk)).toBe(false);
    expect(scanAnnouncement(bindScanner(bob.trackingKey, decodeMetaAddress(bob.metaAddress)), foreign)!.stealthAddress).toBe(foreign.stealthAddress);
  });
});

describe('section 2.6: the one-time key is returned alone', () => {
  it('computeStealthKey, spendKey and the receiver handle return 32 bytes that are not ss', () => {
    const match = scanAnnouncement(scanner, good)!;
    const receiver = createReceiver({ seed: SEED });
    const keysOut = [
      computeStealthKey(good.stealthAddress, good.ephemeralPubKey, alice.trackingKey, alice.masterKey),
      spendKey(alice.masterKey, match),
      receiver.deriveStealthKey(match),
    ];

    receiver.close();

    for (const key of keysOut) {
      expect(key).toBeInstanceOf(Uint8Array);
      expect(key).toHaveLength(32);
      expect(key).not.toEqual(match.sharedSecret);
      expect(key).toEqual(keysOut[0]);
    }
  });
});

describe('section 2.7 and 3: skips at the announcement edges', () => {
  it('every one of the 255 wrong view tags is a skip', () => {
    const tag = good.metadata[0]!;

    for (let other = 0; other < 256; other++) {
      expect(scanAnnouncement(scanner, { ...good, metadata: Uint8Array.of(other) }) !== null, `tag ${other}`).toBe(other === tag);
    }
  });

  it('the view tag is byte 0 alone: a second byte, right or wrong, changes nothing, and the tag in byte 1 is not read', () => {
    const tag = good.metadata[0]!;
    const wrong = (tag + 1) & 0xff;
    const one = scanAnnouncement(scanner, good)!;

    expect(scanAnnouncement(scanner, { ...good, metadata: Uint8Array.of(tag, wrong) })).toEqual(one);
    expect(scanAnnouncement(scanner, { ...good, metadata: Uint8Array.of(tag, tag) })).toEqual(one);
    expect(scanAnnouncement(scanner, { ...good, metadata: concatBytes(Uint8Array.of(tag), filled(wrong, 4096)) })).toEqual(one);
    expect(scanAnnouncement(scanner, { ...good, metadata: Uint8Array.of(wrong, tag) })).toBeNull();
  });

  it('an epk with any tag other than 0x02 or 0x03 is a skip, false for checkStealthAddress and an error for computeStealthKey', () => {
    const withTag = (tag: number) => concatBytes(Uint8Array.of(tag), good.ephemeralPubKey.slice(1));

    for (let tag = 0; tag < 256; tag++) {
      if (tag !== good.ephemeralPubKey[0]) {
        // The other valid tag gives the point with the opposite y: a valid epk, another secret.
        expect(scanAnnouncement(scanner, { ...good, ephemeralPubKey: withTag(tag) }), `tag ${tag}`).toBeNull();
      }
    }

    for (const tag of [0x00, 0x04, 0x06, 0x07]) {
      expect(checkStealthAddress(good.stealthAddress, withTag(tag), alice.trackingKey, spendingPk), `tag ${tag}`).toBe(false);
      expect(codeOf(() => computeStealthKey(good.stealthAddress, withTag(tag), alice.trackingKey, alice.masterKey)), `tag ${tag}`).toBe('invalid-key');
    }
  });

  it('ephemeralPubKey of 1600 or 1602 bytes: false for checkStealthAddress, an error for computeStealthKey', () => {
    for (const ephemeralPubKey of [good.ephemeralPubKey.slice(0, 1600), concatBytes(good.ephemeralPubKey, Uint8Array.of(0))]) {
      expect(checkStealthAddress(good.stealthAddress, ephemeralPubKey, alice.trackingKey, spendingPk), String(ephemeralPubKey.length)).toBe(false);
      expect(codeOf(() => computeStealthKey(good.stealthAddress, ephemeralPubKey, alice.trackingKey, alice.masterKey)), String(ephemeralPubKey.length)).toBe('invalid-key');
    }
  });

  it('ct || epk, the two halves in the wrong order, is a skip', () => {
    const swapped = concatBytes(good.ephemeralPubKey.slice(33), good.ephemeralPubKey.slice(0, 33));

    expect(swapped).toHaveLength(1601);
    expect(scanAnnouncement(scanner, { ...good, ephemeralPubKey: swapped })).toBeNull();
    expect(scanAnnouncement(scanner, { ...good, ephemeralPubKey: swapped, metadata: Uint8Array.of(viewTag(sharedSecretOf(scanner, swapped) ?? filled(0))) })).toBeNull();
  });

  it('a flip in any one of the 20 address bytes is a skip, and so is an address of 19 or 21 bytes', () => {
    const address = b(good.stealthAddress.slice(2));

    for (let at = 0; at < 20; at++) {
      const other = address.slice();

      other[at] ^= 0x80;
      expect(scanAnnouncement(scanner, { ...good, stealthAddress: other }), `byte ${at}`).toBeNull();
      expect(checkStealthAddress(other, good.ephemeralPubKey, alice.trackingKey, spendingPk), `byte ${at}`).toBe(false);
    }

    for (const other of [address.slice(0, 19), concatBytes(address, Uint8Array.of(0))]) {
      expect(scanAnnouncement(scanner, { ...good, stealthAddress: other })).toBeNull();
      expect(checkStealthAddress(other, good.ephemeralPubKey, alice.trackingKey, spendingPk)).toBe(false);
      expect(codeOf(() => computeStealthKey(other, good.ephemeralPubKey, alice.trackingKey, alice.masterKey))).toBe('key-mismatch');
    }

    expect(scanAnnouncement(scanner, { ...good, stealthAddress: address })!.stealthAddress).toBe(good.stealthAddress);
  });
});

describe('section 2.8: the caller keys fail loudly', () => {
  it('a viewingKey of 95 or 97 bytes makes both methods throw', () => {
    for (const viewingKey of [alice.trackingKey.slice(0, 95), concatBytes(alice.trackingKey, Uint8Array.of(0))]) {
      expect(codeOf(() => checkStealthAddress(good.stealthAddress, good.ephemeralPubKey, viewingKey, spendingPk)), String(viewingKey.length)).toBe('invalid-length');
      expect(codeOf(() => computeStealthKey(good.stealthAddress, good.ephemeralPubKey, viewingKey, alice.masterKey)), String(viewingKey.length)).toBe('invalid-length');
    }
  });

  it('a spendingPubKey that is off the curve or has a bad tag makes checkStealthAddress throw, not return false', () => {
    const offCurve = b(rows['V3-12'].given.meta_address_nonpoint).slice(33, 66);
    const badTag = spendingPk.slice();

    badTag[0] = 0x05;

    for (const key of [offCurve, badTag, new Uint8Array(33)]) {
      expect(codeOf(() => checkStealthAddress(good.stealthAddress, good.ephemeralPubKey, alice.trackingKey, key))).toBe('invalid-point');
    }
  });
});

describe('docs/SPEC-COVERAGE.md stays honest', () => {
  const doc = readFileSync(new URL('../docs/SPEC-COVERAGE.md', import.meta.url), 'utf8');
  const LEVELS = ['MUST', 'MUST NOT', 'SHOULD', 'rule'];
  const tableRows = doc
    .split('\n')
    .filter((line) => /^\| (R|X)[\d.]*-\d+ \|/.test(line))
    .map((line) => {
      const cells = line.replaceAll('\\|', '\u0000').split('|').slice(1, -1).map((cell) => cell.replaceAll('\u0000', '|').trim());

      return { id: cells[0]!, level: cells[2]!, source: cells[4]!, coverage: cells[5] ?? '', cells: cells.length };
    });
  const citations = (text: string) => [...text.matchAll(/`(tests\/[\w./-]+\.test\.ts)`: `([^`]+)`/g)].map((found) => ({ file: found[1]!, name: found[2]! }));
  const sources = new Map<string, string>();
  const sourceOf = (file: string): string | null => {
    if (!sources.has(file)) {
      try {
        sources.set(file, readFileSync(new URL(`../${file}`, import.meta.url), 'utf8'));
      } catch {
        return null;
      }
    }

    return sources.get(file)!;
  };
  /** True when `name` is the title of an `it(...)` or `it.each(...)(...)` call in `source`. */
  const isTestTitle = (source: string, name: string) =>
    ["'", '"', '`'].some((quote) => source.includes(`it(${quote}${name}${quote}`) || source.includes(`)(${quote}${name}${quote}`));

  it('has rows, and every row has six cells, a known level and a unique id', () => {
    expect(tableRows.length).toBeGreaterThan(40);
    expect(new Set(tableRows.map((row) => row.id)).size).toBe(tableRows.length);

    for (const row of tableRows) {
      expect(row.cells, row.id).toBe(6);
      expect(LEVELS, row.id).toContain(row.level);
    }
  });

  it('no MUST, MUST NOT, SHOULD or rule row has an empty coverage cell: each cites a test or gives a reason', () => {
    for (const row of tableRows) {
      const hasTest = citations(row.coverage).length > 0;
      const hasReason = /Reason: \S/.test(row.coverage);

      expect(hasTest || hasReason, row.id).toBe(true);
    }

    expect(tableRows.filter((row) => row.level.startsWith('MUST')).length).toBeGreaterThan(20);
  });

  it('every cited test file exists and holds a test with exactly the cited name', () => {
    const all = tableRows.flatMap((row) => citations(row.coverage));

    expect(all.length).toBeGreaterThan(40);

    for (const { file, name } of all) {
      const source = sourceOf(file);

      expect(source, file).not.toBeNull();
      expect(isTestTitle(source!, name), `${file}: ${name}`).toBe(true);
    }
  });

  it('every cited src file exists', () => {
    const files = new Set(tableRows.flatMap((row) => [...row.source.matchAll(/`(src\/[\w./-]+\.ts)`/g)].map((found) => found[1]!)));

    expect(files.size).toBeGreaterThan(5);

    for (const file of files) {
      expect(sourceOf(file), file).not.toBeNull();
    }
  });

  it('the summary counts in the document match its rows', () => {
    for (const level of LEVELS) {
      const ofLevel = tableRows.filter((row) => row.level === level);
      const withTest = ofLevel.filter((row) => citations(row.coverage).length > 0).length;
      const line = `| ${level} | ${ofLevel.length} | ${withTest} | ${ofLevel.length - withTest} |`;

      expect(doc.includes(line), line).toBe(true);
    }
  });
});
