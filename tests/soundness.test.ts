// One test per invariant of SOUNDNESS.md. Names start with the invariant id (S1 to S10).
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { randomBytes } from '@noble/hashes/utils.js';
import { describe, expect, it } from 'vitest';

import { bytesEqual, concatBytes, fromHex, toHex } from '../src/bytes.ts';
import { hybridCombine } from '../src/combiner.ts';
import { StealthError } from '../src/errors.ts';
import { generateKeys } from '../src/keys.ts';
import { decodeMetaAddress } from '../src/meta.ts';
import { checkStealthAddress, computeStealthKey, spendKey, stealthKeyFor } from '../src/methods.ts';
import { bindScanner, createScanner, scanAnnouncement, scanAnnouncements } from '../src/scanner.ts';
import { generateStealthAddress } from '../src/sender.ts';
import { publicKeyOf } from '../src/curve.ts';
import { SCHEME_3 } from '../src/suite.ts';
import { deriveStealthAddress } from '../src/stealth.ts';
import { offsetFromSecret } from '../src/offset.ts';
import { addressOfPoint, parseCompressedPoint } from '../src/curve.ts';
import { b, section2 } from './vectors.ts';

const SEED = b(section2.vectors['V3-01'].given.seeds['128']);
const alice = generateKeys(SEED);
const bob = generateKeys(randomBytes(128));

function pay(meta: Uint8Array = alice.metaAddress) {
  const g = generateStealthAddress(meta);

  return { stealthAddress: g.stealthAddress, ephemeralPubKey: g.ephemeralPubKey, metadata: Uint8Array.of(g.viewTag) };
}

function flip(bytes: Uint8Array, at: number): Uint8Array {
  const copy = bytes.slice();
  copy[at] = copy[at]! ^ 0x01;

  return copy;
}

const aliceScanner = bindScanner(alice.trackingKey, decodeMetaAddress(alice.metaAddress));

describe('S1 completeness: an honest payment is found and spendable by its recipient', () => {
  it('scan finds it, and the one-time key controls exactly the announced address', () => {
    const a = pay();
    const match = scanAnnouncement(aliceScanner, a);

    expect(match).not.toBeNull();
    expect(match!.stealthAddress).toBe(a.stealthAddress);

    const key = spendKey(alice.masterKey, match!);

    expect(addressOfPoint(parseCompressedPoint(publicKeyOf(key))!)).toBe(a.stealthAddress);
    expect(checkStealthAddress(a.stealthAddress, a.ephemeralPubKey, alice.trackingKey, decodeMetaAddress(alice.metaAddress).spendingPublicKey)).toBe(true);
  });
});

describe('S2 recipient binding: nobody else finds or spends the payment', () => {
  it('another recipient scanner skips it, and a wrong spending key cannot derive a key', () => {
    const a = pay();
    const bobScanner = bindScanner(bob.trackingKey, decodeMetaAddress(bob.metaAddress));

    expect(scanAnnouncement(bobScanner, a)).toBeNull();
    expect(() => computeStealthKey(a.stealthAddress, a.ephemeralPubKey, alice.trackingKey, bob.masterKey)).toThrow(/control/);
  });

  it('the tracking key alone (view-only) finds payments but cannot produce the spend key', () => {
    const a = pay();
    const match = scanAnnouncement(createScanner(alice.trackingKey, decodeMetaAddress(alice.metaAddress).spendingPublicKey), a)!;

    expect(match).not.toBeNull();
    // the tracking key contains no spending secret: using it as a spending key must be refused
    expect(() => stealthKeyFor(alice.trackingKey.slice(0, 32), match.stealthAddress, match.sharedSecret)).toThrow(StealthError);
  });
});

describe('S3 hybrid binding: breaking either component alone breaks the match', () => {
  it('a flipped bit in the ECDH half (epk) is skipped', () => {
    const a = pay();
    // flip the x coordinate of epk: either an invalid point (skipped) or a different shared secret (skipped)
    expect(scanAnnouncement(aliceScanner, { ...a, ephemeralPubKey: flip(a.ephemeralPubKey, 5) })).toBeNull();
  });

  it('a flipped bit in the ML-KEM half (ciphertext) is skipped (implicit rejection gives an unrelated ss_pq)', () => {
    const a = pay();

    for (const at of [33, 33 + 500, 33 + 1567]) {
      expect(scanAnnouncement(aliceScanner, { ...a, ephemeralPubKey: flip(a.ephemeralPubKey, at) })).toBeNull();
    }
  });
});

describe('S4 combiner: every input field is bound, and the domain separator is bound', () => {
  const input = () => ({
    ssEc: randomBytes(32),
    ssPq: randomBytes(32),
    epk: publicKeyOf(secp256k1.utils.randomSecretKey()),
    ct: randomBytes(1568),
    viewingPublicKey: publicKeyOf(secp256k1.utils.randomSecretKey()),
    encapsulationKey: decodeMetaAddress(alice.metaAddress).encapsulationKey,
  });

  it('changing any one field changes the 32-byte output', () => {
    const base = input();
    const out = hybridCombine(base);

    expect(out.length).toBe(32);

    for (const field of ['ssEc', 'ssPq', 'epk', 'ct', 'viewingPublicKey', 'encapsulationKey'] as const) {
      const changed = { ...base, [field]: flip(base[field], 7) };

      expect(bytesEqual(hybridCombine(changed), out), field).toBe(false);
    }
  });

  it('a different combiner domain gives a different output for the same inputs', () => {
    const base = input();
    const other = { ...SCHEME_3, combinerDomain: SCHEME_3.combinerDomain + 'x' };

    expect(bytesEqual(hybridCombine(base), hybridCombine(base, other))).toBe(false);
  });

  it('a field of the wrong length is refused instead of being silently padded or truncated', () => {
    const base = input();

    expect(() => hybridCombine({ ...base, ct: base.ct.slice(1) })).toThrow(StealthError);
    expect(() => hybridCombine({ ...base, ssEc: concatBytes(base.ssEc, Uint8Array.of(0)) })).toThrow(StealthError);
  });
});

describe('S5 address derivation: stealth_pk = spending_pk + H(ss)G and stealth_sk = spending_sk + H(ss) mod n', () => {
  it('the derived key and the derived address agree, for random payments', () => {
    const spendingPk = decodeMetaAddress(alice.metaAddress).spendingPublicKey;

    for (let i = 0; i < 5; i++) {
      const ss = randomBytes(32);
      const address = deriveStealthAddress(spendingPk, ss);
      const offset = offsetFromSecret(ss);

      expect(address).not.toBeNull();
      expect(offset).not.toBeNull();

      const pk = parseCompressedPoint(spendingPk)!.add(secp256k1.Point.BASE.multiply(offset!));

      expect(addressOfPoint(pk)).toBe(address);
    }
  });
});

describe('S6 announcement binding: the announced address, the view tag and the scheme are all enforced', () => {
  it('a wrong announced address (one bit) is skipped', () => {
    const a = pay();
    const wrong = toHex(flip(fromHex(a.stealthAddress), 19));

    expect(scanAnnouncement(aliceScanner, { ...a, stealthAddress: wrong })).toBeNull();
  });

  it('a wrong view tag is skipped, and metadata after the first byte never causes a skip', () => {
    const a = pay();

    expect(scanAnnouncement(aliceScanner, { ...a, metadata: Uint8Array.of((a.metadata[0]! + 1) & 0xff) })).toBeNull();
    expect(scanAnnouncement(aliceScanner, { ...a, metadata: concatBytes(a.metadata, randomBytes(40)) })).not.toBeNull();
  });

  it('another schemeId is skipped; schemeId 3 or an absent schemeId is accepted', () => {
    const a = pay();

    expect(scanAnnouncement(aliceScanner, { ...a, schemeId: 1 })).toBeNull();
    expect(scanAnnouncement(aliceScanner, { ...a, schemeId: 3n })).not.toBeNull();
  });
});

describe('S7 totality: hostile announcements are skipped, never thrown on', () => {
  it('wrong lengths, invalid points, empty metadata and garbage ciphertext all return null', () => {
    const a = pay();
    const cases = [
      { ...a, ephemeralPubKey: a.ephemeralPubKey.slice(0, 1600) },
      { ...a, ephemeralPubKey: concatBytes(a.ephemeralPubKey, Uint8Array.of(0)) },
      { ...a, ephemeralPubKey: concatBytes(new Uint8Array(33), a.ephemeralPubKey.slice(33)) },
      { ...a, ephemeralPubKey: concatBytes(a.ephemeralPubKey.slice(0, 33), randomBytes(1568)) },
      { ...a, metadata: new Uint8Array(0) },
      { ...a, stealthAddress: '0x1234' },
      { ...a, stealthAddress: new Uint8Array(19) },
    ];

    for (const c of cases) {
      expect(() => scanAnnouncement(aliceScanner, c)).not.toThrow();
      expect(scanAnnouncement(aliceScanner, c)).toBeNull();
    }
  });

  it('random garbage never produces a match (500 random announcements)', () => {
    const junk = Array.from({ length: 500 }, () => ({
      stealthAddress: randomBytes(20),
      ephemeralPubKey: concatBytes(publicKeyOf(secp256k1.utils.randomSecretKey()), randomBytes(1568)),
      metadata: randomBytes(1),
    }));

    expect(scanAnnouncements(aliceScanner, junk)).toHaveLength(0);
  });
});

describe('S8 freshness and unlinkability on the wire: every payment to one meta-address looks unrelated', () => {
  it('20 payments give 20 distinct addresses and 20 distinct ephemeral keys, and all are found', () => {
    const payments = Array.from({ length: 20 }, () => pay());

    expect(new Set(payments.map((p) => p.stealthAddress)).size).toBe(20);
    expect(new Set(payments.map((p) => toHex(p.ephemeralPubKey))).size).toBe(20);
    expect(scanAnnouncements(aliceScanner, payments)).toHaveLength(20);
  });

  it('no announced address equals the recipient spending address or any registered key material', () => {
    const meta = decodeMetaAddress(alice.metaAddress);
    const spendingAddress = addressOfPoint(parseCompressedPoint(meta.spendingPublicKey)!);

    for (let i = 0; i < 10; i++) {
      expect(pay().stealthAddress).not.toBe(spendingAddress);
    }
  });
});

describe('S9 determinism: same inputs, same outputs (keys and sender with fixed randomness)', () => {
  it('generateKeys is a pure function of the seed', () => {
    const again = generateKeys(SEED);

    expect(bytesEqual(again.metaAddress, alice.metaAddress)).toBe(true);
    expect(bytesEqual(again.masterKey, alice.masterKey)).toBe(true);
    expect(bytesEqual(again.trackingKey, alice.trackingKey)).toBe(true);
  });

  it('the sender with fixed randomness is repeatable, and different randomness gives a different address', () => {
    const t = { ephemeralSecretKey: secp256k1.utils.randomSecretKey(), encapsulationRandomness: randomBytes(32) };
    const x = generateStealthAddress(alice.metaAddress, t);
    const y = generateStealthAddress(alice.metaAddress, t);
    const z = generateStealthAddress(alice.metaAddress, { ...t, encapsulationRandomness: randomBytes(32) });

    expect(x.stealthAddress).toBe(y.stealthAddress);
    expect(bytesEqual(x.ephemeralPubKey, y.ephemeralPubKey)).toBe(true);
    expect(z.stealthAddress).not.toBe(x.stealthAddress);
  });
});

describe('S10 input validation: malformed keys fail loudly, they never produce a scanner that finds nothing', () => {
  it('rejects a meta-address of the wrong length and one with a corrupted encapsulation key', () => {
    expect(() => decodeMetaAddress(alice.metaAddress.slice(1))).toThrow(StealthError);
    expect(() => generateStealthAddress(alice.metaAddress.slice(0, 1633))).toThrow(StealthError);

    const bad = alice.metaAddress.slice();
    // coefficients of ek are 12-bit values below q = 3329; 0xff 0xff makes one coefficient >= q
    bad[66] = 0xff;
    bad[67] = 0xff;

    expect(() => decodeMetaAddress(bad)).toThrow(StealthError);
  });

  it('bindScanner refuses a tracking key that does not belong to the meta-address; createScanner refuses a bad key length', () => {
    expect(() => bindScanner(bob.trackingKey, decodeMetaAddress(alice.metaAddress))).toThrow(/does not belong/);
    expect(() => createScanner(alice.trackingKey.slice(1), decodeMetaAddress(alice.metaAddress).spendingPublicKey)).toThrow(StealthError);
  });

  it('keygen refuses a seed whose spending part equals the viewing part', () => {
    const seed = randomBytes(128);
    seed.set(seed.slice(0, 32), 32);

    expect(() => generateKeys(seed)).toThrow(StealthError);
  });
});

describe('S11 replay safety: replaying an announcement cannot create a second payment', () => {
  it('scanAnnouncements returns one match per stealth address however often it is replayed', () => {
    const a = pay();

    expect(scanAnnouncements(aliceScanner, [a, a, a])).toHaveLength(1);
  });
});
