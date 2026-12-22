import { secp256k1 } from '@noble/curves/secp256k1.js';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { bigIntToBytes, bytesEqual, concatBytes, toHex } from '../src/bytes.ts';
import { ANNOUNCER } from '../src/constants.ts';
import { checksumAddress, CURVE_ORDER, isValidScalar, publicKeyOf, randomScalar } from '../src/curve.ts';
import {
  ANNOUNCEMENT_TOPIC,
  computeStealthKey,
  confirmedHead,
  createScanner,
  createScannerSet,
  decodeAnnouncementLog,
  encodeAnnounce,
  encodeAnnounceFor,
  generateKeys,
  generateStealthAddress,
  nativeTransferMetadata,
  normalizeSchemeId,
  scanAnnouncement,
  scanLog,
  scanWithCursors,
  selectSuite,
  StealthError,
  checkStealthAddress,
} from '../src/index.ts';
import { offsetFromSecret } from '../src/offset.ts';
import { deriveStealthAddress, deriveStealthKey } from '../src/stealth.ts';

/**
 * Findings from the external review by SergeevDmitry (Ethereum Magicians, 14 December 2026),
 * one describe per point.
 */

const SEED = new Uint8Array(128).map((_, i) => (i * 7 + 3) & 0xff);
const keys = generateKeys(SEED);
const spendingPublicKey = publicKeyOf(keys.masterKey);
const scanner = createScanner(keys.trackingKey, spendingPublicKey);
const set = createScannerSet([scanner]);

function pay() {
  const generated = generateStealthAddress(keys.metaAddress);

  return {
    generated,
    announcement: { schemeId: 3, stealthAddress: generated.stealthAddress, ephemeralPubKey: generated.ephemeralPubKey, metadata: Uint8Array.of(generated.viewTag) },
  };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('point 1: encodeAnnounce refuses what no scanner can find', () => {
  const { generated } = pay();
  const good = { stealthAddress: generated.stealthAddress, ephemeralPubKey: generated.ephemeralPubKey, metadata: Uint8Array.of(generated.viewTag) };

  it('accepts the call a sender builds from a generated address', () => {
    expect(encodeAnnounce(good)).toMatch(/^0x/);
    expect(encodeAnnounceFor(generated)).toBe(encodeAnnounce(good));
    expect(encodeAnnounceFor(generated, nativeTransferMetadata(generated.viewTag, 5n).slice(1))).toBe(
      encodeAnnounce({ ...good, metadata: nativeTransferMetadata(generated.viewTag, 5n) }),
    );
  });

  it('rejects a truncated ephemeralPubKey under schemeId 3 (ct gone, payment never found)', () => {
    expect(() => encodeAnnounce({ ...good, ephemeralPubKey: good.ephemeralPubKey.slice(0, 33) })).toThrow(/1601 bytes/);
    expect(() => encodeAnnounce({ ...good, ephemeralPubKey: good.ephemeralPubKey.slice(0, 1120) })).toThrow(/1601 bytes/);
    expect(() => encodeAnnounce({ ...good, ephemeralPubKey: concatBytes(good.ephemeralPubKey, Uint8Array.of(0)) })).toThrow(/1601 bytes/);
    expect(() => encodeAnnounce({ ...good, ephemeralPubKey: new Uint8Array(0) })).toThrow(StealthError);
  });

  it('rejects an epk that is not a compressed point', () => {
    const bad = good.ephemeralPubKey.slice();

    bad[0] = 0x04;
    expect(() => encodeAnnounce({ ...good, ephemeralPubKey: bad })).toThrow(/compressed secp256k1 point/);
  });

  it('rejects empty metadata (every scanner skips it)', () => {
    expect(() => encodeAnnounce({ ...good, metadata: new Uint8Array(0) })).toThrow(/metadata is empty/);
  });

  it('rejects a schemeId that is not a non-negative safe integer', () => {
    for (const schemeId of [Number.NaN, Number.POSITIVE_INFINITY, 3.5, -1, 2 ** 60]) {
      expect(() => encodeAnnounce({ ...good, schemeId })).toThrow(StealthError);
    }
  });

  it('does not touch a scheme without a registered suite: only the shared rules apply', () => {
    expect(encodeAnnounce({ schemeId: 1, stealthAddress: good.stealthAddress, ephemeralPubKey: publicKeyOf(new Uint8Array(32).fill(1)), metadata: Uint8Array.of(7) })).toMatch(/^0x/);
  });
});

describe('point 2: metadata and caller per address, and the log emitter', () => {
  it('a copied announcement with a fake amount that lands first is visible, not silent', () => {
    const { generated, announcement } = pay();
    const fake = { ...announcement, caller: '0x' + '11'.repeat(20), metadata: nativeTransferMetadata(generated.viewTag, 10n ** 24n) };
    const real = { ...announcement, caller: '0x' + '22'.repeat(20), metadata: nativeTransferMetadata(generated.viewTag, 10n ** 15n) };
    const found = scanLog(set, [fake, real, real]);

    expect(found).toHaveLength(1);
    expect(found[0]!.metadata).toEqual(fake.metadata);
    expect(found[0]!.announcements.map((a) => a.metadata)).toEqual([fake.metadata, real.metadata]);
    expect(found[0]!.announcements.map((a) => a.caller)).toEqual([
      '0x1111111111111111111111111111111111111111',
      '0x2222222222222222222222222222222222222222',
    ]);
    expect(found[0]!.metadataConflict).toBe(true);
  });

  it('an exact replay adds nothing and is no conflict', () => {
    const { announcement } = pay();
    const found = scanLog(set, [announcement, { ...announcement }]);

    expect(found).toHaveLength(1);
    expect(found[0]!.announcements).toHaveLength(1);
    expect(found[0]!.metadataConflict).toBe(false);
  });

  it('same metadata from another caller is listed but is no metadata conflict', () => {
    const { announcement } = pay();
    const found = scanLog(set, [{ ...announcement, caller: '0x' + '11'.repeat(20) }, { ...announcement, caller: '0x' + '22'.repeat(20) }]);

    expect(found[0]!.announcements).toHaveLength(2);
    expect(found[0]!.metadataConflict).toBe(false);
  });

  const log = (address?: string) => {
    const { generated } = pay();
    const word = (hex: string) => '0x' + hex.padStart(64, '0');
    const data = '0x' + [
      word('40'),
      word((64 + 32 + Math.ceil(generated.ephemeralPubKey.length / 32) * 32).toString(16)),
      word(generated.ephemeralPubKey.length.toString(16)),
      toHex(generated.ephemeralPubKey).slice(2).padEnd(Math.ceil(generated.ephemeralPubKey.length / 32) * 64, '0'),
      word('1'),
      '07'.padEnd(64, '0'),
    ].join('').replaceAll('0x', '');

    return { ...(address === undefined ? {} : { address }), topics: [ANNOUNCEMENT_TOPIC, word('3'), word('ab'.repeat(20)), word('cd'.repeat(20))], data };
  };

  it('decodeAnnouncementLog returns the emitter and filters by announcer', () => {
    expect(decodeAnnouncementLog(log())!.emitter).toBeUndefined();
    expect(decodeAnnouncementLog(log(ANNOUNCER.toLowerCase()))!.emitter).toBe(ANNOUNCER);
    expect(decodeAnnouncementLog(log(ANNOUNCER.toLowerCase()), { announcer: ANNOUNCER })).not.toBeNull();
    expect(decodeAnnouncementLog(log('0x' + '99'.repeat(20)), { announcer: ANNOUNCER })).toBeNull();
    expect(decodeAnnouncementLog(log(), { announcer: ANNOUNCER })).toBeNull();
  });
});

describe('point 3: a broken hybrid entry is reported', () => {
  it('selectSuite throws invalid-meta-address when the only registered entry is a malformed scheme 3 entry', () => {
    expect(() => selectSuite(new Map([[3, new Uint8Array(1250)]]))).toThrowError(expect.objectContaining({ code: 'invalid-meta-address' }));
    expect(selectSuite(new Map())).toBeNull();
  });
});

describe('point 4: esk is 32 random bytes drawn again until valid (section 2.4)', () => {
  it('randomScalar redraws on 0 and on values at or above n', () => {
    const draws = [new Uint8Array(32), bigIntToBytes(CURVE_ORDER, 32), new Uint8Array(32).fill(0xff), bigIntToBytes(CURVE_ORDER - 1n, 32)];
    let i = 0;
    const out = randomScalar(() => draws[i++]!);

    expect(i).toBe(4);
    expect(out).toEqual(draws[3]);
    expect(isValidScalar(out)).toBe(true);
  });

  it('randomScalar gives up loudly on a broken source', () => {
    expect(() => randomScalar(() => new Uint8Array(32))).toThrow(/no valid scalar/);
  });

  it('generateStealthAddress takes esk from 32 random bytes, redrawn: a first draw of 0xff.. is thrown away', () => {
    const real = globalThis.crypto.getRandomValues.bind(globalThis.crypto);
    const lengths: number[] = [];
    let first = true;

    vi.spyOn(globalThis.crypto, 'getRandomValues').mockImplementation(((array: Uint8Array) => {
      lengths.push(array.length);

      if (first) {
        first = false;
        array.fill(0xff);

        return array;
      }

      return real(array);
    }) as typeof globalThis.crypto.getRandomValues);

    const generated = generateStealthAddress(keys.metaAddress);

    expect(lengths[0]).toBe(32);
    expect(lengths[1]).toBe(32);
    expect(scanAnnouncement(scanner, { stealthAddress: generated.stealthAddress, ephemeralPubKey: generated.ephemeralPubKey, metadata: Uint8Array.of(generated.viewTag) })).not.toBeNull();
  });
});

describe('point 5: a schemeId from JSON never throws a RangeError', () => {
  const { announcement } = pay();

  it('normalizeSchemeId accepts uint256 values only', () => {
    expect(normalizeSchemeId(3)).toBe(3n);
    expect(normalizeSchemeId(3n)).toBe(3n);
    expect(normalizeSchemeId(2n ** 256n - 1n)).toBe(2n ** 256n - 1n);

    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, 3.5, -1, 2 ** 60, -1n, 2n ** 256n, '3', null, undefined]) {
      expect(normalizeSchemeId(bad)).toBeNull();
    }
  });

  it('scanAnnouncement and scanLog skip NaN, Infinity, 3.5, negative and unsafe schemeIds', () => {
    for (const schemeId of [Number.NaN, Number.POSITIVE_INFINITY, 3.5, -1, 2 ** 60, 2n ** 256n]) {
      expect(scanAnnouncement(scanner, { ...announcement, schemeId })).toBeNull();
      expect(scanLog(set, [{ ...announcement, schemeId }])).toEqual([]);
    }

    expect(scanAnnouncement(scanner, { ...announcement, schemeId: 3n })).not.toBeNull();
    expect(scanLog(set, [announcement, { ...announcement, schemeId: Number.NaN }])).toHaveLength(1);
  });

  it('scanWithCursors keeps going when a batch holds such an announcement', async () => {
    const result = await scanWithCursors(set, new Map(), () => ({ toBlock: 9n, announcements: [{ ...announcement, schemeId: Number.NaN }, announcement] }));

    expect(result.errors.size).toBe(0);
    expect(result.matches).toHaveLength(1);
    expect(result.cursors.get(3)).toBe(10n);
  });
});

describe('point 6: MUSTs that the cross-implementation runner cannot reach (Section 2.8, 2.5)', () => {
  const { generated } = pay();
  const spendingKey = keys.masterKey;

  it('computeStealthKey throws on a malformed ephemeralPubKey', () => {
    expect(() => computeStealthKey(generated.stealthAddress, generated.ephemeralPubKey.slice(0, 1120), keys.trackingKey, spendingKey)).toThrow(StealthError);

    const badPoint = generated.ephemeralPubKey.slice();

    badPoint[0] = 0x05;
    expect(() => computeStealthKey(generated.stealthAddress, badPoint, keys.trackingKey, spendingKey)).toThrow(/malformed ephemeralPubKey/);
  });

  it('computeStealthKey throws on an address mismatch and returns the key for the right address', () => {
    expect(() => computeStealthKey('0x' + '12'.repeat(20), generated.ephemeralPubKey, keys.trackingKey, spendingKey)).toThrow(/does not control/);
    expect(computeStealthKey(generated.stealthAddress, generated.ephemeralPubKey, keys.trackingKey, spendingKey)).toHaveLength(32);
  });

  it('a 96-byte tracking key with a bad viewing_ec throws; wrong lengths throw; checkStealthAddress returns false only for a bad announcement', () => {
    const zeroViewing = keys.trackingKey.slice();

    zeroViewing.fill(0, 0, 32);
    expect(() => createScanner(zeroViewing, spendingPublicKey)).toThrow(StealthError);
    expect(() => createScanner(keys.trackingKey.slice(0, 95), spendingPublicKey)).toThrow(StealthError);
    expect(() => checkStealthAddress(generated.stealthAddress, generated.ephemeralPubKey, keys.trackingKey.slice(0, 95), spendingPublicKey)).toThrow(StealthError);
    expect(checkStealthAddress(generated.stealthAddress, generated.ephemeralPubKey.slice(0, 40), keys.trackingKey, spendingPublicKey)).toBe(false);
    expect(checkStealthAddress('0x' + '12'.repeat(20), generated.ephemeralPubKey, keys.trackingKey, spendingPublicKey)).toBe(false);
  });
});

describe('point 7: scanWithCursors moves to toBlock + 1, so the reader stops at a confirmed depth', () => {
  it('confirmedHead', () => {
    expect(confirmedHead(1000n, 12n)).toBe(988n);
    expect(confirmedHead(5n, 12n)).toBe(0n);
    expect(() => confirmedHead(5n, -1n)).toThrow(StealthError);
  });

  it('the cursor is toBlock + 1 whatever the reader returns (documented)', async () => {
    const result = await scanWithCursors(set, new Map([[3, 100n]]), (_scheme, _from) => ({ toBlock: confirmedHead(1000n, 12n), announcements: [] }));

    expect(result.cursors.get(3)).toBe(989n);
  });
});

describe('spec nits: a zero stealth key and the point at infinity', () => {
  const ss = new Uint8Array(32).fill(0x42);
  const offset = offsetFromSecret(ss)!;

  it('deriveStealthKey returns null when spending_sk + H(ss) = n (stealth_sk would be 0)', () => {
    expect(deriveStealthKey(bigIntToBytes(CURVE_ORDER - offset, 32), ss)).toBeNull();
    expect(deriveStealthKey(bigIntToBytes(CURVE_ORDER - offset + 1n, 32), ss)).toHaveLength(32);
  });

  it('deriveStealthAddress returns null at infinity, matching the key path', () => {
    const minus = secp256k1.Point.BASE.multiply(CURVE_ORDER - offset).toBytes(true);

    expect(deriveStealthAddress(minus, ss)).toBeNull();
  });
});

describe('follow-ups from the review of PR 18', () => {
  it('scanLog copies metadata passed as a Node Buffer', () => {
    const { generated, announcement } = pay();
    const expected = nativeTransferMetadata(generated.viewTag, 5n);
    const source = Buffer.from(expected);
    const [found] = scanLog(set, [{ ...announcement, metadata: source }]);

    source.fill(0);
    expect(found!.metadata).toEqual(expected);
    expect(found!.announcements[0]!.metadata).toEqual(expected);

    found!.metadata.fill(0);
    expect(found!.announcements[0]!.metadata).toEqual(expected);
  });

  it('scanLog gives the same output as the old pairwise lookup over 2,000 random repeats', () => {
    // mulberry32, so a failure repeats.
    let state = 0x8441;
    const random = (n: number) => {
      state = (state + 0x6d2b79f5) | 0;
      let t = Math.imul(state ^ (state >>> 15), 1 | state);

      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;

      return ((t ^ (t >>> 14)) >>> 0) % n;
    };
    const callers = [undefined, ...Array.from({ length: 12 }, (_, i) => checksumAddress(new Uint8Array(20).fill(i)))];
    // One address with a single metadata (never a conflict), one with many, one that is only replayed.
    const payments = [{ metadata: 1, callers: callers.length }, { metadata: 40, callers: callers.length }, { metadata: 1, callers: 1 }]
      .map((pool) => ({ ...pay(), pool }));
    const log = Array.from({ length: 2000 }, () => {
      const { generated, announcement, pool } = payments[random(payments.length)]!;
      const caller = callers[random(pool.callers)];

      return {
        ...announcement,
        metadata: nativeTransferMetadata(generated.viewTag, BigInt(random(pool.metadata))),
        ...(caller === undefined ? {} : { caller }),
      };
    });

    // The logic scanLog had before, without the scan: every announcement here matches.
    type Entry = { address: string; metadata: Uint8Array; announcements: { metadata: Uint8Array; caller?: string }[]; metadataConflict: boolean };
    const old: Entry[] = [];

    for (const { stealthAddress: address, metadata, caller } of log) {
      const observed = caller === undefined ? { metadata } : { metadata, caller };
      const known = old.find((entry) => entry.address === address);

      if (known === undefined) {
        old.push({ address, metadata, announcements: [observed], metadataConflict: false });
      } else if (!known.announcements.some((other) => bytesEqual(other.metadata, metadata) && other.caller === caller)) {
        known.announcements.push(observed);
        known.metadataConflict = known.announcements.some((other) => !bytesEqual(other.metadata, known.metadata));
      }
    }

    const found = scanLog(set, log).map(({ match, metadata, announcements, metadataConflict }) => ({ address: match.stealthAddress, metadata, announcements, metadataConflict }));

    expect(found).toEqual(old);
    expect(found.map((entry) => entry.metadataConflict).sort()).toEqual([false, false, true]);
  }, 60_000);

  it('encodeAnnounceFor refuses a schemeId the address was not generated under', () => {
    const code = (fn: () => unknown) => {
      try {
        fn();
      } catch (error) {
        return error instanceof StealthError ? error.code : error;
      }

      return 'no error';
    };
    const none = new Uint8Array(0);
    const { generated } = pay();
    const { schemeId, ...bare } = generated;
    const classical = { ...bare, ephemeralPubKey: bare.ephemeralPubKey.slice(0, 33) };

    expect(schemeId).toBe(3);
    expect(code(() => encodeAnnounceFor(generated, none, 1))).toBe('invalid-suite');
    expect(code(() => encodeAnnounceFor(generated, none, 4))).toBe('invalid-suite');
    expect(code(() => encodeAnnounceFor({ ...classical, schemeId: 1 }, none, 3))).toBe('invalid-suite');

    // Without a schemeId on the object, the length decides.
    expect(code(() => encodeAnnounceFor(bare, none, 1))).toBe('invalid-length');
    expect(code(() => encodeAnnounceFor(classical, none, 3))).toBe('invalid-length');

    expect(encodeAnnounceFor(generated)).toBe(encodeAnnounceFor(bare));
    expect(encodeAnnounceFor(generated, none, 3)).toBe(encodeAnnounceFor(generated));
    expect(encodeAnnounceFor({ ...classical, schemeId: 1 }, none, 1)).toBe(encodeAnnounceFor(classical, none, 1));
  });
});
