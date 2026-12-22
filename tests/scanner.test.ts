import { describe, expect, it } from 'vitest';

import { concatBytes, toHex } from '../src/bytes.ts';
import { ecdhX } from '../src/curve.ts';
import { generateKeys } from '../src/keys.ts';
import { decodeMetaAddress } from '../src/meta.ts';
import { computeStealthKey, checkStealthAddress, spendKey } from '../src/methods.ts';
import { bindScanner, createScanner, scanAnnouncement, scanAnnouncements, type Scanner } from '../src/scanner.ts';
import { generateStealthAddress } from '../src/sender.ts';
import { publicKeyOf } from '../src/curve.ts';
import { DS_COMBINER } from '../src/constants.ts';
import { ML_KEM_768 } from '../src/kem.ts';
import { defineSuite, SCHEME_NAME } from '../src/suite.ts';
import acvp1024 from './vectors/ml-kem-1024-acvp.json' with { type: 'json' };
import { b, rustPayment, section2 } from './vectors.ts';

const rows = section2.vectors;
const v09 = rows['V3-09'];
const SEED = b(rows['V3-01'].given.seeds['128']);
const keys = generateKeys(SEED);
const esk = b(rows['V3-04'].given.esk);
const m = b(rows['V3-06'].given.m);

/** A scanner whose KEM key is an ACVP expanded ML-KEM-1024 dk, which V3-14 and V3-17 reference. */
function acvpScanner(row: { given: { acvp_decapsulation_tcId: number; ek: string } }): Scanner {
  const dk = b(acvp1024.decapsulation.find((r) => r.tcId === row.given.acvp_decapsulation_tcId)!.dk);
  const viewingKey = keys.trackingKey.slice(0, 32);

  return {
    viewingKey,
    viewingPublicKey: publicKeyOf(viewingKey),
    spendingPublicKey: b(v09.expect.spending_pk),
    encapsulationKey: b(row.given.ek),
    decapsulationKey: dk,
  };
}

function announce(testing: boolean = true): { stealthAddress: string; ephemeralPubKey: Uint8Array; metadata: Uint8Array } {
  const generated = generateStealthAddress(keys.metaAddress, testing ? { ephemeralSecretKey: esk, encapsulationRandomness: m } : undefined);

  return { stealthAddress: generated.stealthAddress, ephemeralPubKey: generated.ephemeralPubKey, metadata: Uint8Array.of(generated.viewTag) };
}

describe('scanner (V3-14, V3-17)', () => {
  it('V3-14: a modified ciphertext decapsulates to a value and the view tag skips it', () => {
    const row = rows['V3-14'];
    const scanner = acvpScanner(row);
    const { stealthAddress, ephemeralPubKey, metadata } = row.given.announcement;
    const epk = b(ephemeralPubKey).slice(0, 33);

    expect(toHex(ecdhX(scanner.viewingKey, epk))).toBe(`0x${row.expect.ss_ec}`);
    expect(scanAnnouncement(scanner, { stealthAddress, ephemeralPubKey: b(ephemeralPubKey), metadata: b(metadata) })).toBeNull();

    const withDerivedTag = scanAnnouncement(scanner, {
      stealthAddress,
      ephemeralPubKey: b(ephemeralPubKey),
      metadata: b(row.expect.derived_view_tag),
    });

    expect(toHex(withDerivedTag!.sharedSecret)).toBe(`0x${row.expect.ss}`);
    expect(withDerivedTag!.stealthAddress.toLowerCase()).toBe(`0x${stealthAddress}`);
  });

  it('V3-17: the announced address decides: honest matches, a lie is skipped', () => {
    const row = rows['V3-17'];
    const scanner = acvpScanner(row);
    const { ephemeralPubKey, metadata } = row.given.announcement;
    const honest = scanAnnouncement(scanner, { stealthAddress: row.given.stealthAddress_honest, ephemeralPubKey: b(ephemeralPubKey), metadata: b(metadata) });

    expect(toHex(honest!.sharedSecret)).toBe(`0x${row.expect.ss}`);
    expect(honest!.stealthAddress.toLowerCase()).toBe(`0x${row.expect.address}`);
    expect(scanAnnouncement(scanner, { stealthAddress: row.given.stealthAddress_lie, ephemeralPubKey: b(ephemeralPubKey), metadata: b(metadata) })).toBeNull();
  });
});

describe('malformed announcements are skips, not errors (V3-15, V3-18)', () => {
  const scanner = bindScanner(keys.trackingKey, decodeMetaAddress(keys.metaAddress));
  const good = announce();

  it('the honest announcement matches', () => {
    expect(scanAnnouncement(scanner, good)!.stealthAddress).toBe(good.stealthAddress);
  });

  it('V3-15: only a 1601-byte ephemeralPubKey with at least 1 byte of metadata is processed', () => {
    const resize = (bytes: Uint8Array, length: number): Uint8Array => concatBytes(bytes.slice(0, length), new Uint8Array(Math.max(0, length - bytes.length)).fill(0x11));
    const tail = new Uint8Array(56).fill(0x11);

    for (const length of rows['V3-15'].given.ephemeralPubKey_lengths) {
      const outcome = scanAnnouncement(scanner, { ...good, ephemeralPubKey: resize(good.ephemeralPubKey, length) });

      expect(outcome !== null).toBe(length === 1601);
    }

    expect(scanAnnouncement(scanner, { ...good, metadata: new Uint8Array(0) })).toBeNull();
    expect(scanAnnouncement(scanner, good)).not.toBeNull();
    expect(scanAnnouncement(scanner, { ...good, metadata: concatBytes(good.metadata, tail) })).not.toBeNull();
  });

  it('V3-15: the vector announcements themselves do not throw', () => {
    const wire = rows['V3-15'].given;

    for (const length of wire.ephemeralPubKey_lengths) {
      const key = b(wire.ephemeralPubKeys[String(length) as '33']);

      for (const metadata of Object.values(wire.metadatas)) {
        expect(() => scanAnnouncement(scanner, { stealthAddress: good.stealthAddress, ephemeralPubKey: key, metadata: b(metadata) })).not.toThrow();
      }
    }
  });

  it('V3-18: an invalid epk (tag 0x05, 0x04, 0x00, x off the curve, x = p + 1) is skipped', () => {
    const bad = rows['V3-18'].given.ephemeralPubKeys;

    for (const epk of Object.values(bad)) {
      const ephemeralPubKey = concatBytes(b(epk).slice(0, 33), good.ephemeralPubKey.slice(33));

      expect(scanAnnouncement(scanner, { ...good, ephemeralPubKey })).toBeNull();
    }
  });

  it('V3-08a: the view tag is metadata[0] and the ERC-5564 token block after it is ignored', () => {
    const block = b(rows['V3-08a'].given.metadata_with_token_block);
    const metadata = concatBytes(good.metadata, block.slice(1));

    expect(block.length).toBe(57);
    expect(b(rows['V3-08a'].given.metadata_view_tag_only)).toEqual(block.slice(0, 1));
    expect(scanAnnouncement(scanner, { ...good, metadata })!.stealthAddress).toBe(good.stealthAddress);
  });

  it('a scheme other than 3 is not processed, and a bad address length is a skip', () => {
    expect(scanAnnouncement(scanner, { ...good, schemeId: 1 })).toBeNull();
    expect(scanAnnouncement(scanner, { ...good, schemeId: 3 })).not.toBeNull();
    expect(scanAnnouncement(scanner, { ...good, stealthAddress: '0x1234' })).toBeNull();
  });

  it('a view tag mismatch skips even when the address would match', () => {
    expect(scanAnnouncement(scanner, { ...good, metadata: Uint8Array.of((good.metadata[0]! + 1) & 0xff) })).toBeNull();
  });
});

describe('scanner construction and ERC-5564 methods', () => {
  it('bindScanner refuses a tracking key whose ML-KEM seed alone belongs to other keys', () => {
    const meta = decodeMetaAddress(keys.metaAddress);

    for (const at of [32, 64]) {
      const tracking = keys.trackingKey.slice();

      tracking[at]! ^= 1; // d or z: viewing_ec still matches the meta-address
      const bind = () => bindScanner(tracking, meta);

      // z is only the implicit rejection secret: it is not part of ek, so it cannot be detected here.
      if (at === 32) expect(bind).toThrow(expect.objectContaining({ code: 'key-mismatch' }));
      else expect(bind).not.toThrow();
    }
  });

  it('bindScanner rejects a tracking key that is not this meta-address (corrupted z still matches: z is not in ek)', () => {
    const other = generateKeys(b(rows['V3-02a'].given.spending_seed + rows['V3-02a'].given.delegated));

    expect(() => bindScanner(other.trackingKey, decodeMetaAddress(keys.metaAddress))).toThrow(/does not belong/);

    const wrongZ = keys.trackingKey.slice();

    wrongZ[95] ^= 0xff;
    expect(() => bindScanner(wrongZ, decodeMetaAddress(keys.metaAddress))).not.toThrow();
  });

  it('createScanner throws for malformed caller keys instead of scanning with them', () => {
    const spendingPk = keys.metaAddress.slice(0, 33);

    expect(() => createScanner(keys.trackingKey.slice(1), spendingPk)).toThrow(/96 bytes/);
    expect(() => createScanner(new Uint8Array(96), spendingPk)).toThrow(/valid secp256k1 scalar/);
    expect(() => createScanner(keys.trackingKey, new Uint8Array(33))).toThrow(/compressed secp256k1 point/);
  });

  it('checkStealthAddress and computeStealthKey round trip and refuse a wrong address', () => {
    const { stealthAddress, ephemeralPubKey } = announce(false);
    const viewing = keys.trackingKey;
    const spendingPk = keys.metaAddress.slice(0, 33);

    expect(checkStealthAddress(stealthAddress, ephemeralPubKey, viewing, spendingPk)).toBe(true);
    expect(checkStealthAddress('0x' + '11'.repeat(20), ephemeralPubKey, viewing, spendingPk)).toBe(false);
    expect(checkStealthAddress(stealthAddress, ephemeralPubKey.slice(1), viewing, spendingPk)).toBe(false);

    const key = computeStealthKey(stealthAddress, ephemeralPubKey, viewing, keys.masterKey);

    expect(key.length).toBe(32);
    expect(() => computeStealthKey('0x' + '11'.repeat(20), ephemeralPubKey, viewing, keys.masterKey)).toThrow(/does not control/);
    expect(() => computeStealthKey(stealthAddress, ephemeralPubKey.slice(1), viewing, keys.masterKey)).toThrow(/malformed/);
    expect(() => computeStealthKey(stealthAddress, ephemeralPubKey, viewing.slice(1), keys.masterKey)).toThrow(/96 bytes/);
  });

  it('spendKey returns a key that controls the matched address, and scanAnnouncements deduplicates replays', () => {
    const scanner = bindScanner(keys.trackingKey, decodeMetaAddress(keys.metaAddress));
    const first = announce(false);
    const second = announce(false);
    const matches = scanAnnouncements(scanner, [first, second, first]);

    expect(matches.map((match) => match.stealthAddress)).toEqual([first.stealthAddress, second.stealthAddress]);
    expect(spendKey(keys.masterKey, matches[0]!)).toEqual(computeStealthKey(first.stealthAddress, first.ephemeralPubKey, keys.trackingKey, keys.masterKey));
    expect(() => spendKey(keys.masterKey, { ...matches[0]!, stealthAddress: matches[1]!.stealthAddress })).toThrow(/does not control/);
  });
});

describe('end-to-end ACVP FIPS203-tr1 group 5 (V3-20)', () => {
  const row = rows['V3-20'];

  it.each(Object.keys(row.given) as Array<keyof typeof row.given>)('V3-20 tcId %s: keygen, announce, scan, and stealth_sk match', (tcId) => {
    const given = row.given[tcId];
    const expected = row.expect[tcId];

    const account = generateKeys(b(given.keygen_seed));
    expect(toHex(account.metaAddress)).toBe(`0x${expected.meta_address}`);
    expect(toHex(account.trackingKey)).toBe(`0x${expected.tracking}`);
    expect(toHex(account.masterKey)).toBe(`0x${expected.master}`);

    const announceSeed = b(given.announce_seed);
    const generated = generateStealthAddress(account.metaAddress, {
      ephemeralSecretKey: announceSeed.slice(0, 32),
      encapsulationRandomness: announceSeed.slice(32, 64),
    });
    expect(generated.stealthAddress.toLowerCase()).toBe(`0x${expected.announcement.stealthAddress}`);
    expect(toHex(generated.ephemeralPubKey)).toBe(`0x${expected.announcement.ephemeralPubKey}`);
    expect(toHex(Uint8Array.of(generated.viewTag))).toBe(`0x${expected.announcement.metadata}`);

    const scanner = bindScanner(account.trackingKey, decodeMetaAddress(account.metaAddress));
    const match = scanAnnouncement(scanner, {
      schemeId: 3,
      stealthAddress: expected.announcement.stealthAddress,
      ephemeralPubKey: b(expected.announcement.ephemeralPubKey),
      metadata: b(expected.announcement.metadata),
    });
    expect(match).not.toBeNull();
    expect(toHex(match!.sharedSecret)).toBe(`0x${expected.ss}`);
    expect(toHex(spendKey(account.masterKey, match!))).toBe(`0x${expected.stealth_sk}`);
    expect(toHex(computeStealthKey(
      expected.announcement.stealthAddress,
      b(expected.announcement.ephemeralPubKey),
      account.trackingKey,
      account.masterKey,
    ))).toBe(`0x${expected.stealth_sk}`);
  });
});

describe('cross-implementation: a payment emitted by the Rust reference (kohaku-rs ML-KEM-768 fixture)', () => {
  it('our keygen reproduces its meta-address, our scanner matches, our spend key equals its key', () => {
    const scheme3Draft768 = defineSuite({ schemeId: 3, name: SCHEME_NAME, kem: ML_KEM_768, combinerDomain: DS_COMBINER });
    const seed = Uint8Array.from({ length: 128 }, (_, i) => (i * 7 + 3) & 0xff);
    const account = generateKeys(seed, scheme3Draft768);

    expect(toHex(account.metaAddress)).toBe(rustPayment.meta_address);

    const scanner = bindScanner(account.trackingKey, decodeMetaAddress(account.metaAddress, scheme3Draft768), scheme3Draft768);
    const match = scanAnnouncement(scanner, {
      schemeId: rustPayment.scheme_id,
      stealthAddress: rustPayment.stealth_address,
      ephemeralPubKey: b(rustPayment.ephemeral_pub_key),
      metadata: b(rustPayment.metadata),
    });

    expect(match!.stealthAddress.toLowerCase()).toBe(rustPayment.stealth_address);
    expect(toHex(spendKey(account.masterKey, match!))).toBe(rustPayment.spend_key);
  });
});
