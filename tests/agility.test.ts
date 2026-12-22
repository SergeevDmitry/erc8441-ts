import { describe, expect, it } from 'vitest';

import {
  bindScanner,
  checkStealthAddress,
  computeStealthKey,
  decodeMetaAddress,
  decodeStealthMetaAddressResult,
  defineSuite,
  deriveKeys,
  encodeRegisterKeys,
  generateRandomKeys,
  generateStealthAddress,
  ML_KEM_1024,
  ML_KEM_768,
  registerSuite,
  scanAnnouncement,
  SCHEME_3,
  spendKey,
  StealthError,
  suiteFor,
  type Kem,
} from '../src/index.ts';
import { kemKeygen } from '../src/kem.ts';
import { bytes, encodeArguments } from '../src/abi.ts';

/** Not a registered ERC-5564 schemeId. Test-only. */
const EXPERIMENTAL_ID = 0xfff1;

const suite768 = registerSuite(
  defineSuite({
    schemeId: EXPERIMENTAL_ID,
    name: 'experimental (direct KEM, hybrid, ML-KEM-768)',
    kem: ML_KEM_768,
    combinerDomain: 'pq-stealth/hybrid-payment/v1/ML-KEM-768',
  }),
);

describe('KEM backends', () => {
  it('ML-KEM-768 exposes the schemeId 3 sizes and its HPKE id', () => {
    expect(ML_KEM_768).toMatchObject({
      name: 'ML-KEM-768',
      hpkeKemId: 0x0041,
      seedLength: 64,
      encapsulationKeyLength: 1184,
      decapsulationKeyLength: 2400,
      ciphertextLength: 1088,
      sharedSecretLength: 32,
    });
  });

  it('ML-KEM-1024 exposes FIPS 203 category 5 sizes', () => {
    expect(ML_KEM_1024).toMatchObject({
      hpkeKemId: 0x0042,
      encapsulationKeyLength: 1568,
      decapsulationKeyLength: 3168,
      ciphertextLength: 1568,
    });
  });

  it('the default wrappers are the ML-KEM-1024 backend', () => {
    const seed = new Uint8Array(64).fill(7);

    expect(kemKeygen(seed).ek).toEqual(ML_KEM_1024.keygen(seed).ek);
  });

  it.each([ML_KEM_768, ML_KEM_1024])('$name: round trip, implicit rejection, ek check', (kem) => {
    const { ek, dk } = kem.keygen(new Uint8Array(64).fill(1));
    const { ct, ss } = kem.encapsulate(ek);

    expect(kem.decapsulate(ct, dk)).toEqual(ss);

    const tampered = ct.slice();
    tampered[0]! ^= 1;
    expect(kem.decapsulate(tampered, dk)).not.toEqual(ss);

    const badEk = ek.slice();
    badEk[0] = 0xff;
    badEk[1] = 0xff;
    expect(kem.isValidEncapsulationKey(ek)).toBe(true);
    expect(kem.isValidEncapsulationKey(badEk)).toBe(false);
    expect(() => kem.encapsulate(badEk)).toThrow(/encapsulation key check/);
  });
});

describe('suites', () => {
  it('schemeId 3 keeps the ERC-8441 wire lengths', () => {
    expect(SCHEME_3).toMatchObject({
      schemeId: 3,
      metaAddressLength: 1634,
      ephemeralPubKeyLength: 1601,
      keygenSeedLength: 128,
      trackingKeyLength: 96,
      combinerDomain: 'pq-stealth/hybrid-payment/v1',
    });
    expect(suiteFor(3)).toBe(SCHEME_3);
    expect(suiteFor(3n)).toBe(SCHEME_3);
  });

  it('a new suite derives its lengths from the backend', () => {
    expect(suite768).toMatchObject({ metaAddressLength: 1250, ephemeralPubKeyLength: 1121, trackingKeyLength: 96 });
    expect(suiteFor(EXPERIMENTAL_ID)).toBe(suite768);
  });

  it('a registered schemeId or combiner domain is never replaced', () => {
    const again = defineSuite({ schemeId: 3, name: 'x', kem: ML_KEM_1024, combinerDomain: 'other' });
    const sameDs = defineSuite({ schemeId: 0xfff2, name: 'x', kem: ML_KEM_1024, combinerDomain: SCHEME_3.combinerDomain });

    expect(() => registerSuite(again)).toThrow(StealthError);
    expect(() => registerSuite(sameDs)).toThrow(/combinerDomain/);
    expect(registerSuite(SCHEME_3)).toBe(SCHEME_3);
  });

  it('rejects a KEM the combiner cannot take, and the classical schemeIds', () => {
    const wide: Kem = { ...ML_KEM_768, sharedSecretLength: 64 };

    expect(() => defineSuite({ schemeId: 0xfff3, name: 'x', kem: wide, combinerDomain: 'y' })).toThrow(/32-byte/);
    expect(() => defineSuite({ schemeId: 1, name: 'x', kem: ML_KEM_768, combinerDomain: 'y' })).toThrow(/schemeId 1/);
  });
});

describe('end to end with a swapped KEM', () => {
  const master = new Uint8Array(32).fill(9);
  const keys = deriveKeys(master, 0, suite768);
  const meta = decodeMetaAddress(keys.metaAddress, suite768);
  const scanner = bindScanner(keys.trackingKey, meta, suite768);

  it('derives different keys than schemeId 3 from the same master', () => {
    expect(keys.metaAddress.length).toBe(1250);
    expect(deriveKeys(master).masterKey).not.toEqual(keys.masterKey);
  });

  it('pays, scans, and spends under the new suite', () => {
    const payment = generateStealthAddress(keys.metaAddress, undefined, suite768);

    expect(payment.ephemeralPubKey.length).toBe(1121);

    const announcement = {
      schemeId: EXPERIMENTAL_ID,
      stealthAddress: payment.stealthAddress,
      ephemeralPubKey: payment.ephemeralPubKey,
      metadata: Uint8Array.of(payment.viewTag),
    };
    const match = scanAnnouncement(scanner, announcement);

    expect(match?.stealthAddress).toBe(payment.stealthAddress);
    expect(spendKey(keys.masterKey, match!).length).toBe(32);
    expect(checkStealthAddress(payment.stealthAddress, payment.ephemeralPubKey, keys.trackingKey, meta.spendingPublicKey, suite768)).toBe(true);
    expect(computeStealthKey(payment.stealthAddress, payment.ephemeralPubKey, keys.trackingKey, keys.masterKey, suite768)).toEqual(
      spendKey(keys.masterKey, match!),
    );
    expect(scanAnnouncement(scanner, { ...announcement, schemeId: 3 })).toBeNull();
  });

  it('keeps the suites apart: wrong lengths and wrong schemeIds are skips, not errors', () => {
    const s3 = generateRandomKeys();
    const s3Scanner = bindScanner(s3.trackingKey, decodeMetaAddress(s3.metaAddress));
    const p1024 = generateStealthAddress(keys.metaAddress, undefined, suite768);
    const p3 = generateStealthAddress(s3.metaAddress);

    expect(scanAnnouncement(s3Scanner, { stealthAddress: p1024.stealthAddress, ephemeralPubKey: p1024.ephemeralPubKey, metadata: Uint8Array.of(p1024.viewTag) })).toBeNull();
    expect(scanAnnouncement(scanner, { stealthAddress: p3.stealthAddress, ephemeralPubKey: p3.ephemeralPubKey, metadata: Uint8Array.of(p3.viewTag) })).toBeNull();
    expect(() => decodeMetaAddress(s3.metaAddress, suite768)).toThrow(/1250 bytes/);
    expect(() => generateStealthAddress(keys.metaAddress)).toThrow(/1634 bytes/);
  });

  it('registry calldata validates per registered suite', () => {
    expect(() => encodeRegisterKeys(new Uint8Array(1634), EXPERIMENTAL_ID)).toThrow(/1250 bytes/);
    expect(encodeRegisterKeys(keys.metaAddress, EXPERIMENTAL_ID).length).toBeGreaterThan(2 * 1250);

    const ret = encodeArguments([bytes(keys.metaAddress)]);
    expect(decodeStealthMetaAddressResult(ret, suite768)?.encapsulationKey.length).toBe(1184);
  });
});
