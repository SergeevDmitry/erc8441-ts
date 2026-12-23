/**
 * Builds tests/vectors/invalid-input.json: deterministic negative vectors for ERC-8441 scheme 3
 * and the helpers around it. Base keys and the payment come from official V3-09 and known-answer
 * KA-A0, so another language can replay the same mutations.
 *
 * Regenerate with `npm run invalid-input`. The output is byte-identical on every run.
 */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { fromHex, toHex } from '../src/bytes.ts';
import { generateKeys } from '../src/keys.ts';
import { generateStealthAddress } from '../src/sender.ts';
import { SCHEME_NAME } from '../src/suite.ts';
import section2 from '../tests/vectors/section-2.json' with { type: 'json' };
import knownAnswers from '../tests/vectors/scheme3-known-answers.json' with { type: 'json' };

export const INVALID_INPUT_PATH: URL = new URL('../tests/vectors/invalid-input.json', import.meta.url);

export type InvalidOutcome =
  | { outcome: 'throw'; code: string }
  | { outcome: 'skip' }
  | { outcome: 'false' }
  | { outcome: 'undefined' }
  | { outcome: 'accept' };

export type InvalidCase = {
  id: string;
  category: 'malformed-key' | 'wrong-length' | 'invalid-view-tag' | 'derivation-index' | 'invalid-suite-id';
  call: string;
  claim: string;
  input: Record<string, unknown>;
  expect: InvalidOutcome;
};

export type InvalidInputFile = {
  version: 1;
  scheme: 'ERC-8441 scheme 3 (schemeId 3, ML-KEM-1024 + secp256k1)';
  generatedBy: string;
  encoding: string;
  slip0028: string;
  base: {
    seed: string;
    metaAddress: string;
    trackingKey: string;
    spendingKey: string;
    spendingPublicKey: string;
    viewingPublicKey: string;
    esk: string;
    m: string;
    stealthAddress: string;
    ephemeralPubKey: string;
    viewTag: number;
    master: string;
    schemeName: string;
  };
  vectors: InvalidCase[];
};

const KA_A0 = knownAnswers.vectors[0]!;
const MASTER = new Uint8Array(32).fill(0xa5);
const P = 'fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f';
const N = 'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141';

function mutated(bytes: Uint8Array, at: number, patch: Uint8Array | number[]): Uint8Array {
  const out = bytes.slice();
  out.set(patch, at);
  return out;
}

function filled(length: number, value: number): Uint8Array {
  return new Uint8Array(length).fill(value);
}

function throwCode(code: string): InvalidOutcome {
  return { outcome: 'throw', code };
}

export function buildInvalidInput(): InvalidInputFile {
  const seed = fromHex(section2.vectors['V3-09'].given.keygen_seed);
  const keys = generateKeys(seed);
  const payment = generateStealthAddress(keys.metaAddress, {
    ephemeralSecretKey: fromHex(KA_A0.esk),
    encapsulationRandomness: fromHex(KA_A0.m),
  });
  const meta = keys.metaAddress;
  const spendingPk = meta.slice(0, 33);
  const ephemeral = payment.ephemeralPubKey;

  if (toHex(meta) !== KA_A0.metaAddress || payment.stealthAddress !== KA_A0.stealthAddress || payment.viewTag !== KA_A0.viewTag) {
    throw new Error('invalid-input base does not match known-answer KA-A0');
  }
  const wrongTag = (payment.viewTag + 1) & 255;

  const vectors: InvalidCase[] = [
    {
      id: 'II-KEY-01',
      category: 'malformed-key',
      call: 'decodeMetaAddress',
      claim: 'spending_pk with the uncompressed tag 0x04 is rejected',
      input: { metaAddress: toHex(mutated(meta, 0, [0x04])) },
      expect: throwCode('invalid-point'),
    },
    {
      id: 'II-KEY-02',
      category: 'malformed-key',
      call: 'decodeMetaAddress',
      claim: 'spending_pk with the hybrid tag 0x06 is rejected',
      input: { metaAddress: toHex(mutated(meta, 0, [0x06])) },
      expect: throwCode('invalid-point'),
    },
    {
      id: 'II-KEY-03',
      category: 'malformed-key',
      call: 'decodeMetaAddress',
      claim: 'spending_pk with x = 0 is not on the curve',
      input: { metaAddress: toHex(mutated(meta, 0, [0x02, ...filled(32, 0)])) },
      expect: throwCode('invalid-point'),
    },
    {
      id: 'II-KEY-04',
      category: 'malformed-key',
      call: 'decodeMetaAddress',
      claim: 'spending_pk with x = p is not on the curve',
      input: { metaAddress: toHex(mutated(meta, 0, fromHex('03' + P))) },
      expect: throwCode('invalid-point'),
    },
    {
      id: 'II-KEY-05',
      category: 'malformed-key',
      call: 'decodeMetaAddress',
      claim: 'viewing_pk_ec with tag 0x00 is rejected',
      input: { metaAddress: toHex(mutated(meta, 33, [0x00])) },
      expect: throwCode('invalid-point'),
    },
    {
      id: 'II-KEY-06',
      category: 'malformed-key',
      call: 'decodeMetaAddress',
      claim: 'viewing_pk_ec with x = 5 is not on the curve',
      input: { metaAddress: toHex(mutated(meta, 33, [0x02, ...filled(31, 0), 5])) },
      expect: throwCode('invalid-point'),
    },
    {
      id: 'II-KEY-07',
      category: 'malformed-key',
      call: 'decodeMetaAddress',
      claim: 'an encapsulation key of all 0xff fails the FIPS 203 check',
      input: {
        metaAddress: toHex((() => {
          const m = meta.slice();
          m.fill(0xff, 66);
          return m;
        })()),
      },
      expect: throwCode('invalid-encapsulation-key'),
    },
    {
      id: 'II-KEY-08',
      category: 'malformed-key',
      call: 'generateKeys',
      claim: 'spending_seed 0 is not a valid scalar',
      input: { seed: toHex(mutated(seed, 0, filled(32, 0))) },
      expect: throwCode('invalid-scalar'),
    },
    {
      id: 'II-KEY-09',
      category: 'malformed-key',
      call: 'generateKeys',
      claim: 'spending_seed equal to n is not a valid scalar',
      input: { seed: toHex(mutated(seed, 0, fromHex(N))) },
      expect: throwCode('invalid-scalar'),
    },
    {
      id: 'II-KEY-10',
      category: 'malformed-key',
      call: 'generateKeys',
      claim: 'spending_seed equal to viewing_ec_seed is rejected',
      input: { seed: toHex(mutated(seed, 32, seed.slice(0, 32))) },
      expect: throwCode('invalid-key'),
    },
    {
      id: 'II-KEY-11',
      category: 'malformed-key',
      call: 'createScanner',
      claim: 'a tracking key whose viewing_ec is 0 is rejected',
      input: { trackingKey: toHex(mutated(keys.trackingKey, 0, filled(32, 0))), spendingPublicKey: toHex(spendingPk) },
      expect: throwCode('invalid-scalar'),
    },
    {
      id: 'II-KEY-12',
      category: 'malformed-key',
      call: 'createScanner',
      claim: 'createScanner rejects a spending public key that is not a compressed point',
      input: { trackingKey: toHex(keys.trackingKey), spendingPublicKey: toHex(mutated(spendingPk, 0, [0x04])) },
      expect: throwCode('invalid-point'),
    },
    {
      id: 'II-KEY-13',
      category: 'malformed-key',
      call: 'scanAnnouncement',
      claim: 'an ephemeral key with the uncompressed tag 0x04 is a skip',
      input: {
        stealthAddress: payment.stealthAddress,
        ephemeralPubKey: toHex(mutated(ephemeral, 0, [0x04])),
        metadata: toHex(Uint8Array.of(payment.viewTag)),
      },
      expect: { outcome: 'skip' },
    },
    {
      id: 'II-KEY-14',
      category: 'malformed-key',
      call: 'scanAnnouncement',
      claim: 'an ephemeral key with x = 0 is a skip',
      input: {
        stealthAddress: payment.stealthAddress,
        ephemeralPubKey: toHex(mutated(ephemeral, 0, [0x02, ...filled(32, 0)])),
        metadata: toHex(Uint8Array.of(payment.viewTag)),
      },
      expect: { outcome: 'skip' },
    },
    {
      id: 'II-KEY-15',
      category: 'malformed-key',
      call: 'computeStealthKey',
      claim: 'computeStealthKey throws on a malformed ephemeralPubKey',
      input: {
        stealthAddress: payment.stealthAddress,
        ephemeralPubKey: toHex(mutated(ephemeral, 0, [0x04])),
        trackingKey: toHex(keys.trackingKey),
        spendingKey: toHex(keys.masterKey),
      },
      expect: throwCode('invalid-key'),
    },
    {
      id: 'II-KEY-16',
      category: 'malformed-key',
      call: 'parseMetaAddressUri',
      claim: 'a URI whose spending key is not a compressed point is rejected',
      input: { uri: 'st:eth:' + toHex(mutated(meta, 0, [0x04])) },
      expect: throwCode('invalid-point'),
    },
    {
      id: 'II-LEN-01',
      category: 'wrong-length',
      call: 'generateKeys',
      claim: 'a 127-byte keygen seed is rejected, never padded',
      input: { seed: toHex(seed.slice(0, 127)) },
      expect: throwCode('invalid-length'),
    },
    {
      id: 'II-LEN-02',
      category: 'wrong-length',
      call: 'generateKeys',
      claim: 'a 96-byte keygen seed is rejected',
      input: { seed: toHex(seed.slice(0, 96)) },
      expect: throwCode('invalid-length'),
    },
    {
      id: 'II-LEN-03',
      category: 'wrong-length',
      call: 'generateKeys',
      claim: 'a 129-byte keygen seed is rejected, never truncated',
      input: { seed: toHex(new Uint8Array([...seed, 0])) },
      expect: throwCode('invalid-length'),
    },
    {
      id: 'II-LEN-04',
      category: 'wrong-length',
      call: 'decodeMetaAddress',
      claim: 'a 1633-byte meta-address is rejected',
      input: { metaAddress: toHex(meta.slice(0, 1633)) },
      expect: throwCode('invalid-meta-address'),
    },
    {
      id: 'II-LEN-05',
      category: 'wrong-length',
      call: 'decodeMetaAddress',
      claim: 'a 1635-byte meta-address is rejected',
      input: { metaAddress: toHex(new Uint8Array([...meta, 0])) },
      expect: throwCode('invalid-meta-address'),
    },
    {
      id: 'II-LEN-06',
      category: 'wrong-length',
      call: 'decodeMetaAddress',
      claim: 'the 66-byte scheme 1 meta-address is rejected, never read as two keys',
      input: { metaAddress: toHex(meta.slice(0, 66)) },
      expect: throwCode('invalid-meta-address'),
    },
    {
      id: 'II-LEN-07',
      category: 'wrong-length',
      call: 'createScanner',
      claim: 'a 95-byte tracking key is rejected',
      input: { trackingKey: toHex(keys.trackingKey.slice(0, 95)), spendingPublicKey: toHex(spendingPk) },
      expect: throwCode('invalid-length'),
    },
    {
      id: 'II-LEN-08',
      category: 'wrong-length',
      call: 'scanAnnouncement',
      claim: 'a 1600-byte ephemeralPubKey is a skip',
      input: {
        stealthAddress: payment.stealthAddress,
        ephemeralPubKey: toHex(ephemeral.slice(0, 1600)),
        metadata: toHex(Uint8Array.of(payment.viewTag)),
      },
      expect: { outcome: 'skip' },
    },
    {
      id: 'II-LEN-09',
      category: 'wrong-length',
      call: 'scanAnnouncement',
      claim: 'a 1602-byte ephemeralPubKey is a skip',
      input: {
        stealthAddress: payment.stealthAddress,
        ephemeralPubKey: toHex(new Uint8Array([...ephemeral, 0])),
        metadata: toHex(Uint8Array.of(payment.viewTag)),
      },
      expect: { outcome: 'skip' },
    },
    {
      id: 'II-LEN-10',
      category: 'wrong-length',
      call: 'encodeAnnounce',
      claim: 'encodeAnnounce refuses a schemeId 3 ephemeralPubKey that is not 1601 bytes',
      input: {
        schemeId: 3,
        stealthAddress: payment.stealthAddress,
        ephemeralPubKey: toHex(ephemeral.slice(0, 1600)),
        metadata: toHex(Uint8Array.of(payment.viewTag)),
      },
      expect: throwCode('invalid-length'),
    },
    {
      id: 'II-LEN-11',
      category: 'wrong-length',
      call: 'viewTag',
      claim: 'viewTag refuses a shared secret that is not 32 bytes',
      input: { sharedSecret: toHex(filled(31, 0x11)) },
      expect: throwCode('invalid-length'),
    },
    {
      id: 'II-LEN-12',
      category: 'wrong-length',
      call: 'deriveKeygenSeed',
      claim: 'a 31-byte master is rejected',
      input: { master: toHex(MASTER.slice(0, 31)), schemeId: 3, schemeName: SCHEME_NAME, index: 0, length: 128 },
      expect: throwCode('invalid-length'),
    },
    {
      id: 'II-LEN-13',
      category: 'wrong-length',
      call: 'deriveKeygenSeed',
      claim: 'HKDF length 0 is rejected',
      input: { master: toHex(MASTER), schemeId: 3, schemeName: SCHEME_NAME, index: 0, length: 0 },
      expect: throwCode('invalid-length'),
    },
    {
      id: 'II-LEN-14',
      category: 'wrong-length',
      call: 'deriveKeygenSeed',
      claim: 'HKDF length 8161 is rejected',
      input: { master: toHex(MASTER), schemeId: 3, schemeName: SCHEME_NAME, index: 0, length: 8161 },
      expect: throwCode('invalid-length'),
    },
    {
      id: 'II-LEN-15',
      category: 'wrong-length',
      call: 'generateStealthAddress',
      claim: 'the sender refuses a truncated meta-address',
      input: { metaAddress: toHex(meta.slice(0, 1633)) },
      expect: throwCode('invalid-meta-address'),
    },
    {
      id: 'II-TAG-01',
      category: 'invalid-view-tag',
      call: 'scanAnnouncement',
      claim: 'empty metadata (no view tag) is a skip',
      input: {
        stealthAddress: payment.stealthAddress,
        ephemeralPubKey: toHex(ephemeral),
        metadata: '0x',
      },
      expect: { outcome: 'skip' },
    },
    {
      id: 'II-TAG-02',
      category: 'invalid-view-tag',
      call: 'scanAnnouncement',
      claim: 'a view tag that does not match is a skip',
      input: {
        stealthAddress: payment.stealthAddress,
        ephemeralPubKey: toHex(ephemeral),
        metadata: toHex(Uint8Array.of(wrongTag)),
      },
      expect: { outcome: 'skip' },
    },
    {
      id: 'II-TAG-03',
      category: 'invalid-view-tag',
      call: 'scanAnnouncement',
      claim: 'the view tag in byte 1 with a wrong byte 0 is a skip',
      input: {
        stealthAddress: payment.stealthAddress,
        ephemeralPubKey: toHex(ephemeral),
        metadata: toHex(Uint8Array.of(wrongTag, payment.viewTag)),
      },
      expect: { outcome: 'skip' },
    },
    {
      id: 'II-TAG-04',
      category: 'invalid-view-tag',
      call: 'encodeAnnounce',
      claim: 'encodeAnnounce refuses empty metadata',
      input: {
        schemeId: 3,
        stealthAddress: payment.stealthAddress,
        ephemeralPubKey: toHex(ephemeral),
        metadata: '0x',
      },
      expect: throwCode('invalid-length'),
    },
    {
      id: 'II-TAG-05',
      category: 'invalid-view-tag',
      call: 'encodeAnnounceFor',
      claim: 'view tag 256 is refused, not wrapped to 0',
      input: { viewTag: 256 },
      expect: throwCode('invalid-length'),
    },
    {
      id: 'II-TAG-06',
      category: 'invalid-view-tag',
      call: 'encodeAnnounceFor',
      claim: 'view tag -1 is refused, not wrapped to 255',
      input: { viewTag: -1 },
      expect: throwCode('invalid-length'),
    },
    {
      id: 'II-TAG-07',
      category: 'invalid-view-tag',
      call: 'encodeAnnounceFor',
      claim: 'a fractional view tag is refused',
      input: { viewTag: 1.5 },
      expect: throwCode('invalid-length'),
    },
    {
      id: 'II-TAG-08',
      category: 'invalid-view-tag',
      call: 'encodeAnnounceFor',
      claim: 'view tag NaN is refused',
      input: { viewTag: { special: 'NaN' } },
      expect: throwCode('invalid-length'),
    },
    {
      id: 'II-TAG-09',
      category: 'invalid-view-tag',
      call: 'nativeTransferMetadata',
      claim: 'native metadata refuses view tag 256',
      input: { tag: 256, amountWei: '0' },
      expect: throwCode('invalid-length'),
    },
    {
      id: 'II-TAG-10',
      category: 'invalid-view-tag',
      call: 'erc20TransferMetadata',
      claim: 'ERC-20 metadata refuses view tag -1',
      input: { tag: -1, token: '0x' + '11'.repeat(20), amount: '0' },
      expect: throwCode('invalid-length'),
    },
    {
      id: 'II-TAG-11',
      category: 'invalid-view-tag',
      call: 'nativeTransferMetadata',
      claim: 'native metadata accepts view tag 0',
      input: { tag: 0, amountWei: '0' },
      expect: { outcome: 'accept' },
    },
    {
      id: 'II-TAG-12',
      category: 'invalid-view-tag',
      call: 'nativeTransferMetadata',
      claim: 'native metadata accepts view tag 255',
      input: { tag: 255, amountWei: '0' },
      expect: { outcome: 'accept' },
    },
    {
      id: 'II-IDX-01',
      category: 'derivation-index',
      call: 'deriveKeygenSeed',
      claim: 'keygen index -1 is rejected',
      input: { master: toHex(MASTER), schemeId: 3, schemeName: SCHEME_NAME, index: -1, length: 128 },
      expect: throwCode('invalid-length'),
    },
    {
      id: 'II-IDX-02',
      category: 'derivation-index',
      call: 'deriveKeygenSeed',
      claim: 'a fractional keygen index is rejected',
      input: { master: toHex(MASTER), schemeId: 3, schemeName: SCHEME_NAME, index: 1.5, length: 128 },
      expect: throwCode('invalid-length'),
    },
    {
      id: 'II-IDX-03',
      category: 'derivation-index',
      call: 'deriveKeygenSeed',
      claim: 'keygen index NaN is rejected',
      input: { master: toHex(MASTER), schemeId: 3, schemeName: SCHEME_NAME, index: { special: 'NaN' }, length: 128 },
      expect: throwCode('invalid-length'),
    },
    {
      id: 'II-IDX-04',
      category: 'derivation-index',
      call: 'deriveKeygenSeed',
      claim: 'keygen index Infinity is rejected',
      input: { master: toHex(MASTER), schemeId: 3, schemeName: SCHEME_NAME, index: { special: 'Infinity' }, length: 128 },
      expect: throwCode('invalid-length'),
    },
    {
      id: 'II-IDX-05',
      category: 'derivation-index',
      call: 'deriveKeygenSeed',
      claim: 'keygen index 2^53 is not a safe integer and is rejected',
      input: { master: toHex(MASTER), schemeId: 3, schemeName: SCHEME_NAME, index: Number.MAX_SAFE_INTEGER + 1, length: 128 },
      expect: throwCode('invalid-length'),
    },
    {
      id: 'II-IDX-06',
      category: 'derivation-index',
      call: 'deriveKeys',
      claim: 'startIndex -1 is rejected',
      input: { master: toHex(MASTER), startIndex: -1 },
      expect: throwCode('invalid-length'),
    },
    {
      id: 'II-IDX-07',
      category: 'derivation-index',
      call: 'deriveKeys',
      claim: 'startIndex NaN is rejected before any keygen attempt',
      input: { master: toHex(MASTER), startIndex: { special: 'NaN' } },
      expect: throwCode('invalid-length'),
    },
    {
      id: 'II-IDX-08',
      category: 'derivation-index',
      call: 'deriveKeys',
      claim: 'startIndex MAX_SAFE_INTEGER leaves no room for 1024 attempts',
      input: { master: toHex(MASTER), startIndex: Number.MAX_SAFE_INTEGER },
      expect: throwCode('invalid-length'),
    },
    {
      id: 'II-IDX-09',
      category: 'derivation-index',
      call: 'deriveKeys',
      claim: 'startIndex 0 is accepted',
      input: { master: toHex(MASTER), startIndex: 0 },
      expect: { outcome: 'accept' },
    },
    {
      id: 'II-IDX-10',
      category: 'derivation-index',
      call: 'erc8499AppSecret',
      claim: 'ERC-8499 account -1 is rejected',
      input: { account: -1 },
      expect: throwCode('invalid-length'),
    },
    {
      id: 'II-IDX-11',
      category: 'derivation-index',
      call: 'erc8499AppSecret',
      claim: 'ERC-8499 account 2^32 is rejected',
      input: { account: 2 ** 32 },
      expect: throwCode('invalid-length'),
    },
    {
      id: 'II-IDX-12',
      category: 'derivation-index',
      call: 'erc8499AppSecret',
      claim: 'ERC-8499 account 1.5 is rejected',
      input: { account: 1.5 },
      expect: throwCode('invalid-length'),
    },
    {
      id: 'II-SUITE-01',
      category: 'invalid-suite-id',
      call: 'defineSuite',
      claim: 'schemeId -1 is not a hybrid suite id',
      input: { schemeId: -1 },
      expect: throwCode('invalid-suite'),
    },
    {
      id: 'II-SUITE-02',
      category: 'invalid-suite-id',
      call: 'defineSuite',
      claim: 'schemeId 1 is the classical ERC-5564 scheme, not a hybrid suite',
      input: { schemeId: 1 },
      expect: throwCode('invalid-suite'),
    },
    {
      id: 'II-SUITE-03',
      category: 'invalid-suite-id',
      call: 'defineSuite',
      claim: 'schemeId 2 is not a hybrid KEM scheme',
      input: { schemeId: 2 },
      expect: throwCode('invalid-suite'),
    },
    {
      id: 'II-SUITE-04',
      category: 'invalid-suite-id',
      call: 'defineSuite',
      claim: 'a fractional schemeId is rejected',
      input: { schemeId: 1.5 },
      expect: throwCode('invalid-suite'),
    },
    {
      id: 'II-SUITE-05',
      category: 'invalid-suite-id',
      call: 'defineSuite',
      claim: 'schemeId NaN is rejected',
      input: { schemeId: { special: 'NaN' } },
      expect: throwCode('invalid-suite'),
    },
    {
      id: 'II-SUITE-06',
      category: 'invalid-suite-id',
      call: 'encodeAnnounce',
      claim: 'encodeAnnounce refuses schemeId -1',
      input: {
        schemeId: -1,
        stealthAddress: payment.stealthAddress,
        ephemeralPubKey: toHex(ephemeral),
        metadata: toHex(Uint8Array.of(payment.viewTag)),
      },
      expect: throwCode('invalid-suite'),
    },
    {
      id: 'II-SUITE-07',
      category: 'invalid-suite-id',
      call: 'encodeAnnounce',
      claim: 'encodeAnnounce refuses a fractional schemeId',
      input: {
        schemeId: 1.5,
        stealthAddress: payment.stealthAddress,
        ephemeralPubKey: toHex(ephemeral),
        metadata: toHex(Uint8Array.of(payment.viewTag)),
      },
      expect: throwCode('invalid-suite'),
    },
    {
      id: 'II-SUITE-08',
      category: 'invalid-suite-id',
      call: 'encodeRegisterKeys',
      claim: 'encodeRegisterKeys refuses schemeId -1',
      input: { metaAddress: toHex(meta), schemeId: -1 },
      expect: throwCode('invalid-suite'),
    },
    {
      id: 'II-SUITE-09',
      category: 'invalid-suite-id',
      call: 'encodeStealthMetaAddressOf',
      claim: 'encodeStealthMetaAddressOf refuses schemeId 1.5',
      input: { registrant: '0x' + '11'.repeat(20), schemeId: 1.5 },
      expect: throwCode('invalid-suite'),
    },
    {
      id: 'II-SUITE-10',
      category: 'invalid-suite-id',
      call: 'encodeAnnounceFor',
      claim: 'encodeAnnounceFor refuses a schemeId other than the one the address was generated under',
      input: { schemeId: 1 },
      expect: throwCode('invalid-suite'),
    },
    {
      id: 'II-SUITE-11',
      category: 'invalid-suite-id',
      call: 'discoveryPrivacy',
      claim: 'schemeId 2 has no privacy description',
      input: { schemeId: 2 },
      expect: throwCode('invalid-suite'),
    },
    {
      id: 'II-SUITE-12',
      category: 'invalid-suite-id',
      call: 'discoveryPrivacy',
      claim: 'schemeId 99 has no privacy description',
      input: { schemeId: 99 },
      expect: throwCode('invalid-suite'),
    },
    {
      id: 'II-SUITE-13',
      category: 'invalid-suite-id',
      call: 'suiteFor',
      claim: 'suiteFor returns undefined for an unregistered schemeId',
      input: { schemeId: 99 },
      expect: { outcome: 'undefined' },
    },
    {
      id: 'II-SUITE-14',
      category: 'invalid-suite-id',
      call: 'scanAnnouncement',
      claim: 'an announcement under schemeId 1 is a skip for a scheme 3 scanner',
      input: {
        schemeId: 1,
        stealthAddress: payment.stealthAddress,
        ephemeralPubKey: toHex(ephemeral),
        metadata: toHex(Uint8Array.of(payment.viewTag)),
      },
      expect: { outcome: 'skip' },
    },
    {
      id: 'II-SUITE-15',
      category: 'invalid-suite-id',
      call: 'scanAnnouncement',
      claim: 'an announcement whose schemeId is NaN is a skip',
      input: {
        schemeId: { special: 'NaN' },
        stealthAddress: payment.stealthAddress,
        ephemeralPubKey: toHex(ephemeral),
        metadata: toHex(Uint8Array.of(payment.viewTag)),
      },
      expect: { outcome: 'skip' },
    },
    {
      id: 'II-SUITE-16',
      category: 'invalid-suite-id',
      call: 'deriveKeygenSeed',
      claim: 'deriveKeygenSeed refuses schemeId -1',
      input: { master: toHex(MASTER), schemeId: -1, schemeName: SCHEME_NAME, index: 0, length: 128 },
      expect: throwCode('invalid-suite'),
    },
    {
      id: 'II-SUITE-17',
      category: 'invalid-suite-id',
      call: 'deriveKeygenSeed',
      claim: 'deriveKeygenSeed refuses a fractional schemeId',
      input: { master: toHex(MASTER), schemeId: 1.5, schemeName: SCHEME_NAME, index: 0, length: 128 },
      expect: throwCode('invalid-suite'),
    },
    {
      id: 'II-OK-01',
      category: 'malformed-key',
      call: 'decodeMetaAddress',
      claim: 'the valid 1634-byte meta-address is accepted',
      input: { metaAddress: toHex(meta) },
      expect: { outcome: 'accept' },
    },
    {
      id: 'II-OK-02',
      category: 'invalid-view-tag',
      call: 'scanAnnouncement',
      claim: 'the matching view tag is found',
      input: {
        stealthAddress: payment.stealthAddress,
        ephemeralPubKey: toHex(ephemeral),
        metadata: toHex(Uint8Array.of(payment.viewTag)),
      },
      expect: { outcome: 'accept' },
    },
  ];

  return {
    version: 1,
    scheme: 'ERC-8441 scheme 3 (schemeId 3, ML-KEM-1024 + secp256k1)',
    generatedBy: 'erc8441-ts conformance/invalid-input.ts',
    encoding:
      'byte strings are 0x-prefixed lowercase hex; stealthAddress is EIP-55 checksummed; viewTag is an integer 0..255; NaN and Infinity are { "special": "NaN" } and { "special": "Infinity" }',
    slip0028:
      'SLIP-0028 is not implemented in this package. Derivation-index cases cover ERC-8441 keygen indices and ERC-8499 account numbers.',
    base: {
      seed: toHex(seed),
      metaAddress: toHex(meta),
      trackingKey: toHex(keys.trackingKey),
      spendingKey: toHex(keys.masterKey),
      spendingPublicKey: toHex(spendingPk),
      viewingPublicKey: toHex(meta.slice(33, 66)),
      esk: KA_A0.esk,
      m: KA_A0.m,
      stealthAddress: payment.stealthAddress,
      ephemeralPubKey: toHex(payment.ephemeralPubKey),
      viewTag: payment.viewTag,
      master: toHex(MASTER),
      schemeName: SCHEME_NAME,
    },
    vectors,
  };
}

export const serializeInvalidInput = (file: InvalidInputFile): string => JSON.stringify(file, null, 1) + '\n';

export function readInvalidInput(): InvalidInputFile {
  return JSON.parse(readFileSync(INVALID_INPUT_PATH, 'utf8')) as InvalidInputFile;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const { writeFileSync } = await import('node:fs');
  const text = serializeInvalidInput(buildInvalidInput());
  writeFileSync(INVALID_INPUT_PATH, text);
  console.log('wrote tests/vectors/invalid-input.json');
}
