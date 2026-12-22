/**
 * Negative vectors in tests/vectors/invalid-input.json: malformed keys, wrong lengths, invalid
 * view tags, out-of-range derivation indices and invalid suite IDs. The file regenerates byte for
 * byte, and changing an expected code must fail the replay.
 */
import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';

import {
  buildInvalidInput,
  INVALID_INPUT_PATH,
  serializeInvalidInput,
  type InvalidCase,
  type InvalidInputFile,
} from '../conformance/invalid-input.ts';
import { fromHex } from '../src/bytes.ts';
import {
  computeStealthKey,
  createScanner,
  decodeMetaAddress,
  defineSuite,
  deriveKeygenSeed,
  deriveKeys,
  discoveryPrivacy,
  encodeAnnounce,
  encodeAnnounceFor,
  encodeRegisterKeys,
  encodeStealthMetaAddressOf,
  erc20TransferMetadata,
  erc8499AppSecret,
  generateKeys,
  generateStealthAddress,
  ML_KEM_768,
  nativeTransferMetadata,
  parseMetaAddressUri,
  scanAnnouncement,
  suiteFor,
  viewTag,
} from '../src/index.ts';
import { StealthError } from '../src/errors.ts';

const raw = readFileSync(INVALID_INPUT_PATH, 'utf8');
const file = JSON.parse(raw) as InvalidInputFile;
const CATEGORIES = ['malformed-key', 'wrong-length', 'invalid-view-tag', 'derivation-index', 'invalid-suite-id'] as const;

function specialNumber(value: unknown): number {
  if (typeof value === 'number') {
    return value;
  }

  if (value !== null && typeof value === 'object' && 'special' in value) {
    const special = (value as { special: string }).special;

    if (special === 'NaN') return Number.NaN;
    if (special === 'Infinity') return Number.POSITIVE_INFINITY;
    if (special === '-Infinity') return Number.NEGATIVE_INFINITY;
  }

  throw new Error('expected a number or a special number');
}

function hex(value: unknown): Uint8Array {
  if (typeof value !== 'string') {
    throw new Error('expected hex');
  }

  return fromHex(value);
}

function outcomeOf(fn: () => unknown): { outcome: string; code?: string } {
  try {
    const value = fn();

    if (value === null) return { outcome: 'skip' };
    if (value === false) return { outcome: 'false' };
    if (value === undefined) return { outcome: 'undefined' };

    return { outcome: 'accept' };
  } catch (error) {
    if (error instanceof StealthError) {
      return { outcome: 'throw', code: error.code };
    }

    return { outcome: 'throw', code: (error as { name?: string }).name ?? 'Error' };
  }
}

function replay(c: InvalidCase, base: InvalidInputFile['base']): { outcome: string; code?: string } {
  const input = c.input;
  const scanner = createScanner(fromHex(base.trackingKey), fromHex(base.spendingPublicKey));
  const generated = {
    stealthAddress: base.stealthAddress as `0x${string}`,
    ephemeralPubKey: fromHex(base.ephemeralPubKey),
    viewTag: typeof input.viewTag === 'number' || (input.viewTag !== undefined && typeof input.viewTag === 'object')
      ? specialNumber(input.viewTag)
      : base.viewTag,
    schemeId: 3,
  };

  switch (c.call) {
    case 'decodeMetaAddress':
      return outcomeOf(() => decodeMetaAddress(hex(input.metaAddress)));
    case 'generateKeys':
      return outcomeOf(() => generateKeys(hex(input.seed)));
    case 'createScanner':
      return outcomeOf(() => createScanner(hex(input.trackingKey), hex(input.spendingPublicKey)));
    case 'scanAnnouncement':
      return outcomeOf(() =>
        scanAnnouncement(scanner, {
          schemeId: input.schemeId === undefined ? undefined : specialNumber(input.schemeId),
          stealthAddress: String(input.stealthAddress),
          ephemeralPubKey: hex(input.ephemeralPubKey),
          metadata: hex(input.metadata),
        }),
      );
    case 'computeStealthKey':
      return outcomeOf(() =>
        computeStealthKey(String(input.stealthAddress), hex(input.ephemeralPubKey), hex(input.trackingKey), hex(input.spendingKey)),
      );
    case 'parseMetaAddressUri':
      return outcomeOf(() => parseMetaAddressUri(String(input.uri)));
    case 'encodeAnnounce':
      return outcomeOf(() =>
        encodeAnnounce({
          schemeId: specialNumber(input.schemeId),
          stealthAddress: String(input.stealthAddress),
          ephemeralPubKey: hex(input.ephemeralPubKey),
          metadata: hex(input.metadata),
        }),
      );
    case 'encodeAnnounceFor':
      return outcomeOf(() => encodeAnnounceFor(generated, new Uint8Array(), input.schemeId === undefined ? 3 : specialNumber(input.schemeId)));
    case 'viewTag':
      return outcomeOf(() => viewTag(hex(input.sharedSecret)));
    case 'deriveKeygenSeed':
      return outcomeOf(() =>
        deriveKeygenSeed(hex(input.master), specialNumber(input.schemeId), String(input.schemeName), specialNumber(input.index), Number(input.length)),
      );
    case 'deriveKeys':
      return outcomeOf(() => deriveKeys(hex(input.master), specialNumber(input.startIndex)));
    case 'generateStealthAddress':
      return outcomeOf(() => generateStealthAddress(hex(input.metaAddress)));
    case 'nativeTransferMetadata':
      return outcomeOf(() => nativeTransferMetadata(specialNumber(input.tag), BigInt(String(input.amountWei))));
    case 'erc20TransferMetadata':
      return outcomeOf(() => erc20TransferMetadata(specialNumber(input.tag), String(input.token), BigInt(String(input.amount))));
    case 'erc8499AppSecret':
      return outcomeOf(() => erc8499AppSecret(filledSubRoot(), 'erc8441-invalid-input', specialNumber(input.account)));
    case 'defineSuite':
      return outcomeOf(() =>
        defineSuite({
          schemeId: specialNumber(input.schemeId),
          name: 'invalid-input',
          kem: ML_KEM_768,
          combinerDomain: 'invalid-input/v1',
        }),
      );
    case 'encodeRegisterKeys':
      return outcomeOf(() => encodeRegisterKeys(hex(input.metaAddress), specialNumber(input.schemeId)));
    case 'encodeStealthMetaAddressOf':
      return outcomeOf(() => encodeStealthMetaAddressOf(String(input.registrant), specialNumber(input.schemeId)));
    case 'discoveryPrivacy':
      return outcomeOf(() => discoveryPrivacy(specialNumber(input.schemeId)));
    case 'suiteFor':
      return outcomeOf(() => suiteFor(specialNumber(input.schemeId)));
    default:
      throw new Error('unknown call ' + c.call);
  }
}

function filledSubRoot(): Uint8Array {
  return new Uint8Array(64).fill(0x11);
}

describe('invalid-input vectors', () => {
  it('the file regenerates byte for byte from KA-A0 and V3-09', () => {
    expect(serializeInvalidInput(buildInvalidInput())).toBe(raw);
  });

  it('covers every requested category and keeps SLIP-0028 out of scope', () => {
    for (const category of CATEGORIES) {
      expect(file.vectors.some((v) => v.category === category)).toBe(true);
    }

    expect(file.slip0028).toMatch(/SLIP-0028 is not implemented/);
    expect(file.base.metaAddress).toHaveLength(2 + 1634 * 2);
    expect(file.vectors.length).toBeGreaterThanOrEqual(60);
  });

  it('the valid meta-address and matching view tag still succeed', () => {
    const okMeta = file.vectors.find((v) => v.id === 'II-OK-01')!;
    const okScan = file.vectors.find((v) => v.id === 'II-OK-02')!;

    expect(replay(okMeta, file.base)).toEqual({ outcome: 'accept' });
    expect(replay(okScan, file.base)).toEqual({ outcome: 'accept' });
  });

  for (const vector of file.vectors) {
    it(`${vector.id}: ${vector.claim}`, () => {
      expect(replay(vector, file.base)).toEqual(vector.expect);
    });
  }

  it('changing an expected code makes the replay fail', () => {
    const first = file.vectors.find((v) => v.expect.outcome === 'throw')!;
    const tampered = { ...first, expect: { outcome: 'throw' as const, code: 'invalid-hex' } };

    expect(replay(tampered, file.base)).not.toEqual(tampered.expect);
  });
});
