/**
 * Known-answer vectors for ERC-8441 scheme 3 (issue #15): tests/vectors/scheme3-known-answers.json.
 * Every vector is replayed through this package, the one-time key is checked to control the address
 * with plain secp256k1 + keccak, the file is checked to regenerate byte for byte, and changing any
 * expected value must make the check fail.
 */
import { readFileSync } from 'node:fs';

import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { describe, expect, it } from 'vitest';

import { buildKnownAnswers, KNOWN_ANSWERS_PATH, serializeKnownAnswers, type KnownAnswer, type KnownAnswerFile } from '../conformance/known-answers.ts';
import generated from '../conformance/generated.json' with { type: 'json' };
import { fromHex, toHex } from '../src/bytes.ts';
import { computeStealthKey, createScanner, generateKeys, generateStealthAddress, scanAnnouncement } from '../src/index.ts';

const raw = readFileSync(KNOWN_ANSWERS_PATH, 'utf8');
const file = JSON.parse(raw) as KnownAnswerFile;

const addressOfKey = (sk: string): string => `0x${toHex(keccak_256(secp256k1.getPublicKey(fromHex(sk), false).slice(1))).slice(2 + 24)}`;

/** Every mismatch between a vector and this package. Empty means the vector holds. */
function check(v: KnownAnswer): string[] {
  const bad: string[] = [];

  try {
    const keys = generateKeys(fromHex(v.seed));
    if (toHex(keys.metaAddress) !== v.metaAddress) bad.push('metaAddress');
    if (toHex(keys.trackingKey) !== v.trackingKey) bad.push('trackingKey');
    if (toHex(keys.masterKey) !== v.spendingKey) bad.push('spendingKey');

    const g = generateStealthAddress(fromHex(v.metaAddress), { ephemeralSecretKey: fromHex(v.esk), encapsulationRandomness: fromHex(v.m) });
    if (g.stealthAddress !== v.stealthAddress) bad.push('stealthAddress');
    if (toHex(g.ephemeralPubKey) !== v.ephemeralPubKey) bad.push('ephemeralPubKey');
    if (g.viewTag !== v.viewTag) bad.push('viewTag');

    const spendingPublicKey = secp256k1.getPublicKey(fromHex(v.spendingKey), true);
    const match = scanAnnouncement(createScanner(fromHex(v.trackingKey), spendingPublicKey), {
      stealthAddress: v.stealthAddress,
      ephemeralPubKey: fromHex(v.ephemeralPubKey),
      metadata: Uint8Array.of(v.viewTag),
    });
    if (match === null) bad.push('scan');

    const sk = toHex(computeStealthKey(v.stealthAddress, fromHex(v.ephemeralPubKey), fromHex(v.trackingKey), fromHex(v.spendingKey)));
    if (sk !== v.stealthKey) bad.push('stealthKey');
    if (addressOfKey(v.stealthKey) !== v.stealthAddress.toLowerCase()) bad.push('stealthKey does not control stealthAddress');
  } catch (e) {
    bad.push(`threw: ${(e as Error).message}`);
  }

  return bad;
}

describe('scheme 3 known-answer vectors', () => {
  it('has at least 10 vectors with unique ids and every field', () => {
    expect(file.version).toBe(1);
    expect(file.vectors.length).toBeGreaterThanOrEqual(10);
    expect(new Set(file.vectors.map((v) => v.id)).size).toBe(file.vectors.length);
    for (const v of file.vectors) {
      expect(fromHex(v.seed)).toHaveLength(128);
      expect(fromHex(v.metaAddress)).toHaveLength(1634);
      expect(fromHex(v.trackingKey)).toHaveLength(96);
      expect(fromHex(v.esk)).toHaveLength(32);
      expect(fromHex(v.m)).toHaveLength(32);
      expect(fromHex(v.ephemeralPubKey)).toHaveLength(1601);
      expect(fromHex(v.stealthKey)).toHaveLength(32);
      expect(Number.isInteger(v.viewTag) && v.viewTag >= 0 && v.viewTag <= 255).toBe(true);
    }
  });

  it.each(file.vectors.map((v) => [v.id, v] as const))('%s holds against this package', (_id, v) => {
    expect(check(v)).toEqual([]);
  });

  it('regenerates byte for byte', () => {
    expect(serializeKnownAnswers(buildKnownAnswers())).toBe(raw);
  });

  it('agrees with conformance/generated.json for recipients A and B', () => {
    const a = file.vectors.filter((v) => v.recipient === 'A');
    const b = file.vectors.filter((v) => v.recipient === 'B');

    expect(a).toHaveLength(generated.paymentsA.length);
    for (const [i, p] of generated.paymentsA.entries()) {
      expect({ ...a[i], id: undefined, recipient: undefined }).toEqual({ ...generated.recipients.A, ...p, id: undefined, recipient: undefined });
    }
    expect(b[0]).toMatchObject({ seed: generated.recipients.B.seed, metaAddress: generated.recipients.B.metaAddress, ...generated.paymentB });
  });

  // Flip one nibble (or one view tag bit) of every expected value in turn: the check must catch it.
  it('fails when any expected value is changed', () => {
    const flip = (h: string): string => `${h.slice(0, -1)}${h.endsWith('0') ? '1' : '0'}`;
    const fields = ['metaAddress', 'trackingKey', 'spendingKey', 'stealthAddress', 'ephemeralPubKey', 'stealthKey'] as const;

    for (const v of file.vectors) {
      for (const f of fields) {
        expect(check({ ...v, [f]: flip(v[f]) }), `${v.id}.${f}`).not.toEqual([]);
      }
      expect(check({ ...v, viewTag: v.viewTag ^ 1 }), `${v.id}.viewTag`).not.toEqual([]);
    }
  });
});
