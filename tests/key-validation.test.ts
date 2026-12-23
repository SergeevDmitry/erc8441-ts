import { describe, expect, it } from 'vitest';

import { generateKeys } from '../src/keys.ts';
import { decodeMetaAddress } from '../src/meta.ts';
import { generateStealthAddress } from '../src/sender.ts';
import { createScanner, scanAnnouncement } from '../src/scanner.ts';
import { encodeRegisterKeys, decodeStealthMetaAddressResult } from '../src/contracts.ts';
import { checkStealthAddress, computeStealthKey } from '../src/methods.ts';
import { b, section2 } from './vectors.ts';

/**
 * Key validation checklist, in the spirit of the validKey check in src-company/multisig PR 38
 * (PQExecutor v2): every public entry point that takes a meta-address, a key or an announcement
 * checks lengths, that each secp256k1 key is a compressed point on the curve, and that the ML-KEM
 * encapsulation key has the right size and passes the FIPS 203 check.
 *
 * These tests pin behaviour that is already implemented. They change no code and no derivation.
 */

const keys = generateKeys(b(section2.vectors['V3-01'].given.seeds['128']));
const meta = keys.metaAddress;
const SPENDING = 0;
const VIEWING = 33;
const EK = 66;
const P = 'fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f';

function mutated(at: number, bytes: Uint8Array | number[]): Uint8Array {
  const m = meta.slice();
  m.set(bytes, at);
  return m;
}

function codeOf(fn: () => unknown): string {
  try {
    fn();
    return 'accepted';
  } catch (error) {
    return (error as { code?: string }).code ?? 'threw';
  }
}

const badMeta: Record<string, Uint8Array> = {
  'spending key with the uncompressed tag 0x04': mutated(SPENDING, [0x04]),
  'spending key with the hybrid tag 0x06': mutated(SPENDING, [0x06]),
  'spending key with x = 0, not on the curve': mutated(SPENDING, [0x02, ...new Uint8Array(32)]),
  'spending key with x = p': mutated(SPENDING, [0x03, ...b(P)]),
  'viewing key with the tag 0x00': mutated(VIEWING, [0x00]),
  'viewing key with the uncompressed tag 0x04': mutated(VIEWING, [0x04]),
  'viewing key with x = 5, not on the curve': mutated(VIEWING, [0x02, ...new Uint8Array(31), 5]),
  'encapsulation key of all 0xff, fails the FIPS 203 check': (() => {
    const m = meta.slice();
    m.fill(0xff, EK);
    return m;
  })(),
};

describe('key validation: meta-address entry points reject bad keys', () => {
  it('the valid meta-address is 1634 bytes and passes every entry point', () => {
    expect(meta.length).toBe(1634);
    expect(codeOf(() => decodeMetaAddress(meta))).toBe('accepted');
    expect(codeOf(() => generateStealthAddress(meta))).toBe('accepted');
    expect(codeOf(() => encodeRegisterKeys(meta))).toBe('accepted');
  });

  for (const [name, bad] of Object.entries(badMeta)) {
    const expected = name.startsWith('encapsulation') ? 'invalid-encapsulation-key' : 'invalid-point';

    it(name + ': decode, send and registerKeys all reject it', () => {
      expect(codeOf(() => decodeMetaAddress(bad))).toBe(expected);
      expect(codeOf(() => generateStealthAddress(bad))).toBe(expected);
      expect(codeOf(() => encodeRegisterKeys(bad))).toBe(expected);
    });
  }

  it('lengths 1633, 1635 and the 66-byte scheme 1 form are rejected', () => {
    for (const length of [0, 66, 1633, 1635]) {
      const m = new Uint8Array(length);
      m.set(meta.slice(0, Math.min(length, meta.length)));
      expect(codeOf(() => decodeMetaAddress(m))).toBe('invalid-meta-address');
      expect(codeOf(() => generateStealthAddress(m))).toBe('invalid-meta-address');
    }
  });

  it('an encapsulation key one byte short makes the meta-address the wrong length', () => {
    expect(codeOf(() => decodeMetaAddress(meta.slice(0, EK + 1183)))).toBe('invalid-meta-address');
  });

  it('a registry read that returns a bad key is rejected, an empty entry is null', () => {
    const bad = badMeta['spending key with x = 0, not on the curve']!;
    const word = (n: number) => n.toString(16).padStart(64, '0');
    const encodeReturn = (data: Uint8Array) =>
      '0x' + word(32) + word(data.length) + Buffer.from(data).toString('hex').padEnd(Math.ceil(data.length / 32) * 64, '0');

    expect(decodeStealthMetaAddressResult(encodeReturn(new Uint8Array()))).toBeNull();
    expect(decodeStealthMetaAddressResult(encodeReturn(meta))?.encapsulationKey.length).toBe(1568);
    expect(codeOf(() => decodeStealthMetaAddressResult(encodeReturn(bad)))).toBe('invalid-point');
  });
});

describe('key validation: scanner and spend paths', () => {
  const scanner = createScanner(keys.trackingKey, meta.slice(SPENDING, VIEWING));
  const payment = generateStealthAddress(meta);

  it('createScanner rejects a spending public key that is not a compressed point', () => {
    expect(codeOf(() => createScanner(keys.trackingKey, mutated(SPENDING, [0x04]).slice(SPENDING, VIEWING)))).toBe('invalid-point');
    expect(codeOf(() => createScanner(keys.trackingKey.slice(0, 95), meta.slice(SPENDING, VIEWING)))).toBe('invalid-length');
  });

  const badEphemeral: Record<string, Uint8Array> = {
    'epk with the uncompressed tag 0x04': (() => {
      const e = payment.ephemeralPubKey.slice();
      e[0] = 0x04;
      return e;
    })(),
    'epk with x = 0, not on the curve': (() => {
      const e = payment.ephemeralPubKey.slice();
      e[0] = 0x02;
      e.fill(0, 1, 33);
      return e;
    })(),
    'one byte short': payment.ephemeralPubKey.slice(0, 1600),
    'one byte long': new Uint8Array([...payment.ephemeralPubKey, 0]),
    'empty': new Uint8Array(),
  };

  it('the valid announcement is found', () => {
    const match = scanAnnouncement(scanner, {
      stealthAddress: payment.stealthAddress,
      ephemeralPubKey: payment.ephemeralPubKey,
      metadata: Uint8Array.of(payment.viewTag),
    });
    expect(match?.stealthAddress).toBe(payment.stealthAddress);
  });

  for (const [name, epk] of Object.entries(badEphemeral)) {
    it(name + ': scanning skips it and checkStealthAddress returns false', () => {
      const announcement = { stealthAddress: payment.stealthAddress, ephemeralPubKey: epk, metadata: Uint8Array.of(payment.viewTag) };
      expect(scanAnnouncement(scanner, announcement)).toBeNull();
      expect(checkStealthAddress(payment.stealthAddress, epk, keys.trackingKey, meta.slice(SPENDING, VIEWING))).toBe(false);
      expect(codeOf(() => computeStealthKey(payment.stealthAddress, epk, keys.trackingKey, keys.masterKey))).toBe('invalid-key');
    });
  }
});
