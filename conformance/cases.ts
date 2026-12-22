/**
 * The ERC-8441 scheme 3 conformance cases. Two sources:
 * - `tests/vectors/section-2.json`: the official ERC-8441 Section 2 vectors (ethereum/ERCs, CC0), used
 *   wherever they can be driven through the four adapter methods.
 * - `conformance/generated.json`: frozen end-to-end payments (fixed randomness) to the V3-09 recipient,
 *   cross-checked against the official V3-09 keys.
 */
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';

import section2 from '../tests/vectors/section-2.json' with { type: 'json' };
import generated from './generated.json' with { type: 'json' };
import type { Announcement, Erc8441Adapter, Hex } from './adapter.ts';

export type Case = {
  id: string;
  /** Where the rule comes from: an official vector id, or the ERC section. */
  ref: string;
  title: string;
  run(adapter: Erc8441Adapter): Promise<void>;
};

export class CaseFailure extends Error {}

const V = section2.vectors as Record<string, { claim: string; given: Record<string, unknown>; expect: Record<string, unknown> }>;
const hx = (s: unknown): Hex => {
  const v = String(s).toLowerCase();

  return (v.startsWith('0x') ? v : `0x${v}`) as Hex;
};
const same = (a: unknown, b: unknown): boolean => hx(a) === hx(b);
const fail = (msg: string): never => {
  throw new CaseFailure(msg);
};
const short = (h: string): string => (h.length > 26 ? `${h.slice(0, 14)}...${h.slice(-8)} (${(h.length - 2) / 2} B)` : h);

async function mustThrow(what: string, fn: () => unknown): Promise<void> {
  let threw = false;

  try {
    await fn();
  } catch {
    threw = true;
  }

  if (!threw) fail(`${what}: expected an error, got a result`);
}

async function mustAccept<T>(what: string, fn: () => T | Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (e) {
    return fail(`${what}: expected a result, got an error (${(e as Error).message})`);
  }
}

async function mustSkip(adapter: Erc8441Adapter, what: string, keys: { trackingKey: Hex; spendingPublicKey: Hex }, a: Announcement): Promise<void> {
  let r: boolean;

  try {
    r = await adapter.scan(keys, a);
  } catch (e) {
    return fail(`${what}: a skip must not throw (${(e as Error).message})`);
  }

  if (r !== false) fail(`${what}: expected a skip, got a match`);
}

const addressOfKey = (sk: Hex): string => {
  const pub = secp256k1.getPublicKey(hexToBytes(sk.slice(2)), false);

  return `0x${bytesToHex(keccak_256(pub.slice(1)).slice(12))}`;
};
const pubOf = (sk: Hex): Hex => `0x${bytesToHex(secp256k1.getPublicKey(hexToBytes(sk.slice(2)), true))}`;

const A = generated.recipients.A as { seed: Hex; metaAddress: Hex; trackingKey: Hex; spendingKey: Hex };
const B = generated.recipients.B as typeof A;
const keysA = { trackingKey: A.trackingKey, spendingPublicKey: pubOf(A.spendingKey) };
const P = generated.paymentsA as { esk: Hex; m: Hex; stealthAddress: Hex; ephemeralPubKey: Hex; viewTag: number; stealthKey: Hex }[];
const tagHex = (t: number): Hex => `0x${t.toString(16).padStart(2, '0')}`;
const announcementOf = (p: (typeof P)[number], metadata: Hex = tagHex(p.viewTag)): Announcement => ({ stealthAddress: p.stealthAddress, ephemeralPubKey: p.ephemeralPubKey, metadata });

const v309 = V['V3-09']!;

export const CASES: Case[] = [
  // ---------------------------------------------------------------- keygen
  {
    id: 'K01', ref: 'V3-09', title: 'keygen is deterministic and matches the official meta-address, tracking key and spending key',
    async run(ad) {
      const k = await mustAccept('keygen(V3-09 seed)', () => ad.keygen(hx(v309.given.keygen_seed)));
      if (!same(k.metaAddress, v309.expect.meta_address)) fail(`metaAddress differs: ${short(k.metaAddress)}`);
      if (!same(k.trackingKey, v309.expect.tracking)) fail(`trackingKey differs: ${short(k.trackingKey)}`);
      if (!same(k.spendingKey, v309.expect.master)) fail(`spendingKey differs: ${short(k.spendingKey)}`);
      const again = await ad.keygen(hx(v309.given.keygen_seed));
      if (!same(again.metaAddress, k.metaAddress)) fail('keygen is not deterministic');
    },
  },
  {
    id: 'K02', ref: 'V3-01', title: 'the keygen seed is exactly 128 bytes: 96 and 127 byte seeds are errors',
    async run(ad) {
      const seeds = V['V3-01']!.given.seeds as Record<string, string>;
      await mustAccept('128 B seed', () => ad.keygen(hx(seeds['128'])));
      await mustThrow('96 B seed', () => ad.keygen(hx(seeds['96'])));
      await mustThrow('127 B seed', () => ad.keygen(hx(seeds['127'])));
    },
  },
  {
    id: 'K03', ref: 'V3-02', title: 'keygen rejects a seed whose spending_seed equals viewing_ec_seed, d or z',
    async run(ad) {
      const g = V['V3-02']!.given as { spending_seed: string; delegated_objects_by_component: Record<string, string> };
      for (const [part, rest] of Object.entries(g.delegated_objects_by_component)) {
        await mustThrow(`spending_seed equal to ${part}`, () => ad.keygen(hx(g.spending_seed + rest)));
      }
    },
  },
  {
    id: 'K04', ref: 'V3-02a', title: 'a seed with no equal component is accepted',
    async run(ad) {
      const g = V['V3-02a']!.given as { spending_seed: string; delegated: string };
      await mustAccept('distinct components', () => ad.keygen(hx(g.spending_seed + g.delegated)));
    },
  },
  {
    id: 'K05', ref: 'V3-10', title: 'spending_seed and viewing_ec_seed must be valid secp256k1 scalars (0 and n rejected, n - 1 accepted)',
    async run(ad) {
      const s = V['V3-10']!.given.seeds as Record<string, string>;
      await mustThrow('spending_seed = 0', () => ad.keygen(hx(s.spending_seed_0)));
      await mustThrow('spending_seed = n', () => ad.keygen(hx(s.spending_seed_n)));
      await mustAccept('spending_seed = n - 1', () => ad.keygen(hx(s.spending_seed_n_minus_1)));
      await mustThrow('viewing_ec_seed = 0', () => ad.keygen(hx(s.viewing_ec_seed_0)));
    },
  },
  // ---------------------------------------------------------------- meta-address validation (sender side)
  {
    id: 'M01', ref: 'V3-11', title: 'a meta-address of 1633 or 1635 bytes is an error; 1634 is accepted',
    async run(ad) {
      const m = V['V3-11']!.given.meta_addresses as Record<string, string>;
      const r = { esk: P[0]!.esk, m: P[0]!.m };
      await mustThrow('1633 B meta-address', () => ad.send(hx(m['1633']), r));
      await mustAccept('1634 B meta-address', () => ad.send(hx(m['1634']), r));
      await mustThrow('1635 B meta-address', () => ad.send(hx(m['1635']), r));
    },
  },
  {
    id: 'M02', ref: 'V3-03', title: 'a viewing_pk_ec with tag 0x05 is an error at decode',
    async run(ad) {
      await mustThrow('tag 0x05', () => ad.send(hx(V['V3-03']!.given.meta_address), { esk: P[0]!.esk, m: P[0]!.m }));
    },
  },
  {
    id: 'M03', ref: 'V3-12', title: 'a 33-byte viewing_pk_ec that is not on the curve is an error; the valid one is accepted',
    async run(ad) {
      const g = V['V3-12']!.given;
      const r = { esk: P[0]!.esk, m: P[0]!.m };
      await mustThrow('x = 5 (not a point)', () => ad.send(hx(g.meta_address_nonpoint), r));
      await mustAccept('valid point', () => ad.send(hx(g.meta_address_valid), r));
    },
  },
  {
    id: 'M04', ref: 'V3-19', title: 'an ek that fails the FIPS 203 encapsulation key check is an error; the valid ek is accepted',
    async run(ad) {
      const g = V['V3-19']!.given;
      const r = { esk: P[0]!.esk, m: P[0]!.m };
      await mustThrow('ek coefficient >= q', () => ad.send(hx(g.meta_address_invalid_ek), r));
      await mustAccept('valid ek', () => ad.send(hx(g.meta_address_valid_ek), r));
    },
  },
  // ---------------------------------------------------------------- payments
  {
    id: 'P01', ref: 'Section 2.4', title: 'send with fixed randomness gives the frozen stealth address, ephemeralPubKey (1601 B) and view tag (8 payments to A, 1 to B)',
    async run(ad) {
      for (const [i, p] of P.entries()) {
        const g = await mustAccept(`send ${i}`, () => ad.send(A.metaAddress, { esk: p.esk, m: p.m }));
        if (!same(g.stealthAddress, p.stealthAddress)) fail(`payment ${i}: stealthAddress ${g.stealthAddress}, expected ${p.stealthAddress}`);
        if (!same(g.ephemeralPubKey, p.ephemeralPubKey)) fail(`payment ${i}: ephemeralPubKey differs (${short(g.ephemeralPubKey)})`);
        if (g.viewTag !== p.viewTag) fail(`payment ${i}: viewTag ${g.viewTag}, expected ${p.viewTag}`);
      }
      // recipient B (as Tacit's CI does since 26bd8b2): a second meta-address, so a sender that only matches A is caught
      const q = generated.paymentB as { esk: Hex; m: Hex; stealthAddress: Hex; ephemeralPubKey: Hex; viewTag: number };
      const g = await mustAccept('send to B', () => ad.send(B.metaAddress, { esk: q.esk, m: q.m }));
      if (!same(g.stealthAddress, q.stealthAddress)) fail(`payment to B: stealthAddress ${g.stealthAddress}, expected ${q.stealthAddress}`);
      if (!same(g.ephemeralPubKey, q.ephemeralPubKey)) fail(`payment to B: ephemeralPubKey differs (${short(g.ephemeralPubKey)})`);
      if (g.viewTag !== q.viewTag) fail(`payment to B: viewTag ${g.viewTag}, expected ${q.viewTag}`);
    },
  },
  {
    id: 'P02', ref: 'Section 2.5', title: 'scan finds every payment to the recipient',
    async run(ad) {
      for (const [i, p] of P.entries()) {
        if ((await mustAccept(`scan ${i}`, () => ad.scan(keysA, announcementOf(p)))) !== true) fail(`payment ${i} not found`);
      }
    },
  },
  {
    id: 'P03', ref: 'V3-16, Section 2.6', title: 'computeStealthKey gives the frozen key, and that key controls the stealth address',
    async run(ad) {
      for (const [i, p] of P.entries()) {
        const sk = await mustAccept(`stealthKey ${i}`, () => ad.stealthKey({ trackingKey: A.trackingKey, spendingKey: A.spendingKey }, announcementOf(p)));
        if (!same(sk, p.stealthKey)) fail(`payment ${i}: stealth key differs`);
        if (addressOfKey(hx(sk)) !== hx(p.stealthAddress)) fail(`payment ${i}: the key does not control ${p.stealthAddress}`);
      }
    },
  },
  {
    id: 'P04', ref: 'V3-08a', title: 'the view tag is metadata[0]; a 57-byte metadata with a token block still matches',
    async run(ad) {
      const p = P[1]!;
      const meta = `${tagHex(p.viewTag)}${'ee'.repeat(24)}${'00'.repeat(31)}01` as Hex;
      if ((await mustAccept('scan with token block', () => ad.scan(keysA, announcementOf(p, meta)))) !== true) fail('payment with 57-byte metadata not found');
    },
  },
  // ---------------------------------------------------------------- skips
  {
    id: 'S01', ref: 'V3-15', title: 'malformed announcements (ephemeralPubKey of 33, 1600 or 1602 bytes, empty metadata) are skips, not errors',
    async run(ad) {
      const g = V['V3-15']!.given as { ephemeralPubKeys: Record<string, string>; metadatas: Record<string, string> };
      const sa = P[0]!.stealthAddress;
      for (const len of ['33', '1600', '1602']) {
        await mustSkip(ad, `official ${len} B ephemeralPubKey`, keysA, { stealthAddress: sa, ephemeralPubKey: hx(g.ephemeralPubKeys[len]), metadata: '0x02' });
      }
      const p = P[0]!;
      await mustSkip(ad, 'own payment, empty metadata', keysA, announcementOf(p, '0x'));
      await mustSkip(ad, 'own payment, ephemeralPubKey one byte short', keysA, { ...announcementOf(p), ephemeralPubKey: p.ephemeralPubKey.slice(0, -2) as Hex });
      await mustSkip(ad, 'own payment, ephemeralPubKey one byte long', keysA, { ...announcementOf(p), ephemeralPubKey: `${p.ephemeralPubKey}00` as Hex });
    },
  },
  {
    id: 'S02', ref: 'V3-18', title: 'a 1601-byte ephemeralPubKey whose epk is not a valid compressed point is a skip',
    async run(ad) {
      const g = V['V3-18']!.given as { ephemeralPubKeys: Record<string, string> };
      for (const [name, epk] of Object.entries(g.ephemeralPubKeys)) {
        await mustSkip(ad, `official ${name}`, keysA, { stealthAddress: P[0]!.stealthAddress, ephemeralPubKey: hx(epk), metadata: '0x02' });
      }
      const p = P[2]!;
      await mustSkip(ad, 'own payment with epk tag 0x04', keysA, { ...announcementOf(p), ephemeralPubKey: `0x04${p.ephemeralPubKey.slice(4)}` as Hex });
    },
  },
  {
    id: 'S03', ref: 'V3-14', title: 'a view-tag mismatch is a skip',
    async run(ad) {
      const p = P[3]!;
      await mustSkip(ad, 'view tag + 1', keysA, announcementOf(p, tagHex((p.viewTag + 1) % 256)));
    },
  },
  {
    id: 'S04', ref: 'V3-17', title: 'the announced stealthAddress decides: right view tag, different address is a skip',
    async run(ad) {
      const p = P[4]!;
      await mustSkip(ad, 'another address', keysA, { ...announcementOf(p), stealthAddress: P[5]!.stealthAddress });
    },
  },
  {
    id: 'S05', ref: 'V3-06a, V3-14', title: 'a tampered ML-KEM ciphertext is a skip (implicit rejection, no error)',
    async run(ad) {
      const p = P[6]!;
      const last = parseInt(p.ephemeralPubKey.slice(-2), 16) ^ 1;
      await mustSkip(ad, 'last ct byte flipped', keysA, { ...announcementOf(p), ephemeralPubKey: `${p.ephemeralPubKey.slice(0, -2)}${last.toString(16).padStart(2, '0')}` as Hex });
    },
  },
  {
    id: 'S06', ref: 'Section 2.5', title: 'a payment to another recipient is a skip',
    async run(ad) {
      const q = generated.paymentB as { stealthAddress: Hex; ephemeralPubKey: Hex; viewTag: number };
      await mustSkip(ad, "recipient B's payment", keysA, { stealthAddress: q.stealthAddress, ephemeralPubKey: q.ephemeralPubKey, metadata: tagHex(q.viewTag) });
      if ((await ad.scan({ trackingKey: B.trackingKey, spendingPublicKey: pubOf(B.spendingKey) }, { stealthAddress: q.stealthAddress, ephemeralPubKey: q.ephemeralPubKey, metadata: tagHex(q.viewTag) })) !== true) {
        fail("recipient B does not find its own payment");
      }
    },
  },
];

export type CaseResult = { id: string; ref: string; title: string; pass: boolean; detail?: string };

export async function runCases(adapter: Erc8441Adapter, cases: Case[] = CASES): Promise<CaseResult[]> {
  const out: CaseResult[] = [];

  for (const c of cases) {
    try {
      await c.run(adapter);
      out.push({ id: c.id, ref: c.ref, title: c.title, pass: true });
    } catch (e) {
      out.push({ id: c.id, ref: c.ref, title: c.title, pass: false, detail: e instanceof CaseFailure ? e.message : `unexpected error: ${(e as Error).message}` });
    }
  }

  return out;
}
