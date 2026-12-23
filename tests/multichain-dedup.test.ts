import { describe, expect, it } from 'vitest';

import { toHex, type Hex } from '../src/bytes.ts';
import { TRACKING_KEY_LENGTH } from '../src/constants.ts';
import { publicKeyOf } from '../src/curve.ts';
import { StealthError } from '../src/errors.ts';
import { decodeTrackingKey, encodeTrackingKey, generateKeys } from '../src/keys.ts';
import { createReceiver, deduplicationKey, scanAnnouncementsByChain, type ChainAnnouncement, type ChainMatch } from '../src/receiver.ts';
import { createKeyHistory, scanKeyHistory } from '../src/rotation.ts';
import { normalizeChainId, scanAnnouncement, scanAnnouncements, type Scanner } from '../src/scanner.ts';
import { createScannerSet, scanLog } from '../src/selection.ts';
import { generateStealthAddress } from '../src/sender.ts';
import acvp1024 from './vectors/ml-kem-1024-acvp.json' with { type: 'json' };
import { b, section2 } from './vectors.ts';

const rows = section2.vectors;
const v09 = rows['V3-09'];
const v17 = rows['V3-17'];

const ETHEREUM_CHAIN_ID = 1n;
const BASE_CHAIN_ID = 8453n;

/** Build the V3-17 scanner from the official ACVP decapsulation key and V3-09 keys. */
function v17Scanner(): Scanner {
  const dk = b(acvp1024.decapsulation.find((row) => row.tcId === v17.given.acvp_decapsulation_tcId)!.dk);
  const viewingKey = b(v17.given.viewing_ec);

  return {
    viewingKey,
    viewingPublicKey: publicKeyOf(viewingKey),
    spendingPublicKey: b(v17.given.spending_pk),
    encapsulationKey: b(v17.given.ek),
    decapsulationKey: dk,
  };
}

type FundingScenario = {
  name: string;
  balances: Record<string, bigint>;
};

const FUNDING_SCENARIOS: readonly FundingScenario[] = [
  { name: 'neither chain funded', balances: { [ETHEREUM_CHAIN_ID.toString()]: 0n, [BASE_CHAIN_ID.toString()]: 0n } },
  { name: 'Ethereum (chain 1) only', balances: { [ETHEREUM_CHAIN_ID.toString()]: 1_000_000_000_000_000_000n, [BASE_CHAIN_ID.toString()]: 0n } },
  { name: 'Base (chain 8453) only', balances: { [ETHEREUM_CHAIN_ID.toString()]: 0n, [BASE_CHAIN_ID.toString()]: 2_500_000_000_000_000_000n } },
  { name: 'both chains funded', balances: { [ETHEREUM_CHAIN_ID.toString()]: 1_000_000_000_000_000_000n, [BASE_CHAIN_ID.toString()]: 2_500_000_000_000_000_000n } },
];

type OrderingName = 'chain1-then-chain2' | 'chain2-then-chain1' | 'interleaved';

function buildOrderings(ethAnn: ChainAnnouncement, baseAnn: ChainAnnouncement): Record<OrderingName, ChainAnnouncement[]> {
  return {
    'chain1-then-chain2': [ethAnn, { ...ethAnn }, baseAnn, { ...baseAnn }],
    'chain2-then-chain1': [baseAnn, { ...baseAnn }, ethAnn, { ...ethAnn }],
    interleaved: [ethAnn, baseAnn, { ...ethAnn }, { ...baseAnn }],
  };
}

function summarizeBalances(matches: readonly ChainMatch[], funding: FundingScenario) {
  const perChain = new Map<bigint, bigint>();

  for (const match of matches) {
    const balance = funding.balances[match.chainId.toString()] ?? 0n;

    perChain.set(match.chainId, (perChain.get(match.chainId) ?? 0n) + balance);
  }

  const ethereum = perChain.get(ETHEREUM_CHAIN_ID) ?? 0n;
  const base = perChain.get(BASE_CHAIN_ID) ?? 0n;

  return { ethereum, base, total: ethereum + base };
}

describe('ERC-8441 Section 2.5 per-chain stealth announcement deduplication (ethereum/ERCs#2390)', () => {
  const scanner = v17Scanner();
  const baseAnnouncement = {
    stealthAddress: v17.given.stealthAddress_honest,
    ephemeralPubKey: b(v17.given.announcement.ephemeralPubKey),
    metadata: b(v17.given.announcement.metadata),
  };
  const ethAnnouncement: ChainAnnouncement = { ...baseAnnouncement, chainId: ETHEREUM_CHAIN_ID };
  const baseChainAnnouncement: ChainAnnouncement = { ...baseAnnouncement, chainId: BASE_CHAIN_ID };
  const orderings = buildOrderings(ethAnnouncement, baseChainAnnouncement);

  it('V3-17 multichain replay matrix: 3 scan orderings x 4 funding states return identical per-chain and total balances', () => {
    const expectedAddress = `0x${v17.expect.address}`.toLowerCase();
    const expectedSecret = `0x${v17.expect.ss}`;

    for (const scenario of FUNDING_SCENARIOS) {
      const results = (Object.entries(orderings) as [OrderingName, ChainAnnouncement[]][]).map(([, feed]) => {
        const matches = scanAnnouncementsByChain(scanner, feed);

        // Exactly two matches: one for Ethereum (1), one for Base (8453); same-chain duplicates collapsed.
        expect(matches).toHaveLength(2);
        expect(new Set(matches.map((m) => deduplicationKey(m.chainId, m.stealthAddress))).size).toBe(2);

        for (const match of matches) {
          expect(match.stealthAddress.toLowerCase()).toBe(expectedAddress);
          expect(toHex(match.sharedSecret)).toBe(expectedSecret);
        }

        return summarizeBalances(matches, scenario);
      });

      const [ethFirst, baseFirst, interleaved] = results as [
        ReturnType<typeof summarizeBalances>,
        ReturnType<typeof summarizeBalances>,
        ReturnType<typeof summarizeBalances>,
      ];

      // Every ordering agrees on per-chain balances and total balance (Base balance is never dropped when Ethereum is scanned first).
      expect(ethFirst).toEqual(baseFirst);
      expect(ethFirst).toEqual(interleaved);

      const expectedEth = scenario.balances[ETHEREUM_CHAIN_ID.toString()]!;
      const expectedBase = scenario.balances[BASE_CHAIN_ID.toString()]!;

      expect(ethFirst).toEqual({
        ethereum: expectedEth,
        base: expectedBase,
        total: expectedEth + expectedBase,
      });
    }
  });

  it('V3-17 same-chain duplicates are deduplicated while cross-chain replays are preserved', () => {
    const sameChainFeed: ChainAnnouncement[] = [
      ethAnnouncement,
      { ...ethAnnouncement },
      { ...ethAnnouncement, stealthAddress: v17.given.stealthAddress_honest.toUpperCase() },
    ];
    const singleChainMatches = scanAnnouncementsByChain(scanner, sameChainFeed);

    expect(singleChainMatches).toHaveLength(1);
    expect(singleChainMatches[0]!.chainId).toBe(ETHEREUM_CHAIN_ID);

    // scanAnnouncements also keys by (chainId, stealthAddress) when chainId is provided.
    const viaGenericScanner = scanAnnouncements(scanner, [
      ethAnnouncement,
      { ...ethAnnouncement },
      baseChainAnnouncement,
      { ...baseChainAnnouncement },
    ]);

    expect(viaGenericScanner).toHaveLength(2);
    expect(viaGenericScanner.map((m) => m.chainId)).toEqual([ETHEREUM_CHAIN_ID, BASE_CHAIN_ID]);
  });

  it('V3-17 scanLog keys by (chainId, stealthAddress) like scanAnnouncements: one entry per chain', () => {
    const set = createScannerSet([scanner]);
    const logged = { ...baseAnnouncement, schemeId: 3 };
    const entries = scanLog(set, [
      { ...logged, chainId: ETHEREUM_CHAIN_ID },
      { ...logged, chainId: BASE_CHAIN_ID },
      { ...logged, chainId: ETHEREUM_CHAIN_ID },
    ]);

    // The same announcement paid on Ethereum and on Base is two payments, not one.
    expect(entries.map((e) => e.match.chainId)).toEqual([ETHEREUM_CHAIN_ID, BASE_CHAIN_ID]);
    // An exact replay on the same chain still collapses.
    expect(entries.map((e) => e.announcements.length)).toEqual([1, 1]);
    expect(entries.every((e) => !e.metadataConflict)).toBe(true);

    // A feed without chainId is unchanged: one entry per stealth address.
    expect(scanLog(set, [logged, { ...logged }])).toHaveLength(1);
  });

  it('scanKeyHistory keys by (chainId, stealthAddress) for the current and a stale generation', () => {
    const seed = b(v09.given.keygen_seed);
    const oldKeys = generateKeys(seed);
    const newKeys = generateKeys(seed.map((byte, i) => (i % 32 === 31 ? byte ^ 1 : byte)));
    const history = createKeyHistory([{ generation: 0, ...oldKeys }, { generation: 1, ...newKeys }], 1);

    for (const [generation, keys] of [oldKeys, newKeys].entries()) {
      const payment = generateStealthAddress(keys.metaAddress);
      const announcement = {
        stealthAddress: payment.stealthAddress,
        ephemeralPubKey: payment.ephemeralPubKey,
        metadata: Uint8Array.of(payment.viewTag),
      };
      const hits = scanKeyHistory(history, [
        { ...announcement, chainId: ETHEREUM_CHAIN_ID },
        { ...announcement, chainId: BASE_CHAIN_ID },
        { ...announcement, chainId: ETHEREUM_CHAIN_ID },
      ]);

      // Two chains are two payments; the exact replay on Ethereum still collapses.
      expect(hits.map((h) => h.match.chainId)).toEqual([ETHEREUM_CHAIN_ID, BASE_CHAIN_ID]);
      expect(hits.map((h) => [h.generation, h.stale])).toEqual([[generation, generation === 0], [generation, generation === 0]]);

      // A feed without chainId is unchanged: one hit per stealth address.
      expect(scanKeyHistory(history, [announcement, { ...announcement }])).toHaveLength(1);
    }
  });

  it('V3-17 lie address and invalid chainIds are skipped without throwing', () => {
    const lie: ChainAnnouncement = {
      ...ethAnnouncement,
      stealthAddress: v17.given.stealthAddress_lie,
    };

    expect(scanAnnouncement(scanner, lie)).toBeNull();
    expect(scanAnnouncementsByChain(scanner, [lie, { ...lie, chainId: BASE_CHAIN_ID }])).toEqual([]);

    for (const badChainId of [-1, Number.NaN, Number.POSITIVE_INFINITY, 1.5, -1n, 1n << 256n]) {
      expect(normalizeChainId(badChainId)).toBeNull();
      expect(scanAnnouncement(scanner, { ...baseAnnouncement, chainId: badChainId as number })).toBeNull();
    }

    expect(normalizeChainId(1)).toBe(1n);
    expect(normalizeChainId(8453n)).toBe(8453n);
  });

  it('Receiver.scanByChain and Receiver.scan preserve per-chain matches across all 3 orderings and derive valid spend keys', () => {
    const seed = b(v09.given.keygen_seed);
    const receiver = createReceiver({ seed });

    try {
      const payment = generateStealthAddress(receiver.publicMetaAddress);
      const annBase = {
        stealthAddress: payment.stealthAddress,
        ephemeralPubKey: payment.ephemeralPubKey,
        metadata: Uint8Array.of(payment.viewTag),
      };
      const ethAnn: ChainAnnouncement = { ...annBase, chainId: 1 };
      const baseAnn: ChainAnnouncement = { ...annBase, chainId: 8453 };
      const feedOrderings = buildOrderings(ethAnn, baseAnn);

      for (const scenario of FUNDING_SCENARIOS) {
        const summaries = Object.values(feedOrderings).map((feed) => {
          const matches = receiver.scanByChain(feed);

          expect(matches).toHaveLength(2);
          for (const match of matches) {
            const sk = receiver.deriveStealthKey(match);

            expect(sk.length).toBe(32);
          }

          return summarizeBalances(matches, scenario);
        });

        expect(summaries[0]).toEqual(summaries[1]);
        expect(summaries[0]).toEqual(summaries[2]);
      }

      // Receiver.scan also honors chainId when present.
      const mixed = receiver.scan([ethAnn, { ...ethAnn }, baseAnn]);

      expect(mixed).toHaveLength(2);
      expect(mixed.map((m) => m.chainId)).toEqual([1n, 8453n]);
      expect(deduplicationKey(1n, payment.stealthAddress as Hex)).toBe(`1:${payment.stealthAddress.toLowerCase()}`);
    } finally {
      receiver.close();
    }
  });
});

describe('ERC-8441 Section 2.1 96-byte tracking key layout (viewing_ec || d || z) against V3-09', () => {
  const seed = b(v09.given.keygen_seed);
  const expectedTrackingHex = v09.expect.tracking.toLowerCase();

  it('V3-09: generateKeys produces a 96-byte tracking key matching viewing_ec || d || z', () => {
    const keys = generateKeys(seed);

    expect(keys.trackingKey.length).toBe(TRACKING_KEY_LENGTH);
    expect(keys.trackingKey.length).toBe(96);
    expect(toHex(keys.trackingKey)).toBe(`0x${expectedTrackingHex}`);

    const decoded = decodeTrackingKey(keys.trackingKey);

    expect(decoded.viewingKey.length).toBe(32);
    expect(decoded.d.length).toBe(32);
    expect(decoded.z.length).toBe(32);

    // Exact byte slices from the 128-byte V3-09 keygen seed: spending(0..32) || viewing_ec(32..64) || d(64..96) || z(96..128).
    expect(decoded.viewingKey).toEqual(seed.slice(32, 64));
    expect(decoded.d).toEqual(seed.slice(64, 96));
    expect(decoded.z).toEqual(seed.slice(96, 128));

    // Re-encoding produces the exact 96-byte V3-09 tracking key.
    const reencoded = encodeTrackingKey(decoded);

    expect(reencoded.length).toBe(96);
    expect(toHex(reencoded)).toBe(`0x${expectedTrackingHex}`);
  });

  it('decodeTrackingKey and encodeTrackingKey reject wrong lengths and invalid viewing_ec scalars', () => {
    const valid = decodeTrackingKey(b(expectedTrackingHex));

    for (const badLen of [0, 32, 64, 95, 97, 128]) {
      expect(() => decodeTrackingKey(new Uint8Array(badLen).fill(1))).toThrow(StealthError);
    }

    expect(() => decodeTrackingKey(new Uint8Array(96))).toThrow(StealthError);
    expect(() => encodeTrackingKey({ ...valid, viewingKey: new Uint8Array(32) })).toThrow(StealthError);
    expect(() => encodeTrackingKey({ ...valid, viewingKey: new Uint8Array(31).fill(1) })).toThrow(StealthError);
    expect(() => encodeTrackingKey({ ...valid, d: new Uint8Array(31).fill(1) })).toThrow(StealthError);
    expect(() => encodeTrackingKey({ ...valid, z: new Uint8Array(33).fill(1) })).toThrow(StealthError);
  });
});
