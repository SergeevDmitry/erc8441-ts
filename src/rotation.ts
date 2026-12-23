import { keccak_256 } from '@noble/hashes/sha3.js';

import { bytesEqual, toHex, type Hex } from './bytes.ts';
import { StealthError } from './errors.ts';
import { decodeMetaAddress } from './meta.ts';
import { deduplicationKey } from './receiver.ts';
import { bindScanner, scanAnnouncement, type AnnouncementFields, type Match, type Scanner } from './scanner.ts';
import { SCHEME_3, type HybridSuite } from './suite.ts';

/**
 * Key rotation inside one `schemeId`. A recipient moves to new scheme 3 keys (for example the next
 * `keygenIndex` from the same master) and re-registers them in ERC-6538. A sender that cached the
 * old meta-address does not see the change unless it reads the registry again, so:
 *
 * - senders call {@link checkCachedMetaAddress} with a fresh `stealthMetaAddressOf` result before paying;
 * - recipients keep every generation they ever registered in a {@link KeyHistory}, so a payment to a
 *   stale meta-address is still found, and is flagged.
 */

export type CachedMetaAddressStatus =
  /** The cache equals the registry entry. Pay it. */
  | { status: 'current'; metaAddress: Uint8Array }
  /** The recipient registered different keys. Pay `metaAddress` (the fresh one), not the cache. */
  | { status: 'stale'; metaAddress: Uint8Array; cachedHash: Hex; currentHash: Hex }
  /** The entry is empty: the recipient cleared this `schemeId`. Do not pay under it. */
  | { status: 'cleared' }
  /** The entry does not decode as a meta-address of this suite. Do not pay under it. */
  | { status: 'invalid' };

/** `keccak256(meta)`, the form ERC-8441 section 4 commits to. Handy as a cache key. */
export function metaAddressHash(metaAddress: Uint8Array): Hex {
  return toHex(keccak_256(metaAddress));
}

/**
 * Compare a cached meta-address with a fresh registry read (`null` or empty = unregistered). The
 * cache itself must be a valid meta-address of `suite`, otherwise this throws: a corrupt cache is a
 * caller bug, not a registry state.
 */
export function checkCachedMetaAddress(
  cached: Uint8Array,
  fresh: Uint8Array | null,
  suite: HybridSuite = SCHEME_3,
): CachedMetaAddressStatus {
  decodeMetaAddress(cached, suite);

  if (fresh === null || fresh.length === 0) {
    return { status: 'cleared' };
  }

  try {
    decodeMetaAddress(fresh, suite);
  } catch (error) {
    if (error instanceof StealthError) {
      return { status: 'invalid' };
    }

    throw error;
  }

  if (bytesEqual(cached, fresh)) {
    return { status: 'current', metaAddress: fresh.slice() };
  }

  return { status: 'stale', metaAddress: fresh.slice(), cachedHash: metaAddressHash(cached), currentHash: metaAddressHash(fresh) };
}

export type KeyGeneration = {
  /** Any stable label of the generation, typically the `keygenIndex` from `deriveKeys`. */
  generation: number;
  trackingKey: Uint8Array;
  metaAddress: Uint8Array;
};

export type KeyHistory = {
  suite: HybridSuite;
  current: number;
  entries: readonly { generation: number; metaHash: Hex; scanner: Scanner }[];
};

export type HistoryMatch = {
  match: Match;
  generation: number;
  /** True when the payment went to a generation other than the current one (a stale cache). */
  stale: boolean;
  metaHash: Hex;
};

/**
 * Bind one scanner per key generation, each checked against its own meta-address. Throws on a
 * duplicate generation, a duplicate meta-address, a tracking key that does not belong to its
 * meta-address, or a `current` generation that is not in the list.
 */
export function createKeyHistory(
  generations: readonly KeyGeneration[],
  current: number,
  suite: HybridSuite = SCHEME_3,
): KeyHistory {
  const seen = new Set<number>();
  const hashes = new Set<string>();
  const entries = generations.map((g) => {
    if (seen.has(g.generation)) {
      throw new StealthError('invalid-suite', `generation ${g.generation} appears twice`);
    }

    const metaHash = metaAddressHash(g.metaAddress);

    if (hashes.has(metaHash)) {
      throw new StealthError('invalid-meta-address', 'two generations share one meta-address');
    }

    seen.add(g.generation);
    hashes.add(metaHash);

    return { generation: g.generation, metaHash, scanner: bindScanner(g.trackingKey, decodeMetaAddress(g.metaAddress, suite), suite) };
  });

  if (!seen.has(current)) {
    throw new StealthError('invalid-suite', `current generation ${current} is not in the history`);
  }

  return { suite, current, entries };
}

/**
 * Scan announcements under every generation. A match under a non-current generation is a payment
 * made from a stale cached meta-address: it is returned with `stale: true` so the wallet can tell
 * the user, and so the sender can be asked to refresh. Deduplicated by `(chainId, stealthAddress)`
 * when `chainId` is present, or by stealth address for single-chain feeds, like `scanAnnouncements`.
 */
export function scanKeyHistory(history: KeyHistory, announcements: Iterable<AnnouncementFields>): HistoryMatch[] {
  const out: HistoryMatch[] = [];
  const seen = new Set<string>();

  for (const announcement of announcements) {
    for (const entry of history.entries) {
      const match = scanAnnouncement(entry.scanner, announcement);

      if (match === null) {
        continue;
      }

      // Per chain when the announcement carries a chainId (section 2.5): the same address on two chains is two payments.
      const key = match.chainId === undefined ? match.stealthAddress : deduplicationKey(match.chainId, match.stealthAddress);

      if (!seen.has(key)) {
        seen.add(key);
        out.push({ match, generation: entry.generation, stale: entry.generation !== history.current, metaHash: entry.metaHash });
      }

      break;
    }
  }

  return out;
}
