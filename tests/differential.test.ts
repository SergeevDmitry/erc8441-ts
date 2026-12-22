import fc from 'fast-check';
import { describe, expect, it } from 'vitest';

import { bytes, decodeBytesAt, encodeArguments } from '../src/abi.ts';
import { bigIntToBytes, fromHex, toHex } from '../src/bytes.ts';
import { CURVE_ORDER } from '../src/curve.ts';
import {
  ANNOUNCEMENT_TOPIC,
  bindScanner,
  checkCachedMetaAddress,
  createKeyHistory,
  decodeAnnouncementLog as oursDecodeLog,
  decodeMetaAddress,
  deriveKeys,
  encodeAnnounce,
  generateStealthAddress,
  metaAddressToUri,
  nativeTransferMetadata,
  scanAnnouncement,
  scanKeyHistory,
} from '../src/index.ts';
import { oracleKeys, oracleScan, oracleSend } from './oracle/spec-oracle.ts';

/**
 * Differential fuzz: erc8441-ts, the MetaMask Snap's scheme 3 path (tests/snap, on the Snap's exact
 * SDK pin and @noble 1.x) and a from-the-ERC oracle (tests/oracle) must agree on the meta-address,
 * the stealth address, the view tag and every scan result, including the stale cached
 * meta-address case. The SDK's pq module is vendored from erc8441-ts, so the oracle is the
 * independent leg; the Snap leg catches drift in the Snap's wrapper, decoder and library versions.
 *
 * Deterministic by default. FUZZ_SEED and FUZZ_RUNS override. A mismatch prints the fast-check
 * seed and path and a JSON vector to pin in tests/vectors/.
 */

const SEED = Number(process.env.FUZZ_SEED ?? 20261206);
const RUNS = Number(process.env.FUZZ_RUNS ?? 1000);
const SENDER = '0x2222222222222222222222222222222222222222';

type Mutation = { kind: 'none' | 'ct' | 'epk' | 'viewTag' | 'address'; at: number; xor: number };

const bytes32 = fc.uint8Array({ minLength: 32, maxLength: 32 });
const scalar = fc.bigInt({ min: 1n, max: CURVE_ORDER - 1n }).map((k) => bigIntToBytes(k, 32));
const mutation: fc.Arbitrary<Mutation> = fc.record({
  kind: fc.constantFrom('none', 'none', 'ct', 'epk', 'viewTag', 'address'),
  at: fc.nat(),
  xor: fc.integer({ min: 1, max: 255 }),
});
const input = fc.record({
  master: bytes32,
  foreign: bytes32,
  esk: scalar,
  m: bytes32,
  // preparePqPayment refuses 0 ("amount must be positive"); erc8441-ts accepts it. Found by this harness, seed 20261206 path 76.
  amountWei: fc.bigInt({ min: 1n, max: (1n << 96n) - 1n }),
  mutation,
});

type Input = typeof input extends fc.Arbitrary<infer T> ? T : never;

function toLog(calldata: string, mutate: Mutation): { topics: string[]; data: string; blockNumber: string; transactionHash: string } {
  const data = fromHex(calldata).slice(4);
  const epkCt = decodeBytesAt(data, 64);
  const metadata = decodeBytesAt(data, 96);
  const address = data.slice(32, 64);

  if (mutate.kind === 'ct') epkCt[33 + (mutate.at % 1568)]! ^= mutate.xor;
  if (mutate.kind === 'epk') epkCt[mutate.at % 33]! ^= mutate.xor;
  if (mutate.kind === 'viewTag') metadata[0]! ^= mutate.xor;
  if (mutate.kind === 'address') address[12 + (mutate.at % 20)]! ^= mutate.xor;

  return {
    topics: [ANNOUNCEMENT_TOPIC, toHex(data.slice(0, 32)), toHex(address), toHex(bigIntToBytes(BigInt(SENDER), 32))],
    data: toHex(encodeArguments([bytes(epkCt), bytes(metadata)])),
    blockNumber: '0x1',
    transactionHash: `0x${'ab'.repeat(32)}`,
  };
}

const lower = (s: string | null | undefined): string | null => (s ? s.toLowerCase() : null);

/** Runs every leg on one input and returns the first disagreement, or null. */
function compare(x: Input, plant: 'none' | 'oracle-view-tag' | 'snap-gen1-as-gen0' = 'none'): string | null {
  // Keys, generation 0 and the next generation (rotation within schemeId 3, ML-KEM-1024).
  const ours0 = deriveKeys(x.master);
  const ours1 = deriveKeys(x.master, ours0.keygenIndex + 1);
  const orc0 = plant === 'snap-gen1-as-gen0' ? oracleKeys(x.master, 1) : oracleKeys(x.master);
  const orc1 = oracleKeys(x.master, ours0.keygenIndex + 1);

  if (toHex(ours0.metaAddress) !== toHex(orc0.meta)) return 'meta-address gen 0';
  if (toHex(ours1.metaAddress) !== toHex(orc1.meta)) return 'meta-address gen 1';
  if (ours0.keygenIndex !== orc0.index) return 'keygen index';

  // Sender, to generation 0 (what a stale cache would hold).
  const testing = { ephemeralSecretKey: x.esk, encapsulationRandomness: x.m };
  const ours = generateStealthAddress(ours0.metaAddress, testing);
  const orcRaw = oracleSend(orc0.meta, x.esk, x.m);
  const orc = orcRaw && plant === 'oracle-view-tag' ? { ...orcRaw, viewTag: orcRaw.viewTag ^ 1 } : orcRaw;

  if (orc === null) return ours === null ? null : 'offset range check';
  if (lower(ours.stealthAddress) !== orc.address) return 'stealth address';
  if (ours.viewTag !== orc.viewTag) return 'view tag';
  if (toHex(ours.ephemeralPubKey) !== toHex(orc.epkCt)) return 'ephemeralPubKey';

  const calldata = encodeAnnounce({
    stealthAddress: ours.stealthAddress,
    ephemeralPubKey: ours.ephemeralPubKey,
    metadata: nativeTransferMetadata(ours.viewTag, x.amountWei),
  });

  const log = toLog(calldata, x.mutation);
  const decoded = oursDecodeLog(log);
  const expectHit = x.mutation.kind === 'none';

  // Scan with every key set: gen 0 (the paid one), gen 1 (current after rotation), and a stranger.
  const foreign = deriveKeys(x.foreign);
  const cases: [string, Parameters<typeof scanAnnouncement>[0], Parameters<typeof oracleScan>[0], boolean][] = [
    ['gen 0', bindScanner(ours0.trackingKey, decodeMetaAddress(ours0.metaAddress)), orc0, expectHit],
    ['gen 1', bindScanner(ours1.trackingKey, decodeMetaAddress(ours1.metaAddress)), orc1, false],
    ['foreign', bindScanner(foreign.trackingKey, decodeMetaAddress(foreign.metaAddress)), oracleKeys(x.foreign), false],
  ];

  for (const [label, scanner, orcKeys, hit] of cases) {
    const a = decoded === null ? null : lower(scanAnnouncement(scanner, decoded)?.stealthAddress);
    const c = oracleScan(orcKeys, log);

    if (a !== c) return `scan ${label} (${x.mutation.kind}): ours ${a}, oracle ${c}`;
    if ((a !== null) !== hit) return `scan ${label} (${x.mutation.kind}): expected ${hit ? 'a match' : 'no match'}`;
  }

  // Stale cache: registry lookup and history scan in erc8441-ts vs oracle.
  const oursStatus = checkCachedMetaAddress(ours0.metaAddress, ours1.metaAddress).status;
  const orcStatus = toHex(orc0.meta) === toHex(orc1.meta) ? 'current' : 'stale';

  if (oursStatus !== 'stale' || orcStatus !== 'stale') return `stale status ${oursStatus}/${orcStatus}`;
  if (metaAddressToUri(decodeMetaAddress(ours0.metaAddress)) === metaAddressToUri(decodeMetaAddress(ours1.metaAddress))) return 'same uri';

  if (decoded !== null) {
    const history = createKeyHistory(
      [
        { generation: ours0.keygenIndex, trackingKey: ours0.trackingKey, metaAddress: ours0.metaAddress },
        { generation: ours1.keygenIndex, trackingKey: ours1.trackingKey, metaAddress: ours1.metaAddress },
      ],
      ours1.keygenIndex,
    );
    const hits = scanKeyHistory(history, [decoded]);

    if (hits.length !== (expectHit ? 1 : 0) || (expectHit && hits[0]!.stale !== true)) return 'key history stale flag';
  }

  return null;
}

function vector(x: Input, reason: string): string {
  return JSON.stringify(
    {
      reason,
      fuzzSeed: SEED,
      master: toHex(x.master),
      foreign: toHex(x.foreign),
      ephemeralSecretKey: toHex(x.esk),
      encapsulationRandomness: toHex(x.m),
      amountWei: x.amountWei.toString(),
      mutation: x.mutation,
    },
    null,
    2,
  );
}

describe(`differential fuzz: erc8441-ts vs the Snap vs the spec oracle (${RUNS} runs, seed ${SEED})`, () => {
  it('meta-address, stealth address, view tag, scan results and stale detection all agree', async () => {
    const result = await fc.check(
      fc.asyncProperty(input, async (x) => {
        // Yield between runs so the test worker keeps answering the runner (about 60 ms per run).
        await new Promise((resolve) => setImmediate(resolve));

        let reason: string | null;

        try {
          reason = compare(x);
        } catch (error) {
          reason = `threw: ${error instanceof Error ? error.message : String(error)}`;
        }

        if (reason !== null) {
          console.error(`NEW VECTOR (pin it in tests/vectors/):\n${vector(x, reason)}`);
        }

        return reason === null;
      }),
      { seed: SEED, numRuns: RUNS, endOnFailure: true },
    );

    if (result.failed) {
      console.error(`fast-check seed ${result.seed}, path ${result.counterexamplePath}`);
    }

    expect(result.failed, result.failed ? `mismatch, replay with FUZZ_SEED=${result.seed}` : '').toBe(false);
    expect(result.numRuns).toBe(RUNS);
  }, 600_000);

  it('the harness can fail: planted disagreements are caught and printable as vectors', () => {
    const x = fc.sample(input, { seed: SEED, numRuns: 1 })[0]!;
    const clean = { ...x, mutation: { kind: 'none' as const, at: 0, xor: 1 } };

    expect(compare(clean)).toBeNull();
    expect(compare(clean, 'oracle-view-tag')).toBe('view tag');
    expect(compare(clean, 'snap-gen1-as-gen0')).toBe('meta-address gen 0');
    expect(JSON.parse(vector(clean, 'planted')).master).toBe(toHex(clean.master));
  });
});
