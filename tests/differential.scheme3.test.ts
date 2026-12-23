import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import { describe, expect, it } from 'vitest';

import type { Announcement, Erc8441Adapter, Hex } from '../conformance/adapter.ts';
import ours from '../conformance/adapters/erc8441-ts.ts';
import { bytes, encodeArguments } from '../src/abi.ts';
import { bigIntToBytes, concatBytes, fromHex, toHex } from '../src/bytes.ts';
import { isValidScalar } from '../src/curve.ts';
import { ANNOUNCEMENT_TOPIC } from '../src/index.ts';
import { oracleKeysFromSeed, oracleScan, oracleSend, oracleStealthKey, type OracleKeys } from './oracle/spec-oracle.ts';

/**
 * Scheme 3 differential fuzz through the conformance adapter interface: CASES seeded cases, each with
 * fresh keys, one payment with fixed randomness, the one-time key, and three scans (the payment, the
 * payment with one thing changed, and the payment under a stranger's keys).
 *
 * The reference that always runs is tests/oracle, written from the ERC text without code from src/.
 * DIFFERENTIAL_ADAPTER adds a second one: a path to any conformance adapter module, for example
 *
 *   TACIT_DIR=./tacit DIFFERENTIAL_ADAPTER=conformance/adapters/tacit.ts npx vitest run tests/differential.scheme3.test.ts
 *
 * DIFFERENTIAL_SEED overrides the seed. A mismatch prints the case as JSON.
 */

const SEED = Number(process.env.DIFFERENTIAL_SEED ?? 20261216);
const CASES = 2000;

/** mulberry32. Test inputs only, never a source of real keys. */
function prng(seed: number): (length: number) => Uint8Array {
  let state = seed >>> 0;

  const next = (): number => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;

    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);

    return (t ^ (t >>> 14)) >>> 24;
  };

  return (length) => Uint8Array.from({ length }, next);
}

type Random = ReturnType<typeof prng>;

function scalar(random: Random): Uint8Array {
  for (;;) {
    const candidate = random(32);

    if (isValidScalar(candidate)) {
      return candidate;
    }
  }
}

/** One change that turns a payment into something every scanner must skip. */
const CHANGES = ['ct byte', 'epk byte', 'epk sign', 'view tag', 'address', 'one byte short', 'one byte long', 'empty metadata'] as const;

type Change = (typeof CHANGES)[number];

type Case = { seed: Hex; esk: Hex; m: Hex; extra: Hex; change: Change; at: number; xor: number };

function makeCase(random: Random, i: number): Case {
  const [hi, lo, xor, size] = random(4) as unknown as [number, number, number, number];

  return {
    seed: toHex(concatBytes(scalar(random), scalar(random), random(64))),
    esk: toHex(scalar(random)),
    m: toHex(random(32)),
    extra: toHex(random(size % 3 === 0 ? 0 : size)),
    change: CHANGES[i % CHANGES.length]!,
    at: hi * 256 + lo,
    xor: (xor % 255) + 1,
  };
}

function changed(a: Announcement, { change, at, xor }: Case): Announcement {
  const epkCt = fromHex(a.ephemeralPubKey);
  const address = fromHex(a.stealthAddress);
  const metadata = fromHex(a.metadata);

  if (change === 'ct byte') epkCt[33 + (at % 1568)]! ^= xor;
  if (change === 'epk byte') epkCt[at % 33]! ^= xor;
  if (change === 'epk sign') epkCt[0]! ^= 1;
  if (change === 'view tag') metadata[0]! ^= xor;
  if (change === 'address') address[at % 20]! ^= xor;

  return {
    stealthAddress: toHex(address),
    ephemeralPubKey: toHex(change === 'one byte short' ? epkCt.slice(0, 1600) : change === 'one byte long' ? concatBytes(epkCt, Uint8Array.of(xor)) : epkCt),
    metadata: change === 'empty metadata' ? '0x' : toHex(metadata),
  };
}

/** The oracle behind the adapter interface. Its keys are kept per tracking key, since it scans with the expanded ones. */
function oracleAdapter(): Erc8441Adapter {
  const known = new Map<Hex, OracleKeys>();

  return {
    name: 'tests/oracle (written from the ERC text)',
    keygen(seed) {
      const keys = oracleKeysFromSeed(fromHex(seed));
      const trackingKey = toHex(fromHex(seed).slice(32));

      known.set(trackingKey, keys);

      return { metaAddress: toHex(keys.meta), trackingKey, spendingKey: toHex(keys.spendingSk) };
    },
    send(metaAddress, { esk, m }) {
      const sent = oracleSend(fromHex(metaAddress), fromHex(esk), fromHex(m))!;

      return { stealthAddress: sent.address as Hex, ephemeralPubKey: toHex(sent.epkCt), viewTag: sent.viewTag };
    },
    scan(keys, a) {
      return oracleScan(known.get(keys.trackingKey)!, {
        topics: [ANNOUNCEMENT_TOPIC, toHex(bigIntToBytes(3n, 32)), toHex(concatBytes(new Uint8Array(12), fromHex(a.stealthAddress))), toHex(new Uint8Array(32))],
        data: toHex(encodeArguments([bytes(fromHex(a.ephemeralPubKey)), bytes(fromHex(a.metadata))])),
      }) !== null;
    },
    stealthKey(keys, a) {
      return toHex(oracleStealthKey(known.get(keys.trackingKey)!, fromHex(a.ephemeralPubKey)));
    },
  };
}

type Leg = { adapter: Erc8441Adapter; previous?: Awaited<ReturnType<Erc8441Adapter['keygen']>> };

/** Everything one implementation says about a case, hex in lower case. The previous case's keys are the stranger. */
async function answers(leg: Leg, x: Case): Promise<Record<string, string | number | boolean>> {
  const { adapter } = leg;
  const keys = await adapter.keygen(x.seed);
  const sent = await adapter.send(keys.metaAddress, { esk: x.esk, m: x.m });
  const paid: Announcement = {
    stealthAddress: sent.stealthAddress,
    ephemeralPubKey: sent.ephemeralPubKey,
    metadata: toHex(concatBytes(Uint8Array.of(sent.viewTag), fromHex(x.extra))),
  };
  const view = (k: typeof keys) => ({ trackingKey: k.trackingKey, spendingPublicKey: k.metaAddress.slice(0, 68) as Hex });
  const stranger = leg.previous;

  leg.previous = keys;

  return {
    metaAddress: keys.metaAddress.toLowerCase(),
    trackingKey: keys.trackingKey.toLowerCase(),
    spendingKey: keys.spendingKey.toLowerCase(),
    stealthAddress: sent.stealthAddress.toLowerCase(),
    ephemeralPubKey: sent.ephemeralPubKey.toLowerCase(),
    viewTag: sent.viewTag,
    stealthKey: (await adapter.stealthKey(keys, paid)).toLowerCase(),
    scanPaid: await adapter.scan(view(keys), paid),
    scanChanged: await adapter.scan(view(keys), changed(paid, x)),
    scanStranger: stranger === undefined ? false : await adapter.scan(view(stranger), paid),
  };
}

/** Runs the seeded cases and returns every disagreement, and every scan verdict that is wrong for both. */
async function run(reference: Erc8441Adapter, cases: number): Promise<string[]> {
  const random = prng(SEED);
  const [a, b]: [Leg, Leg] = [{ adapter: ours }, { adapter: reference }];
  const mismatches: string[] = [];

  for (let i = 0; i < cases; i++) {
    const x = makeCase(random, i);
    const [left, right] = [await answers(a, x), await answers(b, x)];
    const differs = Object.keys(left).filter((key) => left[key] !== right[key]);
    const verdicts = left.scanPaid === true && left.scanChanged === false && left.scanStranger === false;

    if (differs.length > 0 || !verdicts) {
      mismatches.push(JSON.stringify({ case: i, reference: reference.name, differs, verdicts, input: x }));
    }

    // Let the test worker answer the runner between cases.
    if (i % 20 === 0) await new Promise((done) => setImmediate(done));
  }

  return mismatches;
}

describe(`scheme 3 differential fuzz through the adapter interface (seed ${SEED}, ${CASES} cases)`, () => {
  it('agrees with the spec oracle on keys, payment, one-time key and scan verdicts', async () => {
    expect(await run(oracleAdapter(), CASES)).toEqual([]);
  }, 600_000);

  const external = process.env.DIFFERENTIAL_ADAPTER;

  it.runIf(external)('agrees with the adapter in DIFFERENTIAL_ADAPTER', async () => {
    const reference = ((await import(pathToFileURL(resolve(external!)).href)) as { default: Erc8441Adapter }).default;

    try {
      const mismatches = await run(reference, CASES);

      console.log(`[differential] ${reference.name}: ${CASES} cases, ${mismatches.length} mismatches`);
      expect(mismatches).toEqual([]);
    } finally {
      await reference.close?.();
    }
  }, 600_000);

  it('the harness can fail: a wrong address, view tag, one-time key or scan verdict is reported', async () => {
    const oracle = oracleAdapter();
    const wrong: Partial<Erc8441Adapter>[] = [
      { send: async (meta, r) => ({ ...(await oracle.send(meta, r)), stealthAddress: `0x${'11'.repeat(20)}` }) },
      { send: async (meta, r) => { const s = await oracle.send(meta, r); return { ...s, viewTag: s.viewTag ^ 1 }; } },
      { stealthKey: () => `0x${'00'.repeat(32)}` },
      { scan: () => true },
      { scan: () => false },
    ];

    for (const part of wrong) {
      expect((await run({ ...oracle, ...part }, 3)).length).toBeGreaterThan(0);
    }
  });
});
