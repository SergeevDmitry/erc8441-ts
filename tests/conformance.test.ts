import { describe, expect, it } from 'vitest';

import type { Erc8441Adapter, Hex } from '../conformance/adapter.ts';
import { adapter as own } from '../conformance/adapters/erc8441-ts.ts';
import { CASES, runCases } from '../conformance/cases.ts';

const failing = async (a: Erc8441Adapter): Promise<string[]> => (await runCases(a)).filter((r) => !r.pass).map((r) => r.id);

describe('ERC-8441 conformance suite', () => {
  it('this package passes every case', async () => {
    const results = await runCases(own);

    expect(results.filter((r) => !r.pass)).toEqual([]);
    expect(results).toHaveLength(CASES.length);
    expect(CASES.length).toBeGreaterThanOrEqual(19);
  });

  // Each mutant is a bug class seen in ports. The suite must catch it, and only in the cases that own the rule.
  it('catches a keygen that pads short seeds instead of rejecting them', async () => {
    const pad: Erc8441Adapter = { ...own, keygen: (seed) => own.keygen(seed.length < 258 ? (seed.padEnd(258, '0') as Hex) : seed) };

    expect(await failing(pad)).toEqual(['K02']);
  });

  it('catches a scanner that throws on a malformed announcement instead of skipping it', async () => {
    const strict: Erc8441Adapter = {
      ...own,
      scan: (k, a) => {
        if (a.ephemeralPubKey.length !== 2 + 2 * 1601 || a.metadata.length < 4) throw new Error('bad announcement');

        return own.scan(k, a);
      },
    };

    expect(await failing(strict)).toEqual(['S01']);
  });

  it('catches a little-endian stealth key', async () => {
    const le: Erc8441Adapter = {
      ...own,
      stealthKey: async (k, a) => `0x${(await own.stealthKey(k, a)).slice(2).match(/../g)!.reverse().join('')}` as Hex,
    };

    expect(await failing(le)).toEqual(['P03']);
  });

  it("P01 checks recipient B's view tag too (a sender right for A only is caught)", async () => {
    const B = (await import('../conformance/generated.json', { with: { type: 'json' } })).default.recipients.B.metaAddress.toLowerCase();
    const onlyA: Erc8441Adapter = {
      ...own,
      send: async (m, r) => {
        const g = await own.send(m, r);
        return m.toLowerCase() === B ? { ...g, viewTag: (g.viewTag + 1) % 256 } : g;
      },
    };

    expect(await failing(onlyA)).toEqual(['P01']);
  });

  it('catches a sender that reports a different view tag than it derives', async () => {
    const off: Erc8441Adapter = { ...own, send: async (m, r) => ({ ...(await own.send(m, r)), viewTag: ((await own.send(m, r)).viewTag + 1) % 256 }) };

    expect(await failing(off)).toEqual(['P01']);
  });

  it('catches a scanner that ignores the view tag and the announced address', async () => {
    const loose: Erc8441Adapter = { ...own, scan: async (k, a) => (await own.scan(k, a)) || a.ephemeralPubKey.length === 2 + 2 * 1601 };

    expect(await failing(loose)).toEqual(expect.arrayContaining(['S03', 'S04', 'S06']));
  });
});
