/**
 * Builds the spec-trace vector files in memory. generate.ts writes them; tests/spec-trace.test.ts
 * rebuilds them and requires byte-identical output.
 *
 * Every positive vector is computed step by step with ops.ts and then checked against this
 * package (src/). Every negative vector is also run through this package, and the error code it
 * throws (or the skip it returns) is recorded. Any disagreement throws, so the files cannot be
 * written from a trace that the library does not reproduce.
 */
import { sha256 } from '@noble/hashes/sha2.js';
import { utf8ToBytes } from '@noble/hashes/utils.js';
import { deriveStealthAddress as s1Derive, scanAnnouncement as s1ScanLib, spendPrivateKeyFrom } from '@ephmoney/stealth-receive';

import { fromHex, toHex } from '../../src/bytes.ts';
import { StealthError } from '../../src/errors.ts';
import { ML_KEM_1024 } from '../../src/kem.ts';
import { generateKeys } from '../../src/keys.ts';
import { computeStealthKey } from '../../src/methods.ts';
import { offsetFromBase } from '../../src/offset.ts';
import { createScanner, scanAnnouncement } from '../../src/scanner.ts';
import { generateStealthAddress } from '../../src/sender.ts';
import { defineSuite, SCHEME_3, type HybridSuite } from '../../src/suite.ts';
import section2 from '../../tests/vectors/section-2.json' with { type: 'json' };
import { be32, hex, N } from './ops.ts';
import {
  checksummed,
  domains,
  hybridKeygen,
  hybridScan,
  hybridSend,
  scheme1Keygen,
  scheme1Scan,
  scheme1Send,
  Trace,
  type Expect,
  type HybridParams,
  type Vector,
} from './trace.ts';

export const FORMAT = 'erc8441-spec-trace/v1';

/** Not an assigned ERC-5564 schemeId. Only used to run the draft suite through this package. */
export const DRAFT_1024_LIBRARY_ID = 0xfff5;
export const DRAFT_1024_DOMAIN = 'pq-stealth/hybrid-payment-1024/v1';

export const DRAFT_1024_SUITE: HybridSuite = defineSuite({
  schemeId: DRAFT_1024_LIBRARY_ID,
  name: 'draft (direct KEM, hybrid, ML-KEM-1024)',
  kem: ML_KEM_1024,
  combinerDomain: DRAFT_1024_DOMAIN,
});

export const P768: HybridParams = {
  parameterSet: 'ML-KEM-768',
  combinerDomain: 'pq-stealth/hybrid-payment/v1',
  metaAddressLength: 1250,
  ephemeralPubKeyLength: 1121,
};

export const P_SCHEME3: HybridParams = {
  parameterSet: 'ML-KEM-1024',
  combinerDomain: 'pq-stealth/hybrid-payment/v1',
  metaAddressLength: 1634,
  ephemeralPubKeyLength: 1601,
};

export const P1024: HybridParams = {
  parameterSet: 'ML-KEM-1024',
  combinerDomain: DRAFT_1024_DOMAIN,
  metaAddressLength: 1634,
  ephemeralPubKeyLength: 1601,
};

const conformanceLabel = (s: string): Uint8Array => sha256(utf8ToBytes('erc8441-conformance/v1/' + s));
const label = (s: string): Uint8Array => sha256(utf8ToBytes('erc8441-spec-trace/v1/' + s));
const cat = (...parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;

  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }

  return out;
};

const seedA = fromHex(section2.vectors['V3-09'].given.keygen_seed);
const seedB = cat(conformanceLabel('B/0'), conformanceLabel('B/1'), conformanceLabel('B/2'), conformanceLabel('B/3'));
const seedOf = (r: string): Uint8Array => cat(label(r + '/0'), label(r + '/1'), label(r + '/2'), label(r + '/3'));

function fail(message: string): never {
  throw new Error('spec-trace: ' + message);
}

function same(a: Uint8Array | string | number, b: Uint8Array | string | number, what: string): void {
  const norm = (x: Uint8Array | string | number): string => (x instanceof Uint8Array ? toHex(x) : String(x).toLowerCase());

  if (norm(a) !== norm(b)) {
    fail(what + ' differs from the library: ' + norm(a).slice(0, 20) + ' vs ' + norm(b).slice(0, 20));
  }
}

type LibraryOutcome = { kind: 'ok' } | { kind: 'skip' } | { kind: 'throws'; code: string };

function library(run: () => unknown): LibraryOutcome {
  try {
    const r = run();

    return r === null || r === false ? { kind: 'skip' } : { kind: 'ok' };
  } catch (error) {
    return { kind: 'throws', code: error instanceof StealthError ? error.code : 'error' };
  }
}

/** A negative vector: the trace must fail at a check, and the library must agree. */
function negative(t: Trace, v: Omit<Vector, 'steps' | 'expect'>, failed: string | null, kind: 'reject' | 'no-match', lib: LibraryOutcome): Vector {
  if (failed === null) {
    fail(v.id + ' did not fail');
  }

  let expect: Expect;

  if (kind === 'reject') {
    if (lib.kind === 'ok') fail(v.id + ': the library accepted a rejected input');
    expect = { outcome: 'reject', step: failed, ...(lib.kind === 'throws' && lib.code !== 'error' ? { library_error: lib.code } : {}) };
  } else {
    if (lib.kind !== 'skip') fail(v.id + ': the library did not skip (' + JSON.stringify(lib) + ')');
    expect = { outcome: 'no-match', step: failed };
  }

  return { ...v, steps: t.steps, expect };
}

function mismatch(t: Trace, v: Omit<Vector, 'steps' | 'expect'>, correct: string, buggy: string): Vector {
  const a = t.get(correct);
  const b = t.get(buggy);
  const equal = a instanceof Uint8Array && b instanceof Uint8Array ? toHex(a) === toHex(b) : a === b;

  if (equal) {
    fail(v.id + ': the buggy variant gives the same value');
  }

  return { ...v, steps: t.steps, expect: { outcome: 'differs', correct, buggy } };
}

// ---------------------------------------------------------------- hybrid (scheme 3 and draft)

type Built = { vector: Vector; trace: Trace };

function hybridPositive(p: HybridParams, suite: HybridSuite, id: string, description: string, seed: Uint8Array, esk: Uint8Array, m: Uint8Array): Built {
  const t = new Trace();

  t.input('keygen_seed', seed, 'ERC-8441 2.1 (spending_seed || viewing_ec_seed || d || z)');
  t.input('esk', esk, 'ERC-8441 2.4 (fixed for the vector)');
  t.input('m', m, 'FIPS 203 Encaps_internal randomness (fixed for the vector)');
  domains(t, p);

  if (!hybridKeygen(t, p).ok) fail(id + ': keygen failed');
  if (hybridSend(t, p, 'meta_address') !== null) fail(id + ': send failed');
  if (hybridScan(t, p, { ephemeralPubKey: 's.ephemeral_pub_key', viewTag: 's.view_tag', stealthAddress: 's.stealth_address' }) !== null) {
    fail(id + ': scan failed');
  }

  const outputs = {
    meta_address: hex(t.bytes('meta_address')),
    tracking_key: hex(t.bytes('tracking_key')),
    spending_sk: hex(t.bytes('spending_sk')),
    stealth_address: checksummed(t.bytes('s.stealth_address')),
    ephemeral_pub_key: hex(t.bytes('s.ephemeral_pub_key')),
    view_tag: t.get('s.view_tag') as number,
    stealth_sk: hex(t.bytes('r.stealth_sk')),
  };

  // The library must reproduce every output.
  const keys = generateKeys(seed, suite);

  same(keys.metaAddress, outputs.meta_address, id + ' meta_address');
  same(keys.trackingKey, outputs.tracking_key, id + ' tracking_key');

  const sent = generateStealthAddress(keys.metaAddress, { ephemeralSecretKey: esk, encapsulationRandomness: m }, suite);

  same(sent.stealthAddress, outputs.stealth_address, id + ' stealth_address');
  same(sent.ephemeralPubKey, outputs.ephemeral_pub_key, id + ' ephemeral_pub_key');
  same(sent.viewTag, outputs.view_tag, id + ' view_tag');
  same(computeStealthKey(sent.stealthAddress, sent.ephemeralPubKey, keys.trackingKey, keys.masterKey, suite), outputs.stealth_sk, id + ' stealth_sk');

  return { vector: { id, kind: 'positive', description, steps: t.steps, outputs, expect: { outcome: 'match' } }, trace: t };
}

function scanWithLibrary(base: Trace, suite: HybridSuite, ann: { eph: Uint8Array; tag: number; addr: Uint8Array }): LibraryOutcome {
  return library(() =>
    scanAnnouncement(createScanner(base.bytes('tracking_key'), base.bytes('spending_pk'), suite), {
      stealthAddress: ann.addr,
      ephemeralPubKey: ann.eph,
      metadata: Uint8Array.of(ann.tag),
    }),
  );
}

function notOnCurveX(): Uint8Array {
  for (let x = 1n; ; x++) {
    const candidate = cat(Uint8Array.of(0x02), be32(x));
    const t = new Trace();

    t.input('x', candidate);
    if (t.step('ok', 'secp256k1.point_check', ['x']) === false) return candidate;
  }
}

/** Negative and mismatch vectors that share one hybrid base payment. */
function hybridDerived(p: HybridParams, suite: HybridSuite, prefix: string, base: Built, other: Built): Vector[] {
  const out: Vector[] = [];
  const b = base.trace;
  const baseId = base.vector.id;
  const scanAnn = (t: Trace, eph: string, tag: string, addr: string): string | null =>
    hybridScan(t, p, { ephemeralPubKey: eph, viewTag: tag, stealthAddress: addr }, 'n.r.');
  const libScan = (t: Trace, eph: string, tag: string, addr: string): LibraryOutcome =>
    scanWithLibrary(b, suite, { eph: t.bytes(eph), tag: t.get(tag) as number, addr: t.bytes(addr) });

  {
    const t = new Trace(b);

    t.step('n.view_tag_digest', 'bytes.xor_byte', ['s.view_tag_digest'], { index: 0, mask: 1 });
    t.step('n.view_tag', 'byte_at', ['n.view_tag_digest'], { index: 0 });
    const failed = scanAnn(t, 's.ephemeral_pub_key', 'n.view_tag', 's.stealth_address');
    out.push(negative(t, { id: prefix + '/neg/view-tag-mismatch', kind: 'negative', case: 'view-tag-mismatch', base: baseId, description: 'announced view tag differs in the low bit: the scanner skips at the view tag check' }, failed, 'no-match', libScan(t, 's.ephemeral_pub_key', 'n.view_tag', 's.stealth_address')));
  }

  {
    const t = new Trace(b);

    t.step('n.ephemeral_pub_key', 'bytes.xor_byte', ['s.ephemeral_pub_key'], { index: 33 + 500, mask: 1 });
    const failed = scanAnn(t, 'n.ephemeral_pub_key', 's.view_tag', 's.stealth_address');
    out.push(negative(t, { id: prefix + '/neg/ct-tampered', kind: 'negative', case: 'ct-tampered', base: baseId, description: 'one bit of ct flipped: ML-KEM rejects implicitly (pseudorandom ss_pq, no error), so the combined secret changes and the scan skips' }, failed, 'no-match', libScan(t, 'n.ephemeral_pub_key', 's.view_tag', 's.stealth_address')));
  }

  {
    const t = new Trace(b);

    t.input('n.esk_other', label(prefix + '/esk-other'));
    t.step('n.epk_other', 'secp256k1.mul_g', ['n.esk_other']);
    t.step('n.ephemeral_pub_key', 'concat', ['n.epk_other', 's.ct']);
    const failed = scanAnn(t, 'n.ephemeral_pub_key', 's.view_tag', 's.stealth_address');
    out.push(negative(t, { id: prefix + '/neg/epk-substituted', kind: 'negative', case: 'epk-substituted', base: baseId, description: 'epk replaced by another valid point with the same ct: the classical half binds the payment, the scan skips' }, failed, 'no-match', libScan(t, 'n.ephemeral_pub_key', 's.view_tag', 's.stealth_address')));
  }

  {
    const t = new Trace(b);

    t.step('n.ephemeral_pub_key', 'bytes.xor_byte', ['s.ephemeral_pub_key'], { index: 0, mask: 4 });
    const failed = scanAnn(t, 'n.ephemeral_pub_key', 's.view_tag', 's.stealth_address');
    out.push(negative(t, { id: prefix + '/neg/epk-hybrid-prefix', kind: 'negative', case: 'epk-hybrid-prefix', base: baseId, description: 'epk prefix 0x02/0x03 turned into the SEC1 hybrid prefix 0x06/0x07: not a compressed point, the scan skips' }, failed, 'no-match', libScan(t, 'n.ephemeral_pub_key', 's.view_tag', 's.stealth_address')));
  }

  {
    const t = new Trace(b);

    t.input('n.epk_bad', notOnCurveX());
    t.step('n.ephemeral_pub_key', 'concat', ['n.epk_bad', 's.ct']);
    const failed = scanAnn(t, 'n.ephemeral_pub_key', 's.view_tag', 's.stealth_address');
    out.push(negative(t, { id: prefix + '/neg/epk-not-on-curve', kind: 'negative', case: 'epk-not-on-curve', base: baseId, description: 'epk = 0x02 || x for the smallest x with no curve point: the scan skips, it never throws' }, failed, 'no-match', libScan(t, 'n.ephemeral_pub_key', 's.view_tag', 's.stealth_address')));
  }

  {
    const t = new Trace(b);

    t.step('n.ephemeral_pub_key', 'slice', ['s.ephemeral_pub_key'], { start: 0, end: p.ephemeralPubKeyLength - 1 });
    const failed = scanAnn(t, 'n.ephemeral_pub_key', 's.view_tag', 's.stealth_address');
    out.push(negative(t, { id: prefix + '/neg/ephemeral-key-truncated', kind: 'negative', case: 'ephemeral-key-truncated', base: baseId, description: 'epk || ct one byte short: the scan skips on length' }, failed, 'no-match', libScan(t, 'n.ephemeral_pub_key', 's.view_tag', 's.stealth_address')));
  }

  {
    const t = new Trace(b);

    t.step('n.stealth_address', 'bytes.xor_byte', ['s.stealth_address'], { index: 19, mask: 1 });
    const failed = scanAnn(t, 's.ephemeral_pub_key', 's.view_tag', 'n.stealth_address');
    out.push(negative(t, { id: prefix + '/neg/address-substituted', kind: 'negative', case: 'address-substituted', base: baseId, description: 'announced address changed, view tag left correct: the scan passes the view tag and skips at the address check' }, failed, 'no-match', libScan(t, 's.ephemeral_pub_key', 's.view_tag', 'n.stealth_address')));
  }

  {
    // The other recipient's payment, scanned with this recipient's keys.
    const t = new Trace(b);
    const o = other.trace;

    t.input('n.ephemeral_pub_key', o.bytes('s.ephemeral_pub_key'));
    t.input('n.view_tag_byte', Uint8Array.of(o.get('s.view_tag') as number));
    t.step('n.view_tag', 'byte_at', ['n.view_tag_byte'], { index: 0 });
    t.input('n.stealth_address', o.bytes('s.stealth_address'));
    const failed = scanAnn(t, 'n.ephemeral_pub_key', 'n.view_tag', 'n.stealth_address');
    out.push(negative(t, { id: prefix + '/neg/wrong-recipient', kind: 'negative', case: 'wrong-recipient', base: baseId, description: 'payment ' + other.vector.id + ' scanned with the keys of ' + baseId + ': no match' }, failed, 'no-match', libScan(t, 'n.ephemeral_pub_key', 'n.view_tag', 'n.stealth_address')));
  }

  // Sender side: a bad meta-address or esk.
  const send = (t: Trace, meta: string, esk = 'esk'): LibraryOutcome =>
    library(() => generateStealthAddress(t.bytes(meta), { ephemeralSecretKey: t.bytes(esk), encapsulationRandomness: t.bytes('m') }, suite));
  const sendTrace = (t: Trace, meta: string): string | null => hybridSend(t, p, meta, 'n.s.');

  {
    const t = new Trace(b);
    const meta = b.bytes('meta_address');

    t.step('n.meta_1', 'bytes.xor_byte', ['meta_address'], { index: 66, mask: meta[66]! ^ 0xff });
    t.step('n.meta_address', 'bytes.xor_byte', ['n.meta_1'], { index: 67, mask: (meta[67]! & 0x0f) ^ 0x0f });
    const failed = sendTrace(t, 'n.meta_address');
    out.push(negative(t, { id: prefix + '/neg/ek-coefficient-out-of-range', kind: 'negative', case: 'ek-coefficient-out-of-range', base: baseId, description: 'first 12-bit coefficient of ek set to 4095 >= q: the FIPS 203 7.2 check rejects the meta-address' }, failed, 'reject', send(t, 'n.meta_address')));
  }

  {
    const t = new Trace(b);

    t.step('n.meta_address', 'slice', ['meta_address'], { start: 0, end: p.metaAddressLength - 1 });
    const failed = sendTrace(t, 'n.meta_address');
    out.push(negative(t, { id: prefix + '/neg/meta-address-truncated', kind: 'negative', case: 'meta-address-truncated', base: baseId, description: 'meta-address one byte short: rejected on length' }, failed, 'reject', send(t, 'n.meta_address')));
  }

  {
    const t = new Trace(b);

    t.step('n.meta_address', 'bytes.xor_byte', ['meta_address'], { index: 33, mask: 4 });
    const failed = sendTrace(t, 'n.meta_address');
    out.push(negative(t, { id: prefix + '/neg/meta-viewing-key-invalid', kind: 'negative', case: 'meta-viewing-key-invalid', base: baseId, description: 'viewing_pk_ec prefix turned into 0x06/0x07: rejected as not a compressed point' }, failed, 'reject', send(t, 'n.meta_address')));
  }

  return out;
}

/** Keygen rejections, standalone (no base). */
function keygenRejects(p: HybridParams, suite: HybridSuite, prefix: string): Vector[] {
  const s = seedOf(prefix + '/reject');
  const part = (i: number): Uint8Array => s.slice(32 * i, 32 * i + 32);
  const cases: [string, string, Uint8Array][] = [
    ['seed-127-bytes', 'keygen seed of 127 bytes', s.slice(0, 127)],
    ['spending-equals-viewing', 'spending_seed equal to viewing_ec_seed', cat(part(0), part(0), part(2), part(3))],
    ['spending-equals-z', 'spending_seed equal to z', cat(part(0), part(1), part(2), part(0))],
    ['spending-zero', 'spending_seed = 0', cat(new Uint8Array(32), part(1), part(2), part(3))],
    ['viewing-equals-n', 'viewing_ec_seed = n (not below the curve order)', cat(part(0), be32(N), part(2), part(3))],
  ];

  return cases.map(([name, what, seed]) => {
    const t = new Trace();

    t.input('keygen_seed', seed, 'ERC-8441 2.1');
    domains(t, p);
    const r = hybridKeygen(t, p);

    return negative(t, { id: prefix + '/neg/keygen-' + name, kind: 'negative', case: 'keygen-' + name, description: what + ': keygen rejects the seed' }, r.ok ? null : r.failed!, 'reject', library(() => generateKeys(seed, suite)));
  });
}

function eskRejects(p: HybridParams, suite: HybridSuite, prefix: string, base: Built): Vector[] {
  return [
    ['esk-zero', 'esk = 0', new Uint8Array(32)],
    ['esk-equals-n', 'esk = n', be32(N)],
  ].map(([name, what, esk]) => {
    const t = new Trace(base.trace);

    t.input('n.esk', esk as Uint8Array);
    const failed = hybridSend(t, p, 'meta_address', 'n.s.', 'n.esk');
    const lib = library(() => generateStealthAddress(base.trace.bytes('meta_address'), { ephemeralSecretKey: esk as Uint8Array, encapsulationRandomness: base.trace.bytes('m') }, suite));

    return negative(t, { id: prefix + '/neg/' + String(name), kind: 'negative', case: String(name), base: base.vector.id, description: String(what) + ': not a valid scalar, the sender rejects it' }, failed, 'reject', lib);
  });
}

function hybridMismatches(p: HybridParams, prefix: string, base: Built, wrongDomain: string): Vector[] {
  const out: Vector[] = [];
  const b = base.trace;
  const baseId = base.vector.id;
  const toAddress = (t: Trace, ss: string): void => {
    t.step('b.offset_preimage', 'concat', ['ds_offset', ss]);
    t.step('b.offset_base', 'sha256', ['b.offset_preimage']);
    t.step('b.offset', 'scalar.range_check', ['b.offset_base']);
    t.step('b.stealth_pk', 'secp256k1.add_mul_g', ['s.spending_pk', 'b.offset']);
    t.step('b.stealth_pk_uncompressed', 'secp256k1.decompress', ['b.stealth_pk']);
    t.step('b.stealth_address', 'eth.address', ['b.stealth_pk_uncompressed']);
  };
  const variants: [string, string, (t: Trace) => void][] = [
    ['combiner-sha256', 'combiner hashed with SHA-256 instead of SHA3-256', (t) => t.step('b.ss', 'sha256', ['s.combiner_input'])],
    ['combiner-no-domain', 'combiner without the domain separator', (t) => {
      t.step('b.combiner_input', 'concat', ['s.ss_ec', 's.ss_pq', 's.epk', 's.ct', 's.viewing_pk_ec', 's.ek']);
      t.step('b.ss', 'sha3_256', ['b.combiner_input']);
    }],
    ['combiner-secrets-swapped', 'combiner with ss_pq before ss_ec', (t) => {
      t.step('b.combiner_input', 'concat', ['ds_combiner', 's.ss_pq', 's.ss_ec', 's.epk', 's.ct', 's.viewing_pk_ec', 's.ek']);
      t.step('b.ss', 'sha3_256', ['b.combiner_input']);
    }],
    ['combiner-without-ek', 'combiner that does not bind ek', (t) => {
      t.step('b.combiner_input', 'concat', ['ds_combiner', 's.ss_ec', 's.ss_pq', 's.epk', 's.ct', 's.viewing_pk_ec']);
      t.step('b.ss', 'sha3_256', ['b.combiner_input']);
    }],
    ['combiner-ss-pq-only', 'ss_pq used as the payment secret, no hybrid combiner', (t) => {
      t.step('b.ss', 'slice', ['s.ss_pq'], { start: 0 });
    }],
    ['suite-domain-confusion', 'combiner domain of the other suite (' + wrongDomain + ')', (t) => {
      t.step('b.ds_combiner', 'utf8', [], { text: wrongDomain });
      t.step('b.combiner_input', 'concat', ['b.ds_combiner', 's.ss_ec', 's.ss_pq', 's.epk', 's.ct', 's.viewing_pk_ec', 's.ek']);
      t.step('b.ss', 'sha3_256', ['b.combiner_input']);
    }],
  ];

  for (const [name, what, buggy] of variants) {
    const t = new Trace(b);

    buggy(t);
    toAddress(t, 'b.ss');
    out.push(mismatch(t, { id: prefix + '/mis/' + name, kind: 'mismatch', case: name, base: baseId, description: what + ': a different stealth address, funds the recipient never finds' }, 's.stealth_address', 'b.stealth_address'));
  }

  {
    const t = new Trace(b);

    t.step('b.offset_base', 'bytes.reverse', ['s.offset_base']);
    t.step('b.offset', 'scalar.range_check', ['b.offset_base']);
    t.step('b.stealth_pk', 'secp256k1.add_mul_g', ['s.spending_pk', 'b.offset']);
    t.step('b.stealth_pk_uncompressed', 'secp256k1.decompress', ['b.stealth_pk']);
    t.step('b.stealth_address', 'eth.address', ['b.stealth_pk_uncompressed']);
    out.push(mismatch(t, { id: prefix + '/mis/offset-little-endian', kind: 'mismatch', case: 'offset-little-endian', base: baseId, description: 'offset digest read little-endian: a different scalar and address' }, 's.stealth_address', 'b.stealth_address'));
  }

  {
    const t = new Trace(b);

    t.step('b.view_tag_preimage', 'concat', ['ds_offset', 's.ss']);
    t.step('b.view_tag_digest', 'sha256', ['b.view_tag_preimage']);
    t.step('b.view_tag', 'byte_at', ['b.view_tag_digest'], { index: 0 });
    out.push(mismatch(t, { id: prefix + '/mis/view-tag-offset-domain', kind: 'mismatch', case: 'view-tag-offset-domain', base: baseId, description: 'view tag taken from the offset digest instead of its own domain: scanners skip the payment' }, 's.view_tag', 'b.view_tag'));
  }

  {
    const t = new Trace(b);

    t.step('b.stealth_pk_hash', 'keccak256', ['s.stealth_pk']);
    t.step('b.stealth_address', 'slice', ['b.stealth_pk_hash'], { start: 12 });
    out.push(mismatch(t, { id: prefix + '/mis/address-from-compressed-key', kind: 'mismatch', case: 'address-from-compressed-key', base: baseId, description: 'address hashed from the 33-byte compressed key instead of the 64-byte uncompressed key' }, 's.stealth_address', 'b.stealth_address'));
  }

  return out;
}

function offsetPrimitives(prefix: string): Vector[] {
  const out: Vector[] = [];

  for (const [name, base, what] of [
    ['offset-base-zero', new Uint8Array(32), 'base = 0'],
    ['offset-base-n', be32(N), 'base = n'],
    ['offset-base-max', new Uint8Array(32).fill(0xff), 'base = 2^256 - 1'],
  ] as const) {
    const t = new Trace();

    t.input('offset_base', base, 'ERC-8441 1');
    t.step('offset', 'scalar.range_check', ['offset_base'], undefined, 'ERC-8441 1');
    out.push(negative(t, { id: prefix + '/neg/' + name, kind: 'negative', case: name, description: what + ': H(ss) MUST fail the range check, never reduced mod n' }, 'offset', 'reject', library(() => offsetFromBase(base))));
  }

  {
    const t = new Trace();

    t.input('offset_base', be32(N + 5n), 'ERC-8441 1');
    t.step('offset', 'scalar.range_check', ['offset_base'], undefined, 'ERC-8441 1');
    t.step('b.offset', 'scalar.mod_n', ['offset_base']);
    out.push(mismatch(t, { id: prefix + '/mis/offset-reduced-mod-n', kind: 'mismatch', case: 'offset-reduced-mod-n', description: 'base = n + 5: the spec fails the range check (sender draws again, scanner skips); reducing mod n would give offset 5' }, 'offset', 'b.offset'));
  }

  return out;
}

// ---------------------------------------------------------------- scheme 1

function scheme1Positive(id: string, seed: Uint8Array, esk: Uint8Array): Built {
  const t = new Trace();

  t.input('keygen_seed', seed, 'spending_sk || viewing_sk (convention of these vectors)');
  t.input('esk', esk, 'ERC-5564 scheme 1 ephemeral key (fixed for the vector)');
  scheme1Keygen(t);
  if (scheme1Send(t, 'meta_address') !== null) fail(id + ': send failed');
  if (scheme1Scan(t, { ephemeralPubKey: 's.ephemeral_pub_key', viewTag: 's.view_tag', stealthAddress: 's.stealth_address' }) !== null) fail(id + ': scan failed');

  const outputs = {
    meta_address: hex(t.bytes('meta_address')),
    spending_sk: hex(t.bytes('spending_sk')),
    viewing_sk: hex(t.bytes('viewing_sk')),
    stealth_address: checksummed(t.bytes('s.stealth_address')),
    ephemeral_pub_key: hex(t.bytes('s.ephemeral_pub_key')),
    view_tag: t.get('s.view_tag') as number,
    stealth_sk: hex(t.bytes('r.stealth_sk')),
  };

  // Independent scheme 1 implementation (@ephmoney/stealth-receive) must agree.
  const d = s1Derive(outputs.meta_address, esk);

  same(d.stealthAddress, outputs.stealth_address, id + ' stealth_address (stealth-receive)');
  same(d.ephemeralPublicKey, outputs.ephemeral_pub_key, id + ' ephemeral_pub_key (stealth-receive)');
  same(Number.parseInt(d.viewTag, 16), outputs.view_tag, id + ' view_tag (stealth-receive)');
  same(d.sharedHash, t.bytes('s.shared_hash'), id + ' shared_hash (stealth-receive)');
  same(spendPrivateKeyFrom(outputs.spending_sk, d.sharedHash), outputs.stealth_sk, id + ' stealth_sk (stealth-receive)');

  return { vector: { id, kind: 'positive', description: 'ERC-5564 scheme 1 payment ' + id, steps: t.steps, outputs, expect: { outcome: 'match' } }, trace: t };
}

function scheme1Derived(base: Built): Vector[] {
  const out: Vector[] = [];
  const b = base.trace;
  const baseId = base.vector.id;
  const ann = { ephemeralPubKey: 's.ephemeral_pub_key', viewTag: 's.view_tag', stealthAddress: 's.stealth_address' };
  const s1Scan = (pView: Uint8Array, eph: Uint8Array, tag: number): LibraryOutcome => {
    try {
      const r = s1ScanLib({ pView: toHex(pView), ephemeralPublicKey: toHex(eph), expectedTag: tag, pSpend: toHex(b.bytes('spending_sk')) });

      return r.match && r.stealthAddress?.toLowerCase() === checksummed(b.bytes('s.stealth_address')).toLowerCase() ? { kind: 'ok' } : { kind: 'skip' };
    } catch {
      return { kind: 'skip' };
    }
  };

  {
    const t = new Trace(b);

    t.step('n.shared_hash', 'bytes.xor_byte', ['s.shared_hash'], { index: 0, mask: 1 });
    t.step('n.view_tag', 'byte_at', ['n.shared_hash'], { index: 0 });
    const failed = scheme1Scan(t, { ...ann, viewTag: 'n.view_tag' }, 'viewing_sk', 'n.r.');
    out.push(negative(t, { id: 's1/neg/view-tag-mismatch', kind: 'negative', case: 'view-tag-mismatch', base: baseId, description: 'announced view tag differs in the low bit: skip' }, failed, 'no-match', s1Scan(b.bytes('viewing_sk'), b.bytes('s.ephemeral_pub_key'), t.get('n.view_tag') as number)));
  }

  {
    const t = new Trace(b);

    t.input('n.viewing_sk', label('s1/other-viewing-key'));
    const failed = scheme1Scan(t, ann, 'n.viewing_sk', 'n.r.');
    out.push(negative(t, { id: 's1/neg/wrong-viewing-key', kind: 'negative', case: 'wrong-viewing-key', base: baseId, description: 'scanned with another viewing key: no match' }, failed, 'no-match', s1Scan(t.bytes('n.viewing_sk'), b.bytes('s.ephemeral_pub_key'), b.get('s.view_tag') as number)));
  }

  {
    const t = new Trace(b);

    t.step('n.ephemeral_pub_key', 'bytes.xor_byte', ['s.ephemeral_pub_key'], { index: 0, mask: 4 });
    const failed = scheme1Scan(t, { ...ann, ephemeralPubKey: 'n.ephemeral_pub_key' }, 'viewing_sk', 'n.r.');
    out.push(negative(t, { id: 's1/neg/epk-hybrid-prefix', kind: 'negative', case: 'epk-hybrid-prefix', base: baseId, description: 'epk with SEC1 hybrid prefix 0x06/0x07: not a compressed point, skip' }, failed, 'no-match', s1Scan(b.bytes('viewing_sk'), t.bytes('n.ephemeral_pub_key'), b.get('s.view_tag') as number)));
  }

  {
    const t = new Trace(b);

    t.input('n.ephemeral_pub_key', notOnCurveX());
    const failed = scheme1Scan(t, { ...ann, ephemeralPubKey: 'n.ephemeral_pub_key' }, 'viewing_sk', 'n.r.');
    out.push(negative(t, { id: 's1/neg/epk-not-on-curve', kind: 'negative', case: 'epk-not-on-curve', base: baseId, description: 'epk = 0x02 || x with no curve point: skip' }, failed, 'no-match', s1Scan(b.bytes('viewing_sk'), t.bytes('n.ephemeral_pub_key'), b.get('s.view_tag') as number)));
  }

  {
    const t = new Trace(b);

    t.step('n.meta_address', 'slice', ['meta_address'], { start: 0, end: 65 });
    const failed = scheme1Send(t, 'n.meta_address', 'n.s.');
    const lib = library(() => s1Derive(toHex(t.bytes('n.meta_address')), b.bytes('esk')));
    out.push(negative(t, { id: 's1/neg/meta-address-65-bytes', kind: 'negative', case: 'meta-address-65-bytes', base: baseId, description: 'meta-address one byte short: rejected on length' }, failed, 'reject', lib));
  }

  const toAddress = (t: Trace, hash: string): void => {
    t.step('b.offset', 'scalar.range_check', [hash]);
    t.step('b.stealth_pk', 'secp256k1.add_mul_g', ['s.spending_pk', 'b.offset']);
    t.step('b.stealth_pk_uncompressed', 'secp256k1.decompress', ['b.stealth_pk']);
    t.step('b.stealth_address', 'eth.address', ['b.stealth_pk_uncompressed']);
  };

  for (const [name, what, buggy] of [
    ['shared-point-uncompressed', 's_h = keccak256 of the 65-byte uncompressed shared point', (t: Trace) => {
      t.step('b.shared_point', 'secp256k1.ecdh_uncompressed', ['esk', 's.viewing_pk']);
      t.step('b.shared_hash', 'keccak256', ['b.shared_point']);
    }],
    ['shared-point-x-only', 's_h = keccak256 of the 32-byte x coordinate only', (t: Trace) => {
      t.step('b.shared_point', 'secp256k1.ecdh_x', ['esk', 's.viewing_pk']);
      t.step('b.shared_hash', 'keccak256', ['b.shared_point']);
    }],
    ['shared-hash-sha256', 's_h = SHA-256 instead of keccak256', (t: Trace) => {
      t.step('b.shared_hash', 'sha256', ['s.shared_point']);
    }],
  ] as const) {
    const t = new Trace(b);

    buggy(t);
    toAddress(t, 'b.shared_hash');
    out.push(mismatch(t, { id: 's1/mis/' + name, kind: 'mismatch', case: name, base: baseId, description: what + ': ERC-5564 writes s_h = h(s) without pinning the point encoding, and implementations that differ here pay addresses the other side never finds' }, 's.stealth_address', 'b.stealth_address'));
  }

  return out;
}

// ---------------------------------------------------------------- files

export type SpecTraceFile = Record<string, unknown> & { vectors: Vector[] };

function file(header: Record<string, unknown>, vectors: Vector[]): SpecTraceFile {
  return {
    $schema: './schema.json',
    format: FORMAT,
    ...header,
    ops: 'conformance/spec-trace/ops.ts (reference semantics) and conformance/spec-trace/README.md',
    generated_by: 'erc8441-ts conformance/spec-trace/generate.ts',
    counts: {
      positive: vectors.filter((v) => v.kind === 'positive').length,
      negative: vectors.filter((v) => v.kind === 'negative').length,
      mismatch: vectors.filter((v) => v.kind === 'mismatch').length,
    },
    vectors,
  };
}

export function buildScheme3(): SpecTraceFile {
  const conf = (r: string, i: number): [Uint8Array, Uint8Array] => [conformanceLabel('esk/' + r + '/' + i), conformanceLabel('m/' + r + '/' + i)];
  const mine = (r: string, i: number): [Uint8Array, Uint8Array] => [label('s3/esk/' + r + '/' + i), label('s3/m/' + r + '/' + i)];
  const pay = (id: string, seed: Uint8Array, [esk, m]: [Uint8Array, Uint8Array], note: string): Built =>
    hybridPositive(P_SCHEME3, SCHEME_3, 's3/pos/' + id, 'schemeId 3 payment ' + id + ': ' + note, seed, esk, m);
  const positives: Built[] = [
    ...[0, 1, 2, 3].map((i) => pay('A-' + i, seedA, conf('A', i), 'recipient V3-09, randomness of conformance/generated.json paymentsA[' + i + ']')),
    pay('B-0', seedB, conf('B', 0), 'recipient B of conformance/generated.json, its paymentB'),
    pay('B-1', seedB, mine('B', 1), 'recipient B, new randomness'),
    ...['C', 'D'].flatMap((r) => [0, 1].map((i) => pay(r + '-' + i, seedOf('s3/' + r), mine(r, i), 'recipient ' + r + ' from fixed labels'))),
  ];
  const [a0] = positives;
  const b0 = positives[4]!;

  return file({
    scheme: 3,
    status: 'normative',
    suite: { scheme_id: 3, name: 'ERC-8441 schemeId 3', parameter_set: 'ML-KEM-1024', combiner_domain: P_SCHEME3.combinerDomain, meta_address_length: 1634, ephemeral_pub_key_length: 1601 },
    description: 'ERC-8441 schemeId 3 (secp256k1 ECDH + ML-KEM-1024): every intermediate value of keygen, send, scan and the one-time key. A-0 to A-3 and B-0 are the payments of conformance/generated.json.',
  }, [
    ...positives.map((p) => p.vector),
    ...hybridDerived(P_SCHEME3, SCHEME_3, 's3', a0!, b0),
    ...eskRejects(P_SCHEME3, SCHEME_3, 's3', a0!),
    ...keygenRejects(P_SCHEME3, SCHEME_3, 's3'),
    ...offsetPrimitives('s3'),
    ...hybridMismatches(P_SCHEME3, 's3', a0!, DRAFT_1024_DOMAIN),
  ]);
}

export function buildScheme1(): SpecTraceFile {
  const positives = ['R1', 'R2', 'R3'].flatMap((r) =>
    [0, 1].map((i) => scheme1Positive('s1/pos/' + r + '-' + i, cat(label('s1/' + r + '/spending'), label('s1/' + r + '/viewing')), label('s1/esk/' + r + '/' + i))),
  );

  return file({
    scheme: 1,
    status: 'normative',
    suite: { scheme_id: 1, name: 'ERC-5564 schemeId 1', curve: 'secp256k1', shared_secret_encoding: '33-byte SEC1 compressed point, hashed with keccak256', meta_address_length: 66, ephemeral_pub_key_length: 33 },
    description: 'ERC-5564 schemeId 1 (classical secp256k1 with view tags), the baseline ERC-8441 extends. Hashing the 33-byte compressed shared point follows the common implementations (cross-checked here against @ephmoney/stealth-receive); the mismatch vectors cover the other encodings.',
  }, [...positives.map((p) => p.vector), ...scheme1Derived(positives[0]!)]);
}

export function buildDraft1024(scheme3A0Meta: Uint8Array, scheme3A0Eph: Uint8Array): SpecTraceFile {
  const pay = (r: string, seed: Uint8Array): Built =>
    hybridPositive(P1024, DRAFT_1024_SUITE, 'mlkem1024/pos/' + r + '-0', 'DRAFT ML-KEM-1024 suite payment to recipient ' + r, seed, label('mlkem1024/esk/' + r), label('mlkem1024/m/' + r));
  const positives = [pay('A', seedA), pay('B', seedB), pay('C', seedOf('s3/C')), pay('D', seedOf('s3/D'))];
  const a = positives[0]!;
  const derived = hybridDerived(P1024, DRAFT_1024_SUITE, 'mlkem1024', a, positives[1]!).filter((v) =>
    ['view-tag-mismatch', 'ct-tampered', 'ephemeral-key-truncated', 'wrong-recipient', 'ek-coefficient-out-of-range', 'meta-address-truncated'].includes(v.case!),
  );
  const cross: Vector[] = [];

  {
    const t = new Trace(a.trace);

    t.input('n.ephemeral_pub_key', scheme3A0Eph);
    const failed = hybridScan(t, P1024, { ephemeralPubKey: 'n.ephemeral_pub_key', viewTag: 's.view_tag', stealthAddress: 's.stealth_address' }, 'n.r.');
    cross.push(negative(t, { id: 'mlkem1024/neg/scheme3-announcement', kind: 'negative', case: 'scheme3-announcement', base: a.vector.id, description: 'a 1121-byte schemeId 3 epk || ct (s3/pos/A-0) given to the ML-KEM-1024 scanner: skipped on length, never decapsulated' }, failed, 'no-match', scanWithLibrary(a.trace, DRAFT_1024_SUITE, { eph: scheme3A0Eph, tag: a.trace.get('s.view_tag') as number, addr: a.trace.bytes('s.stealth_address') })));
  }

  {
    const t = new Trace(a.trace);

    t.input('n.meta_address', scheme3A0Meta);
    const failed = hybridSend(t, P1024, 'n.meta_address', 'n.s.');
    cross.push(negative(t, { id: 'mlkem1024/neg/scheme3-meta-address', kind: 'negative', case: 'scheme3-meta-address', base: a.vector.id, description: 'a 1250-byte schemeId 3 meta-address given to the ML-KEM-1024 sender: rejected on length (entries are unambiguous by length)' }, failed, 'reject', library(() => generateStealthAddress(scheme3A0Meta, { ephemeralSecretKey: a.trace.bytes('esk'), encapsulationRandomness: a.trace.bytes('m') }, DRAFT_1024_SUITE))));
  }

  return file({
    scheme: null,
    status: 'draft',
    draft_note: 'DRAFT. Not part of ERC-8441 and not a registered ERC-5564 schemeId. Proposed on Ethereum Magicians (topic 29923, post 25): ML-KEM-1024 as an additional suite under the next free schemeId with its own domain separator; offset and 1-byte view tag rules unchanged. Values change if the final suite differs.',
    suite: { scheme_id: null, scheme_id_note: 'unassigned (next free ERC-5564 schemeId)', name: 'DRAFT hybrid suite, ML-KEM-1024', parameter_set: 'ML-KEM-1024', combiner_domain: DRAFT_1024_DOMAIN, meta_address_length: 1634, ephemeral_pub_key_length: 1601 },
    description: 'Same procedure as schemeId 3 with ML-KEM-1024 (FIPS 203 category 5) and its own combiner domain. Recipients A to D use the same seeds as scheme3.json.',
  }, [...positives.map((p) => p.vector), ...derived, ...cross, ...hybridMismatches(P1024, 'mlkem1024', a, P768.combinerDomain).filter((v) => v.case === 'suite-domain-confusion')]);
}

/** All files, as the exact text written to disk. */
export function buildAll(): Record<string, string> {
  const s3 = buildScheme3();
  // Cross-suite length-rejection fixtures using the legacy 1250B / 1121B ML-KEM-768 sizes.
  const t768 = new Trace();
  domains(t768, P768.combinerDomain);
  t768.input('keygen_seed', seedA);
  hybridKeygen(t768, P768, 'keygen_seed');
  t768.input('esk', conformanceLabel('esk/A/0'));
  t768.input('m', conformanceLabel('m/A/0'));
  hybridSend(t768, P768, 'meta_address', 's.');
  const files = {
    'scheme1.json': buildScheme1(),
    'scheme3.json': s3,
    'mlkem1024-draft.json': buildDraft1024(t768.bytes('meta_address'), t768.bytes('s.ephemeral_pub_key')),
  };

  return Object.fromEntries(Object.entries(files).map(([name, f]) => [name, JSON.stringify(f, null, 1) + '\n']));
}
