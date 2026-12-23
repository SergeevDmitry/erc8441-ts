/**
 * Deterministic ERC-8441 scheme 3 vector file for the ERC text: writes vectors/scheme3-v1.json in the
 * conformance format (the shape of conformance/generated.json, documented in docs/CONFORMANCE-FORMAT.md)
 * with a sha256 line over its content.
 *
 *   node scripts/gen-vectors.mjs           write vectors/scheme3-v1.json
 *   node scripts/gen-vectors.mjs --check   regenerate in memory and exit 1 unless the file is byte-identical,
 *                                          its sha256 line matches, its conformance part equals conformance/generated.json
 *                                          and its extra part equals tests/vectors/scheme3-known-answers.json
 *
 * All inputs are fixed: recipient A is the V3-09 seed of the ERC's own Section 2 vectors, everything else is
 * sha256("erc8441-conformance/v1/<label>"), the same labels conformance/generate.ts uses. The `extra` part adds
 * what tests/vectors/scheme3-known-answers.json checks beyond the conformance format: B's stealthKey and
 * recipients C, D and E, whose inputs are sha256("erc8441-known-answers/v1/<label>") as in
 * conformance/known-answers.ts. Conformance readers ignore `extra`.
 *
 * Node floor: it imports the TypeScript sources directly, like `npm run conformance`, so it needs type
 * stripping on by default: Node 22.18 or later in the 22 line, or 23.6 or later (24 included). Measured:
 * --check exits 0 on 22.18.0 and 24.0.0 and stops on 20.19.0 and 22.13.0. The package itself keeps its
 * `engines` range (^20.19.0 || ^22.13.0 || >=24): that range is for `dist/`, not for these scripts.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { URL } from 'node:url';
import { Buffer } from 'node:buffer';
import console from 'node:console';
import process from 'node:process';

if (!process.features.typescript) {
  console.error(`scripts/gen-vectors.mjs needs Node with type stripping on by default (22.18 or later, or 23.6 or later); this is ${process.version}`);
  process.exit(2);
}

const { fromHex, toHex } = await import('../src/bytes.ts');
const { computeStealthKey, generateKeys, generateStealthAddress } = await import('../src/index.ts');

const root = new URL('../', import.meta.url);
const OUT = new URL('vectors/scheme3-v1.json', root);
const section2 = JSON.parse(readFileSync(new URL('tests/vectors/section-2.json', root), 'utf8'));
const sha256 = (bytes) => createHash('sha256').update(bytes).digest();
const label = (s) => new Uint8Array(sha256(Buffer.from(`erc8441-conformance/v1/${s}`, 'utf8')));
const kaLabel = (s) => new Uint8Array(sha256(Buffer.from(`erc8441-known-answers/v1/${s}`, 'utf8')));
const seedOf = (lab, name) => concat(lab(`${name}/0`), lab(`${name}/1`), lab(`${name}/2`), lab(`${name}/3`));
const concat = (...parts) => Uint8Array.from(parts.flatMap((p) => [...p]));

function recipient(seed) {
  const k = generateKeys(seed);

  return { seed: toHex(seed), metaAddress: toHex(k.metaAddress), trackingKey: toHex(k.trackingKey), spendingKey: toHex(k.masterKey) };
}

function pay(meta, tag, lab = label) {
  const esk = lab(`esk/${tag}`);
  const m = lab(`m/${tag}`);
  const g = generateStealthAddress(fromHex(meta), { ephemeralSecretKey: esk, encapsulationRandomness: m });

  return { esk: toHex(esk), m: toHex(m), stealthAddress: g.stealthAddress, ephemeralPubKey: toHex(g.ephemeralPubKey), viewTag: g.viewTag };
}

function build() {
  const A = recipient(fromHex(section2.vectors['V3-09'].given.keygen_seed));
  const B = recipient(concat(label('B/0'), label('B/1'), label('B/2'), label('B/3')));
  const paymentsA = Array.from({ length: 8 }, (_, i) => {
    const p = pay(A.metaAddress, `A/${i}`);
    const sk = computeStealthKey(p.stealthAddress, fromHex(p.ephemeralPubKey), fromHex(A.trackingKey), fromHex(A.spendingKey));

    return { ...p, stealthKey: toHex(sk) };
  });
  const paymentB = pay(B.metaAddress, 'B/0');
  const keyOf = (r, p) => toHex(computeStealthKey(p.stealthAddress, fromHex(p.ephemeralPubKey), fromHex(r.trackingKey), fromHex(r.spendingKey)));
  const extra = { paymentBStealthKey: keyOf(B, paymentB), recipients: {}, payments: {} };

  for (const name of ['C', 'D', 'E']) {
    const r = recipient(seedOf(kaLabel, name));
    const p = pay(r.metaAddress, `${name}/0`, kaLabel);

    extra.recipients[name] = r;
    extra.payments[name] = { ...p, stealthKey: keyOf(r, p) };
  }

  const content = { recipients: { A, B }, paymentsA, paymentB, extra };
  const digest = sha256(Buffer.from(JSON.stringify(content), 'utf8')).toString('hex');
  const file = {
    version: 1,
    scheme: 'ERC-8441 scheme 3 (schemeId 3, ML-KEM-1024 + secp256k1)',
    generatedBy: 'erc8441-ts scripts/gen-vectors.mjs',
    format: 'conformance format, see docs/CONFORMANCE-FORMAT.md; byte strings are 0x-prefixed lowercase hex, stealthAddress is EIP-55, viewTag is an integer 0..255',
    inputs: 'recipient A seed = Section 2 vector V3-09 keygen_seed; recipients, paymentsA and paymentB use sha256("erc8441-conformance/v1/<label>") with labels B/0..B/3, esk/A/i, m/A/i, esk/B/0, m/B/0; extra C, D and E use sha256("erc8441-known-answers/v1/<label>") with labels X/0..X/3, esk/X/0, m/X/0',
    extraNote: 'extra is not part of the conformance format: B\'s stealthKey and recipients C, D and E, the values tests/vectors/scheme3-known-answers.json adds (KA-B0, KA-C0, KA-D0, KA-E0)',
    sha256: `sha256(JSON.stringify({ recipients, paymentsA, paymentB, extra })) = ${digest}`,
    ...content,
  };

  return { text: `${JSON.stringify(file, null, 1)}\n`, content, digest };
}

const { text, content, digest } = build();

if (process.argv.includes('--check')) {
  const problems = [];
  let current = '';

  try {
    current = readFileSync(OUT, 'utf8');
  } catch {
    problems.push('vectors/scheme3-v1.json is missing');
  }

  if (current !== '' && current !== text) problems.push('vectors/scheme3-v1.json differs from a fresh generation');

  if (current !== '') {
    const parsed = JSON.parse(current);
    const own = { recipients: parsed.recipients, paymentsA: parsed.paymentsA, paymentB: parsed.paymentB, extra: parsed.extra };
    const line = sha256(Buffer.from(JSON.stringify(own), 'utf8')).toString('hex');

    if (!String(parsed.sha256).endsWith(line)) problems.push('the sha256 line does not match the file content');
  }

  const frozen = JSON.parse(readFileSync(new URL('conformance/generated.json', root), 'utf8'));

  const conformancePart = { recipients: content.recipients, paymentsA: content.paymentsA, paymentB: content.paymentB };

  if (JSON.stringify({ recipients: frozen.recipients, paymentsA: frozen.paymentsA, paymentB: frozen.paymentB }) !== JSON.stringify(conformancePart)) {
    problems.push('the content differs from conformance/generated.json');
  }

  const ka = Object.fromEntries(JSON.parse(readFileSync(new URL('tests/vectors/scheme3-known-answers.json', root), 'utf8')).vectors.map((v) => [v.id, v]));
  const FIELDS = ['seed', 'metaAddress', 'trackingKey', 'spendingKey', 'esk', 'm', 'stealthAddress', 'ephemeralPubKey', 'viewTag', 'stealthKey'];

  if (ka['KA-B0']?.stealthKey !== content.extra.paymentBStealthKey) problems.push('extra.paymentBStealthKey differs from KA-B0.stealthKey');

  for (const name of ['C', 'D', 'E']) {
    const v = ka[`KA-${name}0`];
    const mine = { ...content.extra.recipients[name], ...content.extra.payments[name] };

    for (const f of FIELDS) {
      if (v?.[f] !== mine[f]) problems.push(`extra ${name}.${f} differs from KA-${name}0.${f}`);
    }
  }

  if (problems.length > 0) {
    console.error(problems.join('\n'));
    process.exit(1);
  }

  console.log(`vectors/scheme3-v1.json ok: byte-identical, sha256 ${digest}, equal to conformance/generated.json and tests/vectors/scheme3-known-answers.json`);
} else {
  writeFileSync(OUT, text);
  console.log(`wrote vectors/scheme3-v1.json, sha256 ${digest}`);
}
