#!/usr/bin/env node
/**
 * verify-pins.mjs — offline pin and invariant check for erc8441-ts.
 *
 * Checks:
 *  1. Canonical CREATE2 singletons (ERC-5564 Announcer, ERC-6538 Registry) and schemeId = 3.
 *  2. ERC-8441 domain separators (DS_COMBINER, DS_OFFSET, DS_VIEW_TAG) and byte-length pins.
 *  3. Announcement event topic keccak256("Announcement(uint256,address,address,bytes,bytes)").
 *  4. Runtime dependency lockfile integrity (package.json vs package-lock.json).
 *  5. OVERVIEW.md indexes every test file under tests/.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import console from 'node:console';
import process from 'node:process';
import { fileURLToPath, URL } from 'node:url';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';

const root = fileURLToPath(new URL('..', import.meta.url));
const readText = (p) => readFileSync(join(root, p), 'utf8');

const results = [];
let failed = false;

function check(name, ok, detail) {
  results.push({ name, ok, detail });
  if (!ok) failed = true;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}: ${detail}`);
}

function extractConst(src, name) {
  const re = new RegExp('export const ' + name + '\\s*=\\s*[\x27"]([^\x27"]+)[\x27"]');
  const m = src.match(re);
  return m ? m[1] : null;
}

function extractNumConst(src, name) {
  const re = new RegExp('export const ' + name + '\\s*=\\s*([0-9_]+)');
  const m = src.match(re);
  return m ? Number(m[1].replaceAll('_', '')) : null;
}

const c = readText('src/constants.ts');
const EXPECTED_ANNOUNCER = '0x55649E01B5Df198D18D95b5cc5051630cfD45564';
const EXPECTED_REGISTRY = '0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538';
const EXPECTED_TOPIC = '0x' + bytesToHex(keccak_256(utf8ToBytes('Announcement(uint256,address,address,bytes,bytes)')));

check('erc5564-announcer', extractConst(c, 'ANNOUNCER') === EXPECTED_ANNOUNCER, EXPECTED_ANNOUNCER);
check('erc6538-registry', extractConst(c, 'REGISTRY') === EXPECTED_REGISTRY, EXPECTED_REGISTRY);
check('scheme-id', extractNumConst(c, 'SCHEME_ID') === 3, String(extractNumConst(c, 'SCHEME_ID')));
check('announcement-topic', EXPECTED_TOPIC === '0x5f0eab8057630ba7676c49b4f21a0231414e79474595be8e4c432fbf6bf0f4e7', EXPECTED_TOPIC);

const expectedDs = {
  DS_COMBINER: 'pq-stealth/hybrid-payment/v1',
  DS_OFFSET: 'pq-stealth/offset/v1',
  DS_VIEW_TAG: 'pq-stealth/view-tag/v1',
};
for (const [k, v] of Object.entries(expectedDs)) {
  const got = extractConst(c, k);
  check(`domain-sep/${k}`, got === v, got ?? 'missing');
}

const expectedLens = {
  SCALAR_LENGTH: 32,
  POINT_LENGTH: 33,
  EK_LENGTH: 1568,
  CT_LENGTH: 1568,
  KEM_SEED_LENGTH: 64,
  SHARED_SECRET_LENGTH: 32,
  META_ADDRESS_LENGTH: 1634,
  EPHEMERAL_PUBKEY_LENGTH: 1601,
  KEYGEN_SEED_LENGTH: 128,
  TRACKING_KEY_LENGTH: 96,
};
for (const [k, v] of Object.entries(expectedLens)) {
  const got = extractNumConst(c, k);
  check(`length/${k}`, got === v, String(got));
}

const pkg = JSON.parse(readText('package.json'));
const lock = JSON.parse(readText('package-lock.json'));
const lockPkgs = lock.packages ?? {};
for (const [dep, range] of Object.entries(pkg.dependencies ?? {})) {
  const entry = lockPkgs[`node_modules/${dep}`];
  const resolved = entry?.version ?? null;
  const hasIntegrity = typeof entry?.integrity === 'string' && entry.integrity.startsWith('sha512-');
  check(`dep/${dep}`, Boolean(resolved && hasIntegrity), `range=${range} lock=${resolved} integrity=${hasIntegrity}`);
}

function walkTests(dir, out = []) {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) walkTests(full, out);
    else if (name.endsWith('.test.ts')) out.push(relative(root, full).replaceAll('\\', '/'));
  }
  return out.sort();
}

const overview = readText('OVERVIEW.md');
const testFiles = walkTests(join(root, 'tests'));
const missingInOverview = testFiles.filter((f) => !overview.includes(f));
check('overview-test-coverage', missingInOverview.length === 0, `${testFiles.length} test files indexed (missing: ${missingInOverview.length})`);

const passed = results.filter((r) => r.ok).length;
if (failed) {
  console.error(`verify-pins: FAIL (${passed}/${results.length} checks passed)`);
  process.exit(1);
}
console.log(`verify-pins: OK (${passed}/${results.length} checks passed)`);
