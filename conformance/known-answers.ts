/**
 * Builds tests/vectors/scheme3-known-answers.json: language-neutral known-answer vectors for
 * ERC-8441 scheme 3 (issue #15). Seed and fixed randomness in, expected stealth address,
 * ephemeralPubKey, view tag and one-time private key out.
 *
 * Regenerate with `npm run known-answers`. The output is deterministic: running it again gives a
 * byte-identical file, and tests/known-answers.test.ts checks that.
 *
 * Recipients A and B and their payments are the ones in conformance/generated.json (same seeds,
 * same esk and m labels), so the two files agree. Recipients C, D and E are derived from fixed
 * labels under their own domain.
 */
import { fileURLToPath } from 'node:url';

import { checkKnownAnswersComplete, runGenerator, writeAtomic } from './complete.ts';

import { sha256 } from '@noble/hashes/sha2.js';
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils.js';

import { fromHex, toHex } from '../src/bytes.ts';
import { computeStealthKey, generateKeys, generateStealthAddress } from '../src/index.ts';
import section2 from '../tests/vectors/section-2.json' with { type: 'json' };

export const KNOWN_ANSWERS_PATH: URL = new URL('../tests/vectors/scheme3-known-answers.json', import.meta.url);

export type KnownAnswer = {
  id: string;
  recipient: string;
  seed: string;
  metaAddress: string;
  trackingKey: string;
  spendingKey: string;
  esk: string;
  m: string;
  stealthAddress: string;
  ephemeralPubKey: string;
  viewTag: number;
  stealthKey: string;
};

export type KnownAnswerFile = {
  version: 1;
  scheme: 'ERC-8441 scheme 3 (schemeId 3, ML-KEM-1024 + secp256k1)';
  generatedBy: string;
  encoding: string;
  vectors: KnownAnswer[];
};

// Same domain as conformance/generate.ts, so A and B match conformance/generated.json.
const conformanceLabel = (s: string): Uint8Array => sha256(utf8ToBytes(`erc8441-conformance/v1/${s}`));
// Own domain for the extra recipients.
const kaLabel = (s: string): Uint8Array => sha256(utf8ToBytes(`erc8441-known-answers/v1/${s}`));

const seedFrom = (label: (s: string) => Uint8Array, name: string): Uint8Array =>
  concatBytes(label(`${name}/0`), label(`${name}/1`), label(`${name}/2`), label(`${name}/3`));

function vector(id: string, recipient: string, seed: Uint8Array, esk: Uint8Array, m: Uint8Array): KnownAnswer {
  const keys = generateKeys(seed);
  const g = generateStealthAddress(keys.metaAddress, { ephemeralSecretKey: esk, encapsulationRandomness: m });
  const sk = computeStealthKey(g.stealthAddress, g.ephemeralPubKey, keys.trackingKey, keys.masterKey);

  return {
    id,
    recipient,
    seed: toHex(seed),
    metaAddress: toHex(keys.metaAddress),
    trackingKey: toHex(keys.trackingKey),
    spendingKey: toHex(keys.masterKey),
    esk: toHex(esk),
    m: toHex(m),
    stealthAddress: g.stealthAddress,
    ephemeralPubKey: toHex(g.ephemeralPubKey),
    viewTag: g.viewTag,
    stealthKey: toHex(sk),
  };
}

export function buildKnownAnswers(): KnownAnswerFile {
  const seedA = fromHex(section2.vectors['V3-09'].given.keygen_seed);
  const seedB = seedFrom(conformanceLabel, 'B');
  const vectors: KnownAnswer[] = [];

  for (let i = 0; i < 8; i++) {
    vectors.push(vector(`KA-A${i}`, 'A', seedA, conformanceLabel(`esk/A/${i}`), conformanceLabel(`m/A/${i}`)));
  }
  vectors.push(vector('KA-B0', 'B', seedB, conformanceLabel('esk/B/0'), conformanceLabel('m/B/0')));
  for (const r of ['C', 'D', 'E']) {
    vectors.push(vector(`KA-${r}0`, r, seedFrom(kaLabel, r), kaLabel(`esk/${r}/0`), kaLabel(`m/${r}/0`)));
  }

  return {
    version: 1,
    scheme: 'ERC-8441 scheme 3 (schemeId 3, ML-KEM-1024 + secp256k1)',
    generatedBy: 'erc8441-ts conformance/known-answers.ts',
    encoding: 'byte strings are 0x-prefixed lowercase hex; stealthAddress is EIP-55 checksummed; viewTag is an integer 0..255',
    vectors,
  };
}

export const serializeKnownAnswers = (file: KnownAnswerFile): string => JSON.stringify(file, null, 1) + '\n';

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  runGenerator(() => {
    const text = serializeKnownAnswers(buildKnownAnswers());
    checkKnownAnswersComplete(text);
    writeAtomic(KNOWN_ANSWERS_PATH, text);
    console.log('wrote tests/vectors/scheme3-known-answers.json');
  });
}
