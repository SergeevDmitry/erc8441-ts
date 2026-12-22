import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { CT_LENGTH, EK_LENGTH, META_ADDRESS_LENGTH, EPHEMERAL_PUBKEY_LENGTH } from '../src/constants.ts';
import { ML_KEM_1024, ML_KEM_768 } from '../src/kem.ts';
import {
  DEFAULT_PQ_FRAME_SCHEME,
  LEANSPHINCS160_PK_LENGTH,
  LEANSPHINCS160_SIG_LENGTH,
  LEANSPHINCS_PK_LENGTH,
  LEANSPHINCS_SIG_LENGTH,
  MLDSA44_PK_LENGTH,
  MLDSA44_SIG_LENGTH,
  MLDSA65_PK_LENGTH,
  MLDSA65_SIG_LENGTH,
  PQ_FRAME_SCHEMES,
} from '../src/eip8141.ts';
import { viewTag } from '../src/offset.ts';

// docs/SECURITY-LEVEL-160.md scores parameter sets by their sizes. If a constant moves, the table is stale.
const doc = readFileSync(new URL('../docs/SECURITY-LEVEL-160.md', import.meta.url), 'utf8');

describe('160-bit security table matches the code', () => {
  it('ML-KEM-1024 sizes behind schemeId 3 (PR #2410)', () => {
    expect(EK_LENGTH).toBe(1568);
    expect(CT_LENGTH).toBe(1568);
    expect(ML_KEM_1024.encapsulationKeyLength).toBe(EK_LENGTH);
    expect(ML_KEM_1024.ciphertextLength).toBe(CT_LENGTH);
    expect(META_ADDRESS_LENGTH).toBe(33 + 33 + EK_LENGTH);
    expect(EPHEMERAL_PUBKEY_LENGTH).toBe(33 + CT_LENGTH);
  });

  it('ML-KEM-1024 cost vs ML-KEM-768 in row 3 (ek, ct, meta-address and ephemeralPubKey)', () => {
    expect(ML_KEM_768.encapsulationKeyLength).toBe(1184);
    expect(ML_KEM_768.ciphertextLength).toBe(1088);
    expect(ML_KEM_1024.encapsulationKeyLength - ML_KEM_768.encapsulationKeyLength).toBe(384);
    expect(ML_KEM_1024.ciphertextLength - ML_KEM_768.ciphertextLength).toBe(480);
    expect(33 + 33 + ML_KEM_1024.encapsulationKeyLength).toBe(1634);
    expect(33 + ML_KEM_1024.ciphertextLength).toBe(1601);
    for (const s of ['1568 B (+384 vs 1184)', '1568 B (+480 vs 1088)', '1634 B', '1601 B']) expect(doc).toContain(s);
  });

  it('row 12: ML-DSA-44 sizes (the below-160 set we still target)', () => {
    expect(MLDSA44_PK_LENGTH).toBe(1312);
    expect(MLDSA44_SIG_LENGTH).toBe(2420);
  });

  it('row 13: leanSPHINCS constants are the 144-bit set (18-byte hashes), not the 160-bit one', () => {
    expect(LEANSPHINCS_PK_LENGTH).toBe(36);
    expect(LEANSPHINCS_PK_LENGTH / 2 * 8).toBe(144);
    expect(LEANSPHINCS_SIG_LENGTH).toBe(5646);
    expect(doc).toContain('36-byte pk, 5646-byte signature');
  });

  it('rows 12 and 13 status: 160-bit sets are the default, the old ones are opt-in', () => {
    expect(DEFAULT_PQ_FRAME_SCHEME).toBe('leansphincs-160');
    expect(LEANSPHINCS160_PK_LENGTH / 2 * 8).toBe(160);
    expect(LEANSPHINCS160_SIG_LENGTH).toBe(6772);
    expect(MLDSA65_PK_LENGTH - MLDSA44_PK_LENGTH).toBe(640);
    expect(MLDSA65_SIG_LENGTH - MLDSA44_SIG_LENGTH).toBe(889);
    expect(PQ_FRAME_SCHEMES['ml-dsa-44'].meets160).toBe(false);
    expect(PQ_FRAME_SCHEMES.leansphincs.meets160).toBe(false);
    for (const s of ['pk 1952 B (+640)', 'signature 3309 B (+889)', '40-byte pk, 6772-byte signature', 'allowBelow160']) expect(doc).toContain(s);
    const note = readFileSync(new URL('../docs/SCHEME3-160.md', import.meta.url), 'utf8');
    expect(note).toContain('30775/6');
    expect(note).not.toMatch(/[\u2013\u2014]/);
  });

  it('rows 7 and 8: a 20-byte address gives 160-bit preimage and 80-bit collision', () => {
    const addressBits = 20 * 8;
    expect(addressBits).toBe(160);
    expect(addressBits / 2).toBe(80);
  });

  it('row 6: the view tag is one byte', () => {
    const tag = viewTag(new Uint8Array(32));
    expect(Number.isInteger(tag) && tag >= 0 && tag <= 255).toBe(true);
  });

  it('every component row has a verdict', () => {
    const rows = doc.split('\n').filter((l) => /^\| \d+ \|/.test(l));
    expect(rows.length).toBe(15);
    for (const r of rows) expect(r).toMatch(/\*\*(Meets|Below|Not applicable)/);
  });
});
