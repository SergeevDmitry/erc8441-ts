import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { fromHex, toHex } from '../src/bytes.ts';
import {
  canonicalSigHash,
  encodeLeanSphincsVerifierInput,
  HEGOTA_PROOF_FLOOR_GAS_PER_BYTE,
  hegotaProtocolProofFloorGas,
  LEANSPHINCS_DEVNET1_PK_BYTES,
  LEANSPHINCS_DEVNET1_SIGNATURE_BYTES,
  LEANSPHINCS_INPUT_LENGTH,
  LEANSPHINCS_PK_LENGTH,
  LEANSPHINCS_SIG_LENGTH,
  LEANSPHINCS_VERIFIER,
  parseLeanSphincsVerifierInput,
  PROTOCOL_VERIFIER_LEANSPHINCS,
  PROTOCOL_VERIFIER_LEANSPHINCS_GAS,
  PROTOCOL_VERIFIER_SECP256K1,
  protocolProofFloorGas,
  SECP256K1_INPUT_LENGTH,
  SECP256K1_VERIFIER,
  TX_FRAME_FLOOR_PER_BYTE,
  TX_FRAME_INTRINSIC,
  TX_FRAME_PROOF_FLOOR_PER_BYTE,
  TX_PER_FRAME,
  wideSigHash,
} from '../src/index.ts';

type TxHashVector = {
  name: string;
  rawTransaction: string;
  signingPreimage: string;
  sigHash: string;
  wideSigHash: string;
  txHash: string;
  payloadHash: string;
  proofs: unknown[];
};

const txVectors: TxHashVector[] = JSON.parse(
  readFileSync(new URL('./vectors/hegota-devnet1-tx-hash.json', import.meta.url), 'utf8'),
);

describe('Hegota devnet-1 (tests-hegota-devnet@v1.0.0, commit 370d8cba) vector cross-checks', () => {
  it('wideSigHash and canonicalSigHash match all 12 official transaction_hash_vectors.json preimage cases', () => {
    expect(txVectors.length).toBe(13);
    const withPreimage = txVectors.filter((v) => typeof v.signingPreimage === 'string');
    expect(withPreimage.length).toBe(12);
    for (const v of withPreimage) {
      const preimage = fromHex(v.signingPreimage);
      const wide = wideSigHash(preimage);
      const canon = canonicalSigHash(preimage);

      expect(wide.length, v.name).toBe(40);
      expect(canon.length, v.name).toBe(32);
      expect(toHex(wide), v.name).toBe(v.wideSigHash.toLowerCase());
      expect(toHex(canon), v.name).toBe(v.sigHash.toLowerCase());
      expect(toHex(canon), v.name).toBe(v.txHash.toLowerCase());
    }
  });

  it('protocol verifier addresses, gas costs, and proof floor match bogota/vm/gas.py', () => {
    expect(SECP256K1_VERIFIER).toBe('0x00000000000000000000000000000000000081a1');
    expect(LEANSPHINCS_VERIFIER).toBe('0x00000000000000000000000000000000000081a3');
    expect(SECP256K1_INPUT_LENGTH).toBe(131);
    expect(LEANSPHINCS_INPUT_LENGTH).toBe(6854);
    expect(TX_FRAME_INTRINSIC).toBe(12_000);
    expect(TX_PER_FRAME).toBe(475);
    expect(TX_FRAME_FLOOR_PER_BYTE).toBe(64);
    expect(TX_FRAME_PROOF_FLOOR_PER_BYTE).toBe(48);
    expect(PROTOCOL_VERIFIER_SECP256K1).toBe(3_000);
    expect(PROTOCOL_VERIFIER_LEANSPHINCS).toBe(23_500);
    expect(protocolProofFloorGas(LEANSPHINCS_SIG_LENGTH)).toBe(48 * 6772);
    expect(protocolProofFloorGas(LEANSPHINCS_SIG_LENGTH)).toBe(325_056);
    expect(LEANSPHINCS_DEVNET1_PK_BYTES).toBe(40);
    expect(LEANSPHINCS_DEVNET1_SIGNATURE_BYTES).toBe(6772);
    expect(HEGOTA_PROOF_FLOOR_GAS_PER_BYTE).toBe(48);
    expect(PROTOCOL_VERIFIER_LEANSPHINCS_GAS).toBe(23_500);
    expect(hegotaProtocolProofFloorGas(6772)).toBe(325_056);
  });

  it('round-trips a 6854-byte leanSPHINCS verifier input with k||m prefix and full 40B PK', () => {
    const pk = Uint8Array.from({ length: LEANSPHINCS_PK_LENGTH }, (_, i) => (i + 1) & 0xff);
    const msg = wideSigHash(fromHex(txVectors[0]!.signingPreimage));
    const sig = Uint8Array.from({ length: LEANSPHINCS_SIG_LENGTH }, (_, i) => (i * 31) & 0xff);
    const encoded = encodeLeanSphincsVerifierInput(pk, msg, sig);
    expect(encoded.length).toBe(6854);
    expect(encoded[0]).toBe(40);
    expect(encoded[1]).toBe(40);
    expect(parseLeanSphincsVerifierInput(encoded)).toEqual({ pk, msg, sig });
  });
});
