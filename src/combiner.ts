import { sha3_256 } from '@noble/hashes/sha3.js';

import { assertLength, concatBytes, utf8ToBytes } from './bytes.ts';
import { POINT_LENGTH, SCALAR_LENGTH } from './constants.ts';
import { SCHEME_3, type HybridSuite } from './suite.ts';

export type CombinerInput = {
  /** `ECDH(esk, viewing_pk_ec).x`, 32 bytes. */
  ssEc: Uint8Array;
  /** KEM shared secret, 32 bytes (ML-KEM-1024 under schemeId 3). */
  ssPq: Uint8Array;
  /** Ephemeral public key, 33 bytes compressed. */
  epk: Uint8Array;
  /** KEM ciphertext as announced, 1568 bytes under schemeId 3. */
  ct: Uint8Array;
  /** Recipient viewing public key, 33 bytes compressed. */
  viewingPublicKey: Uint8Array;
  /** Recipient encapsulation key as registered, 1568 bytes under schemeId 3. */
  encapsulationKey: Uint8Array;
};

/**
 * ERC-8441 section 1.1:
 * `SHA3-256(DS || ss_ec || ss_pq || epk || ct || viewing_pk_ec || ek)`, `DS` first, no length
 * prefixes, full 32-byte output. Every field has a fixed length, which is checked here.
 * `DS` and the KEM field lengths come from the suite (schemeId 3 by default).
 */
export function hybridCombine(input: CombinerInput, suite: HybridSuite = SCHEME_3): Uint8Array {
  const { kem } = suite;

  assertLength(input.ssEc, SCALAR_LENGTH, 'ss_ec');
  assertLength(input.ssPq, kem.sharedSecretLength, 'ss_pq');
  assertLength(input.epk, POINT_LENGTH, 'epk');
  assertLength(input.ct, kem.ciphertextLength, 'ct');
  assertLength(input.viewingPublicKey, POINT_LENGTH, 'viewing public key');
  assertLength(input.encapsulationKey, kem.encapsulationKeyLength, 'encapsulation key');

  return sha3_256(
    concatBytes(
      utf8ToBytes(suite.combinerDomain),
      input.ssEc,
      input.ssPq,
      input.epk,
      input.ct,
      input.viewingPublicKey,
      input.encapsulationKey,
    ),
  );
}
