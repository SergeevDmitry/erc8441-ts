import { ml_kem1024, ml_kem768 } from '@noble/post-quantum/ml-kem.js';

import { assertLength } from './bytes.ts';
import { CT_LENGTH, EK_LENGTH, KEM_SEED_LENGTH, SHARED_SECRET_LENGTH } from './constants.ts';
import { StealthError } from './errors.ts';

/**
 * A KEM backend for the hybrid scheme. The scheme only needs a deterministic keygen from a fixed
 * length seed (so the tracking key can hold the seed), encapsulation, implicit-rejection
 * decapsulation, an encapsulation key check, and a 32-byte shared secret. Every length is fixed per
 * backend, which keeps the combiner input free of length prefixes.
 */
export interface Kem {
  /** Human-readable name, e.g. `ML-KEM-768`. Informational, not on the wire. */
  readonly name: string;
  /** HPKE KEM identifier (IANA registry), e.g. `0x0041` for ML-KEM-768. Informational, not on the wire. */
  readonly hpkeKemId: number;
  /** Length of the keygen seed held in the tracking key (`d || z` for ML-KEM). */
  readonly seedLength: number;
  readonly encapsulationKeyLength: number;
  readonly decapsulationKeyLength: number;
  readonly ciphertextLength: number;
  /** Must be 32 for the hybrid combiner. */
  readonly sharedSecretLength: number;
  /** Length of the fixed encapsulation randomness accepted for test vectors only. */
  readonly encapsulationRandomnessLength: number;
  /** The backend's public key input check (FIPS 203 section 7.2 for ML-KEM). Never throws. */
  isValidEncapsulationKey(ek: Uint8Array): boolean;
  /** Deterministic keygen from `seedLength` bytes. */
  keygen(seed: Uint8Array): { ek: Uint8Array; dk: Uint8Array };
  /** Encapsulate to a checked `ek`. Pass `randomness` only in tests. */
  encapsulate(ek: Uint8Array, randomness?: Uint8Array): { ct: Uint8Array; ss: Uint8Array };
  /** Decapsulate a well-formed `ct`. Must reject implicitly (pseudorandom `ss`, no error). */
  decapsulate(ct: Uint8Array, dk: Uint8Array): Uint8Array;
}

/** `q` of FIPS 203. */
const Q = 3329;
const POLY_BYTES = 384;

type NobleMlKem = typeof ml_kem768;

/**
 * FIPS 203 section 7.2 input check for an ML-KEM encapsulation key with module rank `k`:
 * `384k + 32` bytes, and every 12-bit coefficient of the first `384k` bytes is below q (the
 * `ByteEncode12(ByteDecode12(x)) = x` round trip).
 */
function mlKemEkCheck(ek: Uint8Array, k: number): boolean {
  if (!(ek instanceof Uint8Array) || ek.length !== POLY_BYTES * k + 32) {
    return false;
  }

  for (let poly = 0; poly < k; poly++) {
    const base = poly * POLY_BYTES;

    for (let i = 0; i < POLY_BYTES; i += 3) {
      const b0 = ek[base + i]!;
      const b1 = ek[base + i + 1]!;
      const b2 = ek[base + i + 2]!;

      if ((b0 | ((b1 & 0x0f) << 8)) >= Q || ((b1 >> 4) | (b2 << 4)) >= Q) {
        return false;
      }
    }
  }

  return true;
}

/** Build a {@link Kem} for an ML-KEM parameter set of FIPS 203. */
function mlKem(name: string, hpkeKemId: number, k: number, ciphertextLength: number, impl: NobleMlKem): Kem {
  const encapsulationKeyLength = POLY_BYTES * k + 32;
  const decapsulationKeyLength = 768 * k + 96;
  const label = name;

  const kem: Kem = {
    name,
    hpkeKemId,
    seedLength: 64,
    encapsulationKeyLength,
    decapsulationKeyLength,
    ciphertextLength,
    sharedSecretLength: 32,
    encapsulationRandomnessLength: 32,
    isValidEncapsulationKey: (ek) => mlKemEkCheck(ek, k),
    keygen(seed) {
      assertLength(seed, 64, `${label} seed (d || z)`);

      const { publicKey, secretKey } = impl.keygen(seed);

      return { ek: publicKey, dk: secretKey };
    },
    encapsulate(ek, randomness) {
      if (!mlKemEkCheck(ek, k)) {
        throw new StealthError('invalid-encapsulation-key', 'ek fails the FIPS 203 encapsulation key check');
      }

      const { cipherText, sharedSecret } = impl.encapsulate(ek, randomness);

      return { ct: cipherText, ss: sharedSecret };
    },
    decapsulate(ct, dk) {
      assertLength(ct, ciphertextLength, `${label} ciphertext`);
      assertLength(dk, decapsulationKeyLength, `${label} decapsulation key`);

      const ss = impl.decapsulate(ct, dk);

      assertLength(ss, 32, `${label} shared secret`);

      return ss;
    },
  };

  return Object.freeze(kem);
}

/** ML-KEM-768 (FIPS 203 category 3). Shipped as a second backend (formerly ERC-8441 draft schemeId 3). */
export const ML_KEM_768: Kem = mlKem('ML-KEM-768', 0x0041, 3, 1088, ml_kem768);

/** ML-KEM-1024 (FIPS 203 category 5). The KEM of ERC-8441 `schemeId` 3 (PR #2410). */
export const ML_KEM_1024: Kem = mlKem('ML-KEM-1024', 0x0042, 4, 1568, ml_kem1024);

// The schemeId 3 constants and the ML-KEM-1024 backend must agree.
if (
  ML_KEM_1024.encapsulationKeyLength !== EK_LENGTH ||
  ML_KEM_1024.ciphertextLength !== CT_LENGTH ||
  ML_KEM_1024.seedLength !== KEM_SEED_LENGTH ||
  ML_KEM_1024.sharedSecretLength !== SHARED_SECRET_LENGTH
) {
  throw new Error('ML-KEM-1024 backend does not match the schemeId 3 constants');
}

/** ML-KEM-1024 encapsulation key check (schemeId 3). */
export function isValidEncapsulationKey(ek: Uint8Array): boolean {
  return ML_KEM_1024.isValidEncapsulationKey(ek);
}

export function assertEncapsulationKey(ek: Uint8Array, kem: Kem = ML_KEM_1024): void {
  if (!kem.isValidEncapsulationKey(ek)) {
    throw new StealthError('invalid-encapsulation-key', 'ek fails the FIPS 203 encapsulation key check');
  }
}

/** `ML-KEM.KeyGen_internal(d, z)` from the 64-byte seed `d || z`. `dk` is the expanded key. */
export function kemKeygen(seed: Uint8Array, kem: Kem = ML_KEM_1024): { ek: Uint8Array; dk: Uint8Array } {
  return kem.keygen(seed);
}

/**
 * `ML-KEM.Encaps(ek)`. Pass `m` only in tests: it selects `Encaps_internal(ek, m)`, which pins
 * `ct` and `ss_pq` for the conformance vectors.
 */
export function kemEncapsulate(ek: Uint8Array, m?: Uint8Array, kem: Kem = ML_KEM_1024): { ct: Uint8Array; ssPq: Uint8Array } {
  const { ct, ss } = kem.encapsulate(ek, m);

  return { ct, ssPq: ss };
}

/** `ML-KEM.Decaps(dk, ct)`. Never fails on a well-formed `ct`: ML-KEM rejects implicitly. */
export function kemDecapsulate(ct: Uint8Array, dk: Uint8Array, kem: Kem = ML_KEM_1024): Uint8Array {
  assertLength(ct, kem.ciphertextLength, `${kem.name} ciphertext`);

  return kem.decapsulate(ct, dk);
}
