import { ml_dsa44, ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { Keccak, keccak_256, shake256 } from '@noble/hashes/sha3.js';

import { assertLength, concatBytes } from './bytes.ts';
import { StealthError } from './errors.ts';

/**
 * EXPERIMENTAL. ML-DSA-44 proof frames for the draft EIP "ML-DSA-44 Protocol Verifier"
 * (ethereum/EIPs PR 12902, requires EIP-8141). The EIP is a Draft and has no number yet; the
 * verifier address is a provisional devnet assignment and its gas is TBD. Nothing here is on any
 * network. ERC-8441 stealth spends are still authorized by secp256k1 keys: this module does not
 * make the spend path post-quantum, it only builds and checks the bytes such a frame would carry.
 */

/** Provisional devnet address of `MLDSA44_VERIFIER` in PR 12902 (`address(0x81a4)`). */
export const MLDSA44_VERIFIER: `0x${string}` = '0x00000000000000000000000000000000000081a4';
/** FIPS 204 ML-DSA-44 `pkEncode` length. */
export const MLDSA44_PK_LENGTH = 1312;
/** FIPS 204 ML-DSA-44 `sigEncode` length. */
export const MLDSA44_SIG_LENGTH = 2420;
/** `pk || sig`, the proof of an ML-DSA-44 proof frame. */
export const MLDSA44_PROOF_LENGTH = 3732;
/** Verifier input: `key (32) || msg (32) || proof (3732)`. */
export const MLDSA44_INPUT_LENGTH: number = 64 + MLDSA44_PROOF_LENGTH;

export type Mldsa44FrameProof = PqFrameProof;

/** A post-quantum proof frame: claim key and proof bytes (full 40-byte pk + 6772-byte sig for leanSPHINCS; keccak256(pk) + pk||sig for ML-DSA). */
export type PqFrameProof = {
  /** Claim key: full 40-byte `pk` for leanSPHINCS (Hegota devnet-1), or 32-byte `keccak256(pk)` for ML-DSA. */
  key: Uint8Array;
  /** Proof bytes: 6772-byte signature for leanSPHINCS (Hegota devnet-1), or `pk || sig` (3732 B) for ML-DSA-44. */
  proof: Uint8Array;
};

/**
 * Builds the claim key and proof for an EIP-8141 proof frame targeting `MLDSA44_VERIFIER`.
 * Checks only lengths, as the verifier does: every byte string of the right length decodes, and
 * signature validity (hints, norm of z, c~) is decided by verification, not here.
 */
export function buildMldsa44FrameProof(pk: Uint8Array, sig: Uint8Array): Mldsa44FrameProof {
  // Same claim key rule as leanSPHINCS: see pqClaimKey. Naming ML-DSA-44 is the explicit below-160 opt-in.
  return buildPqFrameProof('ml-dsa-44', pk, sig, { allowBelow160: true });
}

/** `key || msg || proof`, the input the protocol verifier evaluates. `msg` is 32 bytes (zero = canonical sig hash). */
export function encodeMldsa44VerifierInput(key: Uint8Array, msg: Uint8Array, proof: Uint8Array): Uint8Array {
  assertLength(key, 32, 'claim key');
  assertLength(msg, 32, 'msg');
  assertLength(proof, MLDSA44_PROOF_LENGTH, 'ML-DSA-44 proof');

  return concatBytes(key, msg, proof);
}

/**
 * Splits a proof back into `pk` and `sig`. Throws on any length other than 3732 (the EIP makes a
 * 3731 or 3733 byte proof an invalid transaction).
 */
export function parseMldsa44FrameProof(proof: Uint8Array): { pk: Uint8Array; sig: Uint8Array } {
  assertLength(proof, MLDSA44_PROOF_LENGTH, 'ML-DSA-44 proof');

  return { pk: proof.slice(0, MLDSA44_PK_LENGTH), sig: proof.slice(MLDSA44_PK_LENGTH) };
}

/**
 * Off-chain model of `mldsa44_verifier(input)` from PR 12902: length check, `key == keccak256(pk)`,
 * then pure ML-DSA-44 verify with the empty context over the 32-byte `msg`. Returns false, never
 * throws, on malformed input. Gas (`MLDSA44_VERIFIER_GAS`, TBD) is not modelled. For tests and
 * wallet pre-checks only; the resolution of a zero `msg` to `compute_sig_hash(tx)` is the caller's job.
 */
export function mldsa44VerifierModel(input: Uint8Array): boolean {
  if (!(input instanceof Uint8Array) || input.length !== MLDSA44_INPUT_LENGTH) return false;

  const key = input.subarray(0, 32);
  const msg = input.subarray(32, 64);
  const pk = input.subarray(64, 64 + MLDSA44_PK_LENGTH);
  const sig = input.subarray(64 + MLDSA44_PK_LENGTH);
  const expected = keccak_256(pk);

  let diff = 0;
  for (let i = 0; i < 32; i++) diff |= key[i]! ^ expected[i]!;
  if (diff !== 0) return false;

  try {
    return ml_dsa44.verify(sig, msg, pk);
  } catch {
    return false;
  }
}

/** Signs a 32-byte frame message with pure ML-DSA-44 and the empty context, then builds the proof. */
export function signMldsa44Frame(secretKey: Uint8Array, publicKey: Uint8Array, msg: Uint8Array): Mldsa44FrameProof {
  assertLength(msg, 32, 'msg');
  if (!(secretKey instanceof Uint8Array)) throw new StealthError('invalid-key', 'secret key must be bytes');

  return buildMldsa44FrameProof(publicKey, ml_dsa44.sign(msg, secretKey));
}

// ------------------------------------------------------------------ leanSPHINCS and one claim key rule

/** Address of `SECP256K1_VERIFIER` in EIP-8141 / Hegota devnet-1 (`address(0x81a1)`). */
export const SECP256K1_VERIFIER: `0x${string}` = '0x00000000000000000000000000000000000081a1';
/** `SECP256K1_VERIFIER` proof length: `v (1) || r (32) || s (32)` = 65 bytes. */
export const SECP256K1_PROOF_LENGTH = 65;
/** `SECP256K1_VERIFIER` claim length prefix: `k = 32, m = 32`. */
export const SECP256K1_CLAIM_LENGTHS: Readonly<Uint8Array> = Uint8Array.of(32, 32);
/** `SECP256K1_VERIFIER` input length: `k(1) || m(1) || key(32) || msg(32) || proof(65)` = 131 bytes. */
export const SECP256K1_INPUT_LENGTH: number = 2 + 32 + 32 + SECP256K1_PROOF_LENGTH;

/**
 * Address of `LEANSPHINCS_VERIFIER` in EIP-8141 / Hegota devnet-1 (`address(0x81a3)`,
 * `tests-hegota-devnet@v1.0.0`, commit `370d8cba`).
 */
export const LEANSPHINCS_VERIFIER: `0x${string}` = '0x00000000000000000000000000000000000081a3';
/** leanSPHINCS public key: 20-byte `PK.seed` || 20-byte `PK.root` (Hegota devnet-1). */
export const LEANSPHINCS_PK_LENGTH = 40;
/** leanSPHINCS message length: 40 bytes (Hegota devnet-1, matches 40-byte `wideSigHash`). */
export const LEANSPHINCS_MSG_LENGTH = 40;
/** leanSPHINCS signature length in Hegota devnet-1. */
export const LEANSPHINCS_SIG_LENGTH = 6772;
/** Proof of a leanSPHINCS proof frame in Hegota devnet-1: the 6772-byte signature (full 40B PK is in claim key). */
export const LEANSPHINCS_PROOF_LENGTH: number = LEANSPHINCS_SIG_LENGTH;
/** `LEANSPHINCS_VERIFIER` claim length prefix: `k = 40, m = 40` (`0x28, 0x28`). */
export const LEANSPHINCS_CLAIM_LENGTHS: Readonly<Uint8Array> = Uint8Array.of(LEANSPHINCS_PK_LENGTH, LEANSPHINCS_MSG_LENGTH);
/** Verifier input: `k(1) || m(1) || key(40) || msg(40) || signature(6772)` = 6854 bytes. */
export const LEANSPHINCS_INPUT_LENGTH: number =
  2 + LEANSPHINCS_PK_LENGTH + LEANSPHINCS_MSG_LENGTH + LEANSPHINCS_PROOF_LENGTH;

// ------------------------------------------------------------------ 160-bit parameter sets (Magicians 30775)

/**
 * leanSPHINCS 160-bit set (ethereum/lean-sphincs b8baf1b, "Move leanSPHINCS to 20-byte hashes with FORS
 * 17x10", context `leanSPHINCS:160-v1`): 20-byte `PK.seed` || 20-byte `PK.root`. lean-sphincs is under audit.
 */
export const LEANSPHINCS160_PK_LENGTH = 40;
/** leanSPHINCS 160-bit signature: 20 + 17 * 11 * 20 + (904 + 904 + 1204) = 6772 bytes. */
export const LEANSPHINCS160_SIG_LENGTH = 6772;
/** leanSPHINCS 160-bit message length (`MSG_LEN` in lean-sphincs evm/sphincs.py). */
export const LEANSPHINCS160_MSG_LENGTH = 40;
/** Parameter set label of the 160-bit set, as lean-sphincs frames it. */
export const LEANSPHINCS160_CONTEXT = 'leanSPHINCS:160-v1';
/** ML-DSA-65 (FIPS 204, NIST category 3): the smallest ML-DSA set at 160 bits. */
export const MLDSA65_PK_LENGTH = 1952;
export const MLDSA65_SIG_LENGTH = 3309;

/**
 * Post-quantum protocol verifiers whose claim key is `keccak256(pk)` and whose proof is `pk || sig`.
 * `leansphincs` is the set EIP-8141 specifies today (144-bit, 0x81a3), `leansphincs-160` the 160-bit set.
 */
export type PqFrameScheme = 'leansphincs-160' | 'ml-dsa-65' | 'ml-dsa-44' | 'leansphincs';

type PqFrameParams = {
  /** Verifier address, or null while no EIP assigns one (the 160-bit sets today). */
  verifier: `0x${string}` | null;
  pkLength: number;
  sigLength: number;
  /** Classical security level of the parameter set, in bits. */
  securityBits: number;
  /** Whether the set reaches the 160-bit target of Magicians 30775. */
  meets160: boolean;
};

/** One table, so every scheme shares one claim key rule and one proof layout. */
export const PQ_FRAME_SCHEMES: Readonly<Record<PqFrameScheme, Readonly<PqFrameParams>>> = Object.freeze({
  'leansphincs-160': Object.freeze({ verifier: LEANSPHINCS_VERIFIER, pkLength: LEANSPHINCS160_PK_LENGTH, sigLength: LEANSPHINCS160_SIG_LENGTH, securityBits: 159, meets160: true }),
  'ml-dsa-65': Object.freeze({ verifier: null, pkLength: MLDSA65_PK_LENGTH, sigLength: MLDSA65_SIG_LENGTH, securityBits: 182, meets160: true }),
  'ml-dsa-44': Object.freeze({ verifier: MLDSA44_VERIFIER, pkLength: MLDSA44_PK_LENGTH, sigLength: MLDSA44_SIG_LENGTH, securityBits: 123, meets160: false }),
  leansphincs: Object.freeze({ verifier: LEANSPHINCS_VERIFIER, pkLength: LEANSPHINCS_PK_LENGTH, sigLength: LEANSPHINCS_SIG_LENGTH, securityBits: 159, meets160: true }),
});

/** The scheme a caller gets when it does not name one: the 160-bit leanSPHINCS set. */
export const DEFAULT_PQ_FRAME_SCHEME: PqFrameScheme = 'leansphincs-160';

/** `allowBelow160: true` is the explicit opt-in for `ml-dsa-44` and the 144-bit `leansphincs` set. */
export type PqFrameOptions = { allowBelow160?: boolean };

function pqParams(scheme: PqFrameScheme, options: PqFrameOptions = {}): Readonly<PqFrameParams> {
  const params = Object.prototype.hasOwnProperty.call(PQ_FRAME_SCHEMES, scheme) ? PQ_FRAME_SCHEMES[scheme] : undefined;

  if (!params) throw new StealthError('invalid-suite', `unknown EIP-8141 proof scheme: ${String(scheme)}`);
  if (!params.meets160 && options.allowBelow160 !== true) {
    throw new StealthError('invalid-suite', `${scheme} is below the 160-bit target (${params.securityBits} bits); pass { allowBelow160: true } to use it`);
  }

  return params;
}

/**
 * The claim key of a post-quantum proof frame: the full 32-byte `keccak256(pk)`, never a 20-byte
 * address. ML-DSA-44 (PR 12902) and leanSPHINCS (EIP-8141 after PR 12912) use the same rule, so a
 * wallet stores one 32-byte id per spend key and tests it with `HASCLAIM(verifier, key, msg)`.
 * The public key length is checked first, so a key of one scheme cannot be passed off as the other.
 */
function isLeanSphincsScheme(scheme: PqFrameScheme): boolean {
  return scheme === 'leansphincs' || scheme === 'leansphincs-160';
}

export function pqClaimKey(scheme: PqFrameScheme, pk: Uint8Array, options: PqFrameOptions = {}): Uint8Array {
  assertLength(pk, pqParams(scheme, options).pkLength, `${scheme} public key`);

  if (isLeanSphincsScheme(scheme)) {
    if (pk.every((b) => b === 0)) throw new StealthError('invalid-key', 'claim key cannot be all zero bytes');
    return pk.slice();
  }
  return keccak_256(pk);
}

/**
 * Claim key and proof for the scheme. Lengths only; validity is the verifier's job.
 * For leanSPHINCS (Hegota devnet-1), `key` is the full 40-byte `pk` and `proof` is the 6772-byte `sig`.
 * For ML-DSA, `key` is `keccak256(pk)` (32 bytes) and `proof` is `pk || sig`.
 */
export function buildPqFrameProof(scheme: PqFrameScheme, pk: Uint8Array, sig: Uint8Array, options: PqFrameOptions = {}): PqFrameProof {
  const { sigLength } = pqParams(scheme, options);
  const key = pqClaimKey(scheme, pk, options);

  assertLength(sig, sigLength, `${scheme} signature`);

  if (isLeanSphincsScheme(scheme)) {
    return { key, proof: sig.slice() };
  }
  return { key, proof: concatBytes(pk, sig) };
}

/**
 * Splits a proof into `pk` and `sig`; throws on any other length.
 * For leanSPHINCS (Hegota devnet-1), the proof is the 6772-byte signature alone (the 40-byte `pk` lives in the
 * claim key), so `pk` is returned empty; use `parseLeanSphincsVerifierInput` to extract `{ pk, msg, sig }` from
 * the full verifier input.
 */
export function parsePqFrameProof(scheme: PqFrameScheme, proof: Uint8Array, options: PqFrameOptions = {}): { pk: Uint8Array; sig: Uint8Array } {
  const { pkLength, sigLength } = pqParams(scheme, options);

  if (isLeanSphincsScheme(scheme)) {
    assertLength(proof, sigLength, `${scheme} proof`);
    return { pk: new Uint8Array(0), sig: proof.slice() };
  }

  assertLength(proof, pkLength + sigLength, `${scheme} proof`);

  return { pk: proof.slice(0, pkLength), sig: proof.slice(pkLength) };
}

/**
 * Encodes verifier input for the scheme.
 * - leanSPHINCS (Hegota devnet-1): `k(40) || m(40) || key(40B pk) || msg(40B) || proof(6772B sig)` = 6854 bytes.
 * - ML-DSA (PR 12902): `key(32) || msg(32) || pk || sig`, checking `key == keccak256(pk)`.
 */
export function encodePqVerifierInput(
  scheme: PqFrameScheme,
  key: Uint8Array,
  msg: Uint8Array,
  proof: Uint8Array,
  options: PqFrameOptions = {},
): Uint8Array {
  if (isLeanSphincsScheme(scheme)) {
    pqParams(scheme, options);
    assertLength(key, LEANSPHINCS_PK_LENGTH, `${scheme} public key`);
    assertLength(msg, LEANSPHINCS_MSG_LENGTH, `${scheme} msg`);
    assertLength(proof, LEANSPHINCS_PROOF_LENGTH, `${scheme} proof`);
    return concatBytes(encodeProofClaim(key, msg), proof);
  }

  assertLength(key, 32, 'claim key');
  assertLength(msg, 32, 'msg');

  const { pk } = parsePqFrameProof(scheme, proof, options);
  const expected = keccak_256(pk);
  let diff = 0;

  for (let i = 0; i < 32; i++) diff |= key[i]! ^ expected[i]!;
  if (diff !== 0) throw new StealthError('key-mismatch', 'claim key is not keccak256(pk) of the proof');

  return concatBytes(key, msg, proof);
}

/** Encodes Hegota devnet-1 `LEANSPHINCS_VERIFIER` input: `0x28 || 0x28 || pk(40) || msg(40) || sig(6772)` (6854 B). */
export function encodeLeanSphincsVerifierInput(pk: Uint8Array, msg: Uint8Array, sig: Uint8Array): Uint8Array {
  return encodePqVerifierInput('leansphincs', pk, msg, sig);
}

/** Parses a 6854-byte Hegota devnet-1 `LEANSPHINCS_VERIFIER` input back into `{ pk, msg, sig }`. */
export function parseLeanSphincsVerifierInput(input: Uint8Array): { pk: Uint8Array; msg: Uint8Array; sig: Uint8Array } {
  assertLength(input, LEANSPHINCS_INPUT_LENGTH, 'leanSPHINCS verifier input');
  if (input[0] !== LEANSPHINCS_PK_LENGTH || input[1] !== LEANSPHINCS_MSG_LENGTH) {
    throw new StealthError(
      'invalid-length',
      `expected leanSPHINCS claim lengths [40, 40], got [${input[0]}, ${input[1]}]`,
    );
  }
  const pk = input.slice(2, 2 + LEANSPHINCS_PK_LENGTH);
  if (pk.every((b) => b === 0)) throw new StealthError('invalid-key', 'claim key cannot be all zero bytes');
  const msgStart = 2 + LEANSPHINCS_PK_LENGTH;
  const proofStart = msgStart + LEANSPHINCS_MSG_LENGTH;
  return {
    pk,
    msg: input.slice(msgStart, proofStart),
    sig: input.slice(proofStart),
  };
}

/** The two leanSPHINCS sets: `leansphincs-160` (default) and the 144-bit `leansphincs` of EIP-8141 today. */
export type LeanSphincsScheme = Extract<PqFrameScheme, 'leansphincs-160' | 'leansphincs'>;

function leanSphincsScheme(scheme: LeanSphincsScheme): LeanSphincsScheme {
  if (scheme !== 'leansphincs-160' && scheme !== 'leansphincs') throw new StealthError('invalid-suite', `not a leanSPHINCS scheme: ${String(scheme)}`);

  return scheme;
}

/**
 * leanSPHINCS proof frame builder. No signing or verification here. Defaults to the 160-bit set (40-byte pk,
 * 6772-byte signature). The 144-bit set that EIP-8141's `LEANSPHINCS_VERIFIER` (0x81a3) checks today needs
 * `{ scheme: 'leansphincs', allowBelow160: true }`.
 */
export function buildLeanSphincsFrameProof(
  pk: Uint8Array,
  sig: Uint8Array,
  options: PqFrameOptions & { scheme?: LeanSphincsScheme } = {},
): PqFrameProof {
  return buildPqFrameProof(leanSphincsScheme(options.scheme ?? 'leansphincs-160'), pk, sig, options);
}

/**
 * The message leanSPHINCS signs inside the verifier: the 32-byte frame `msg` zero padded to the set's
 * `MSG_LEN`. For the 144-bit set that is four zero bytes (`leansphincs_verify(pk, msg + b"\x00" * 4, signature)`
 * in EIP-8141 after PR 12912). For the 160-bit set (`MSG_LEN = 40`) it is eight zero bytes: PROVISIONAL, the
 * same padding rule applied to the new length, until EIP-8141 specifies the 160-bit set.
 */
export function leanSphincsSignedMessage(msg: Uint8Array, options: PqFrameOptions & { scheme?: LeanSphincsScheme } = {}): Uint8Array {
  assertLength(msg, 32, 'msg');

  const scheme = leanSphincsScheme(options.scheme ?? 'leansphincs-160');

  pqParams(scheme, options);

  return concatBytes(msg, new Uint8Array(LEANSPHINCS_MSG_LENGTH - 32));
}

/** Signs a 32-byte frame message with pure ML-DSA-65 and the empty context, then builds the proof. */
export function signMldsa65Frame(secretKey: Uint8Array, publicKey: Uint8Array, msg: Uint8Array): PqFrameProof {
  assertLength(msg, 32, 'msg');
  if (!(secretKey instanceof Uint8Array)) throw new StealthError('invalid-key', 'secret key must be bytes');

  return buildPqFrameProof('ml-dsa-65', publicKey, ml_dsa65.sign(msg, secretKey));
}

/**
 * Off-chain model of an ML-DSA-65 verifier with the same layout as PR 12902 (`key || msg || pk || sig`,
 * claim key `keccak256(pk)`). No EIP assigns an ML-DSA-65 protocol verifier yet. Returns false, never throws.
 */
export function mldsa65VerifierModel(input: Uint8Array): boolean {
  if (!(input instanceof Uint8Array) || input.length !== 64 + MLDSA65_PK_LENGTH + MLDSA65_SIG_LENGTH) return false;

  const key = input.subarray(0, 32);
  const msg = input.subarray(32, 64);
  const pk = input.subarray(64, 64 + MLDSA65_PK_LENGTH);
  const sig = input.subarray(64 + MLDSA65_PK_LENGTH);
  const expected = keccak_256(pk);
  let diff = 0;

  for (let i = 0; i < 32; i++) diff |= key[i]! ^ expected[i]!;
  if (diff !== 0) return false;

  try {
    return ml_dsa65.verify(sig, msg, pk);
  } catch {
    return false;
  }
}

/* ------------------------------------------------------------------ 40-byte leanSPHINCS profile (flag)
 *
 * ethereum/EIPs PRs 12930, 12931 and 12932 (soispoke, open): variable-length claims
 * `k || m || key || msg` with 32 to 64 byte key and msg, a 40-byte extension of the signature hash
 * (`keccak40`: the first 40 output bytes of the Keccak-256 sponge over the same preimage), and a
 * leanSPHINCS verifier that checks the 40-byte message without padding. Off by default: the default
 * profile stays `pad8` (32-byte msg || 8 zero bytes). Pass `{ profile: 'sighash40' }` to opt in.
 */

/** `pad8`: today's provisional rule (32-byte msg || 8 zero bytes). `sighash40`: EIPs PR 12931/12932. */
export type LeanSphincs40Profile = 'pad8' | 'sighash40';
export const LEANSPHINCS40_DEFAULT_PROFILE: LeanSphincs40Profile = 'sighash40';

/**
 * Hegota devnet-1 40-byte frame signature hash (`compute_frame_signature_hash_40`):
 * `SHAKE256(signingPreimage, 40)` where `signingPreimage = 0x06 || rlp(elided_tx)`.
 */
export function wideSigHash(signingPreimage: Uint8Array): Uint8Array {
  if (!(signingPreimage instanceof Uint8Array) || signingPreimage.length === 0) {
    throw new StealthError('invalid-abi', 'signing preimage must be non-empty bytes');
  }
  return shake256(signingPreimage, { dkLen: 40 });
}

/**
 * Hegota devnet-1 canonical 32-byte frame signature hash & transaction hash:
 * the first 32 bytes of `wideSigHash(signingPreimage)`.
 */
export function canonicalSigHash(signingPreimage: Uint8Array): Uint8Array {
  return wideSigHash(signingPreimage).slice(0, 32);
}

/**
 * `keccak40(preimage)`: Keccak-f[1600], rate 136, domain byte 0x01, first 40 squeezed bytes. The first
 * 32 bytes are exactly `keccak256(preimage)`, so no extra permutation is needed.
 */
export function keccak40(preimage: Uint8Array): Uint8Array {
  return new Keccak(136, 0x01, 40).update(preimage).digest();
}

/**
 * The 40-byte message the 160-bit leanSPHINCS verifier checks.
 * - `pad8` (default): `msg` is the 32-byte frame message, zero padded to 40 bytes.
 * - `sighash40` (flag): `sigHash40` is the 40-byte signature hash (`keccak40` of the signing preimage),
 *   used as is. A 32-byte digest is refused: padding it would keep every collision of the digest.
 */
export function leanSphincs160Message(input: { profile?: LeanSphincs40Profile; msg?: Uint8Array; sigHash40?: Uint8Array }): Uint8Array {
  const profile = input.profile ?? LEANSPHINCS40_DEFAULT_PROFILE;

  if (profile === 'pad8') {
    if (!input.msg) throw new StealthError('invalid-length', 'pad8 profile needs the 32-byte msg');
    return leanSphincsSignedMessage(input.msg, { scheme: 'leansphincs-160' });
  }
  if (profile !== 'sighash40') throw new StealthError('invalid-suite', `unknown leanSPHINCS 40-byte profile: ${String(profile)}`);
  if (!input.sigHash40) throw new StealthError('invalid-length', 'sighash40 profile needs the 40-byte signature hash');
  assertLength(input.sigHash40, LEANSPHINCS160_MSG_LENGTH, 'sigHash40');

  return input.sigHash40.slice();
}

/** `claim = k || m || key || msg` (EIPs PR 12930): key and msg 32 to 64 bytes, key not all zero. */
export function encodeProofClaim(key: Uint8Array, msg: Uint8Array): Uint8Array {
  for (const [name, v] of [['key', key], ['msg', msg]] as const) {
    if (v.length < 32 || v.length > 64) throw new StealthError('invalid-length', `claim ${name} must be 32 to 64 bytes`);
  }
  if (key.every((b) => b === 0)) throw new StealthError('invalid-key', 'claim key cannot be all zero bytes');

  return concatBytes(Uint8Array.of(key.length, msg.length), key, msg);
}

/** `claim_length(data)` of EIPs PR 12930. Throws where the EIP's asserts fail. */
export function proofClaimLength(data: Uint8Array): number {
  if (data.length < 2) throw new StealthError('invalid-length', 'claim shorter than its two length bytes');
  const k = data[0]!;
  const m = data[1]!;

  if (k < 32 || k > 64 || m < 32 || m > 64) throw new StealthError('invalid-length', 'claim lengths must be 32 to 64');
  if (data.length < 2 + k + m) throw new StealthError('invalid-length', 'claim truncated');
  if (data.subarray(2, 2 + k).every((b) => b === 0)) throw new StealthError('invalid-key', 'claim key cannot be all zero bytes');

  return 2 + k + m;
}

/**
 * `resolve_claim(data, sig_hash_40)` of EIPs PR 12931: a msg of exactly 32 or 40 zero bytes stands for the
 * signature hash of that length; every other msg (also all-zero of other lengths) is literal.
 */
export function resolveProofClaim(data: Uint8Array, sigHash40: Uint8Array): Uint8Array {
  assertLength(sigHash40, 40, 'sigHash40');
  const end = proofClaimLength(data);
  const start = 2 + data[0]!;
  const m = data[1]!;

  if ((m === 32 || m === 40) && data.subarray(start, end).every((b) => b === 0)) {
    return concatBytes(data.slice(0, start), sigHash40.slice(0, m));
  }

  return data.slice(0, end);
}

/* ------------------------------------------------------------------ Proof-elided hashes & fail-closed verifier guard
 *
 * ethereum/EIPs PR 12882 (soispoke, merged 2026-12-19): proof-elided transaction and signature hash preimage
 * (`ELIDED_FLAG = 0x40`, eliding proof bytes to `claim || uint32be(len(proof))`, rejecting `ELIDED_FLAG` on
 * incoming wire frames) + Ethereum Magicians EIP-8141 #215 (ernestognw & bernalli): fail-closed PROOF-frame
 * verifier guard blocking raw ERC-7913 (`0x024ad318`) and boolean non-reverting verifiers.
 */

/** EIP-8141 frame transaction type byte (`0x06`). */
export const FRAME_TX_TYPE = 0x06;
/** EIP-8141 atomic batch flag (bit 2, `0x04`); valid with `DEFAULT` and `SENDER` modes. */
export const ATOMIC_BATCH_FLAG = 0x04;
/** EIP-8141 elided proof data flag (bit 6, `0x40`); valid with no mode on wire frames, set only in elided preimages. */
export const ELIDED_FLAG = 0x40;
/** ERC-7913 `verify(bytes,bytes32,bytes)` 4-byte selector; returns a magic value without reverting on invalid proofs. */
export const ERC7913_VERIFY_SELECTOR: `0x${string}` = '0x024ad318';

/** EIP-8141 frame execution modes. */
export type Eip8141FrameMode = 'DEFAULT' | 'VERIFY' | 'SENDER' | 'PROOF';

/** Semantics descriptor for a contract wired as an EIP-8141 PROOF-frame verifier. */
export type ProofVerifierSemantics = {
  address: `0x${string}`;
  /** Must be true: EIP-8141 PROOF frames treat any non-reverting call as a valid proof. */
  revertsOnInvalid: boolean;
  /** Optional 4-byte function selector if the verifier is called via ABI dispatch. */
  selector?: `0x${string}`;
  /** True when the verifier signals failure by returning `false` instead of reverting. */
  returnsBoolean?: boolean;
};

const VALID_WIRE_FLAG_MASK: Readonly<Record<Eip8141FrameMode, number>> = Object.freeze({
  DEFAULT: 0x07, // bits 0-1 (approval scope) | bit 2 (ATOMIC_BATCH_FLAG)
  VERIFY: 0x03, // bits 0-1 (approval scope)
  SENDER: 0x07, // bits 0-1 (approval scope) | bit 2 (ATOMIC_BATCH_FLAG)
  PROOF: 0x00, // no flags valid on wire PROOF frames
});

/**
 * Validates EIP-8141 frame flags received on the wire (EIPs PR 12882).
 * Rejects `ELIDED_FLAG (0x40)`, reserved bits (3..5 and 7+), and mode-incompatible flags across all modes.
 */
export function validateWireFrameFlags(mode: Eip8141FrameMode, flags: number): void {
  if (!Object.prototype.hasOwnProperty.call(VALID_WIRE_FLAG_MASK, mode)) {
    throw new StealthError('invalid-abi', `unknown EIP-8141 frame mode: ${String(mode)}`);
  }
  if (!Number.isInteger(flags) || flags < 0 || flags > 0xff) {
    throw new StealthError('invalid-abi', `wire frame flags must be an integer in 0..255, got ${String(flags)}`);
  }
  if ((flags & ELIDED_FLAG) !== 0) {
    throw new StealthError('invalid-abi', 'ELIDED_FLAG (0x40) is forbidden on incoming wire frames');
  }
  if ((flags & 0xb8) !== 0) {
    throw new StealthError('invalid-abi', `reserved EIP-8141 frame flag bits set: 0x${flags.toString(16)}`);
  }
  const allowed = VALID_WIRE_FLAG_MASK[mode];
  if ((flags & ~allowed) !== 0) {
    throw new StealthError('invalid-abi', `frame flags 0x${flags.toString(16)} are not valid for mode ${mode}`);
  }
}

/**
 * Elides raw proof bytes for EIP-8141 / Hegota devnet-1 proof-elided hashing:
 * `k (1) || m (1) || key (k) || msg (m) || uint32be(proof.length)` (where 32 <= k, m <= 64 and key is non-zero).
 * Never embeds raw proof bytes, so same-length proof substitutions preserve the digest while any length change
 * alters the trailing 4-byte big-endian length commitment.
 */
export function elideProofFrameData(key: Uint8Array, msg: Uint8Array, proof: Uint8Array): Uint8Array {
  const claim = encodeProofClaim(key, msg);
  if (!(proof instanceof Uint8Array)) {
    throw new StealthError('invalid-length', 'proof must be bytes');
  }
  if (proof.length > 0xffffffff) {
    throw new StealthError('invalid-length', `proof length exceeds uint32 max: ${proof.length}`);
  }

  const lenBe = new Uint8Array(4);
  const view = new DataView(lenBe.buffer);
  view.setUint32(0, proof.length, false);

  return concatBytes(claim, lenBe);
}

function assertRlpListPayload(rlpElidedPayload: Uint8Array): void {
  if (!(rlpElidedPayload instanceof Uint8Array) || rlpElidedPayload.length === 0) {
    throw new StealthError('invalid-abi', 'RLP elided payload must be non-empty bytes');
  }
  if (rlpElidedPayload[0]! < 0xc0) {
    throw new StealthError('invalid-abi', `RLP elided payload must start with a list prefix (>= 0xc0), got 0x${rlpElidedPayload[0]!.toString(16)}`);
  }
}

/**
 * Builds the EIP-8141 proof-elided transaction hash preimage: `0x06 || rlp(elided)`.
 * Structurally disjoint from `eip8141ElidedSigPreimage` (`0x06 || 0x00 || rlp(elided)`) because every valid RLP
 * list begins with a byte >= 0xc0 and never 0x00.
 */
export function eip8141ElidedTxPreimage(rlpElidedPayload: Uint8Array): Uint8Array {
  assertRlpListPayload(rlpElidedPayload);
  return concatBytes(Uint8Array.of(FRAME_TX_TYPE), rlpElidedPayload);
}

/**
 * Builds the Hegota devnet-1 EIP-8141 proof-elided signature hash preimage: `0x06 || rlp(elided)`.
 * Hashed with `SHAKE256(..., 40)` for `wideSigHash` (first 32 bytes = `sigHash` = `txHash`).
 */
export function eip8141ElidedSigPreimage(rlpElidedPayload: Uint8Array): Uint8Array {
  assertRlpListPayload(rlpElidedPayload);
  return concatBytes(Uint8Array.of(FRAME_TX_TYPE), rlpElidedPayload);
}

/**
 * Fail-closed guard for contracts wired into EIP-8141 PROOF frames (Magicians EIP-8141 #215).
 * PROOF frames treat any non-reverting execution as a valid proof, so raw ERC-7913 (`0x024ad318`) or boolean
 * verifiers fail open on invalid signatures and must be wrapped in a reverting adapter.
 */
export function assertRevertingProofVerifier(verifier: ProofVerifierSemantics): void {
  if (!/^0x[0-9a-fA-F]{40}$/.test(verifier.address)) {
    throw new StealthError('invalid-abi', `invalid PROOF verifier address: ${String(verifier.address)}`);
  }
  if (verifier.selector !== undefined && verifier.selector.toLowerCase() === ERC7913_VERIFY_SELECTOR) {
    throw new StealthError(
      'unpinned-verifier',
      `raw ERC-7913 verifier (${ERC7913_VERIFY_SELECTOR}) at ${verifier.address} does not revert on invalid signatures; wrap it in a reverting PROOF-frame adapter`,
    );
  }
  if (verifier.returnsBoolean === true) {
    throw new StealthError(
      'unpinned-verifier',
      `boolean non-reverting verifier at ${verifier.address} fails open in EIP-8141 PROOF frames; wrap it in a reverting adapter`,
    );
  }
  if (verifier.revertsOnInvalid !== true) {
    throw new StealthError(
      'unpinned-verifier',
      `PROOF verifier at ${verifier.address} must revert on invalid proofs (revertsOnInvalid must be true)`,
    );
  }
}


/* ------------------------------------------------------------------ Default keyed account & gas caps
 *
 * ethereum/EIPs PR 12975 (merged 2026-12-21): delegate to the default code (0xef0101 || DEFAULT_ACCOUNT)
 * with a verifier and 32..64 byte key packed into 2 or 3 consecutive storage slots starting at KEY_SLOT,
 * and 1-byte default-code selectors 0x00 (SET_DELEGATE), 0x01 (SET_KEY), 0x02 (VOUCH).
 *
 * ethereum/EIPs PR 12999 (merged 2026-12-21): two-tier frame transaction gas caps:
 *   max_execution_gas = max(frame_tx_intrinsic_gas + total_frame_execution_gas, calldata_floor_gas) <= 16_777_216
 *   max_gas = max_execution_gas + total_frame_state_gas <= 4_294_967_295
 */

/** Reserved address representing the EIP-8141 default code (address(0x8141), PR 12975). */
export const DEFAULT_ACCOUNT: `0x${string}` = '0x0000000000000000000000000000000000008141';
const DEFAULT_ACCOUNT_BYTES = new Uint8Array([
  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x81, 0x41,
]);

/** Starting storage slot for a keyed account's verifier || k || key layout (PR 12975). */
export const KEY_SLOT: `0x${string}` = '0x4cf110af0614b7abfdf5bfd60516d2af6541bc1d8bea938b4179b8d8c495c500';

/** 1-byte default-code selector for set-delegate (PR 12975, replaces legacy 4-byte 0xca5eb5e1). */
export const SET_DELEGATE_SELECTOR = 0x00;
/** Exact calldata length for set-delegate: 1-byte selector || 20-byte delegate. */
export const SET_DELEGATE_DATA_LENGTH = 21;
/** 1-byte default-code selector for set-key (PR 12975). */
export const SET_KEY_SELECTOR = 0x01;
/** Minimum calldata length for set-key: 1-byte selector || 20-byte verifier || 32-byte key. */
export const SET_KEY_MIN_DATA_LENGTH = 53;
/** Maximum calldata length for set-key: 1-byte selector || 20-byte verifier || 64-byte key. */
export const SET_KEY_MAX_DATA_LENGTH = 85;
/** 1-byte default-code selector for vouch (PR 12975). */
export const VOUCH_SELECTOR = 0x02;
/** Exact calldata length for vouch: 1-byte selector || 64-byte payload. */
export const VOUCH_DATA_LENGTH = 65;

/** EIP-7825 execution gas cap for frame transactions (PR 12999). */
export const TX_MAX_GAS_LIMIT = 16_777_216n;
/** EIP-8037 combined execution + state gas cap for frame transactions (PR 12999). */
export const TX_MAX_TOTAL_GAS_LIMIT = 4_294_967_295n;

/** Hegota devnet-1 base intrinsic gas for frame transactions (`TX_FRAME_INTRINSIC`). */
export const TX_FRAME_INTRINSIC = 12_000;
/** Hegota devnet-1 per-frame gas cost (`TX_PER_FRAME`). */
export const TX_PER_FRAME = 475;
/** Hegota devnet-1 calldata floor gas per encoded frame byte (`TX_FRAME_FLOOR_PER_BYTE = 4 * 16`). */
export const TX_FRAME_FLOOR_PER_BYTE = 64;
/** Hegota devnet-1 proof floor gas per proof byte for protocol verifiers 0x81a1 / 0x81a3 (`TX_FRAME_PROOF_FLOOR_PER_BYTE`). */
export const TX_FRAME_PROOF_FLOOR_PER_BYTE = 48;
/** Hegota devnet-1 protocol verifier execution gas for `SECP256K1_VERIFIER` (0x81a1). */
export const PROTOCOL_VERIFIER_SECP256K1 = 3_000;
/** Hegota devnet-1 protocol verifier execution gas for `LEANSPHINCS_VERIFIER` (0x81a3). */
export const PROTOCOL_VERIFIER_LEANSPHINCS = 23_500;

/** Protocol-verifier proof calldata floor gas in Hegota devnet-1 (`48 * proofBytes`). */
export function protocolProofFloorGas(proofBytes: number): number {
  if (!Number.isInteger(proofBytes) || proofBytes < 0) {
    throw new StealthError('invalid-length', `proofBytes must be a non-negative integer, got ${proofBytes}`);
  }
  return TX_FRAME_PROOF_FLOOR_PER_BYTE * proofBytes;
}

function isZeroAddress(addr: Uint8Array): boolean {
  return addr.every((b) => b === 0);
}

function isDefaultAccount(addr: Uint8Array): boolean {
  for (let i = 0; i < 20; i++) {
    if (addr[i] !== DEFAULT_ACCOUNT_BYTES[i]) return false;
  }
  return true;
}

/**
 * Encodes EIP-8141 default-code `SET_DELEGATE` calldata: `0x00 || delegate` (21 bytes).
 * Rejects non-20-byte addresses, the zero address, and `DEFAULT_ACCOUNT` (PR 12975).
 */
export function encodeSetDelegateData(delegate: Uint8Array): Uint8Array {
  assertLength(delegate, 20, 'delegate');
  if (isZeroAddress(delegate)) {
    throw new StealthError('invalid-key', 'set-delegate target cannot be the zero address');
  }
  if (isDefaultAccount(delegate)) {
    throw new StealthError('invalid-key', 'set-delegate target cannot be DEFAULT_ACCOUNT (0x8141)');
  }
  return concatBytes(Uint8Array.of(SET_DELEGATE_SELECTOR), delegate);
}

/**
 * Encodes EIP-8141 default-code `SET_KEY` calldata: `0x01 || verifier || key` (53..85 bytes).
 * Rejects non-20-byte verifier, key lengths outside 32..64 bytes, and all-zero keys (PR 12975).
 */
export function encodeSetKeyData(verifier: Uint8Array, key: Uint8Array): Uint8Array {
  assertLength(verifier, 20, 'verifier');
  if (key.length < 32 || key.length > 64) {
    throw new StealthError('invalid-length', `account key must be 32 to 64 bytes, got ${key.length}`);
  }
  if (key.every((b) => b === 0)) {
    throw new StealthError('invalid-key', 'account key cannot be all zero bytes');
  }
  const out = concatBytes(Uint8Array.of(SET_KEY_SELECTOR), verifier, key);
  if (out.length < SET_KEY_MIN_DATA_LENGTH || out.length > SET_KEY_MAX_DATA_LENGTH) {
    throw new StealthError('invalid-length', `set-key calldata must be 53 to 85 bytes, got ${out.length}`);
  }
  return out;
}

/**
 * Packs `verifier (20B) || k (1B) || key (kB)` into consecutive 32-byte storage words starting at `KEY_SLOT`.
 * Returns 2 words when `32 <= k <= 43` and 3 words when `44 <= k <= 64`, right-padded with zero bytes (PR 12975).
 */
export function packAccountKeySlots(verifier: Uint8Array, key: Uint8Array): Uint8Array[] {
  assertLength(verifier, 20, 'verifier');
  if (key.length < 32 || key.length > 64) {
    throw new StealthError('invalid-length', `account key must be 32 to 64 bytes, got ${key.length}`);
  }
  const slotCount = key.length <= 43 ? 2 : 3;
  const buf = new Uint8Array(slotCount * 32);
  buf.set(verifier, 0);
  buf[20] = key.length;
  buf.set(key, 21);
  const slots: Uint8Array[] = [];
  for (let i = 0; i < slotCount; i++) {
    slots.push(buf.slice(i * 32, (i + 1) * 32));
  }
  return slots;
}

/**
 * Unpacks 2 or 3 consecutive 32-byte storage words starting at `KEY_SLOT` back into `{ verifier, key }`.
 * Mirrors `account_key(account)` in EIP-8141 PR 12975: rejects `k < 32`, `k > 64`, or missing 3rd slot when `k > 43`.
 */
export function unpackAccountKeySlots(slots: readonly Uint8Array[]): { verifier: Uint8Array; key: Uint8Array } {
  if (slots.length < 2 || slots.length > 3) {
    throw new StealthError('invalid-length', `account key requires 2 or 3 storage slots, got ${slots.length}`);
  }
  for (let i = 0; i < slots.length; i++) {
    assertLength(slots[i]!, 32, `KEY_SLOT+${i}`);
  }
  const head = concatBytes(slots[0]!, slots[1]!);
  const verifier = head.slice(0, 20);
  const k = head[20]!;
  if (k < 32 || k > 64) {
    throw new StealthError('invalid-length', `stored account key length must be 32 to 64, got ${k}`);
  }
  if (k > 43) {
    if (slots.length < 3) {
      throw new StealthError('invalid-length', `key length ${k} > 43 requires 3 storage slots, got ${slots.length}`);
    }
    const full = concatBytes(head, slots[2]!);
    return { verifier, key: full.slice(21, 21 + k) };
  }
  return { verifier, key: head.slice(21, 21 + k) };
}

export type FrameGasLimitEntry = {
  execution: bigint;
  state: bigint;
};

export type FrameTxGasLimitInput = {
  intrinsicGas: bigint;
  calldataFloorGas: bigint;
  frames: readonly FrameGasLimitEntry[];
};

export type FrameTxGasLimitCheck = {
  totalFrameExecutionGas: bigint;
  totalFrameStateGas: bigint;
  maxExecutionGas: bigint;
  maxGas: bigint;
};

/**
 * Validates EIP-8141 two-tier transaction gas limits per EIPs PR 12999:
 * 1. `max_execution_gas = max(intrinsicGas + sum(frame.execution), calldataFloorGas) <= TX_MAX_GAS_LIMIT (16_777_216)`
 * 2. `max_gas = max_execution_gas + sum(frame.state) <= TX_MAX_TOTAL_GAS_LIMIT (4_294_967_295)`
 */
export function validateFrameTxGasLimits(input: FrameTxGasLimitInput): FrameTxGasLimitCheck {
  if (input.intrinsicGas < 0n || input.calldataFloorGas < 0n) {
    throw new StealthError('invalid-length', 'gas values must be non-negative');
  }
  let totalFrameExecutionGas = 0n;
  let totalFrameStateGas = 0n;
  for (let i = 0; i < input.frames.length; i++) {
    const f = input.frames[i]!;
    if (f.execution < 0n || f.state < 0n) {
      throw new StealthError('invalid-length', `frame[${i}] gas limits must be non-negative`);
    }
    totalFrameExecutionGas += f.execution;
    totalFrameStateGas += f.state;
  }
  const execPlusIntrinsic = input.intrinsicGas + totalFrameExecutionGas;
  const maxExecutionGas = execPlusIntrinsic >= input.calldataFloorGas ? execPlusIntrinsic : input.calldataFloorGas;
  if (maxExecutionGas > TX_MAX_GAS_LIMIT) {
    throw new StealthError(
      'invalid-length',
      `max_execution_gas (${maxExecutionGas}) exceeds TX_MAX_GAS_LIMIT (${TX_MAX_GAS_LIMIT})`,
    );
  }
  const maxGas = maxExecutionGas + totalFrameStateGas;
  if (maxGas > TX_MAX_TOTAL_GAS_LIMIT) {
    throw new StealthError(
      'invalid-length',
      `max_gas (${maxGas}) exceeds TX_MAX_TOTAL_GAS_LIMIT (${TX_MAX_TOTAL_GAS_LIMIT})`,
    );
  }
  return { totalFrameExecutionGas, totalFrameStateGas, maxExecutionGas, maxGas };
}
