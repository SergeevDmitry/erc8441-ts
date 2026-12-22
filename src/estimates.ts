/**
 * LeanSPHINCS spend gas estimates for a future PQ-spendable stealth output.
 *
 * These figures are estimates, not measurements from this package. ERC-8441
 * scheme 3 still spends with secp256k1, as the ERC specifies.
 *
 * Source (7 December 2026): qu0b on ethereum/pm issue 2328,
 * https://github.com/ethereum/pm/issues/2328#issuecomment-7478586327
 *
 * Quote: unaggregated, 7,740 B vs 4,660 B leanSPHINCS is ~520k vs ~322k
 * calldata floor gas. The comment does not state a 5.7 kB signature and does
 * not state a 144-bit security level. 5,684 B is a different one-tree
 * leanSPHINCS set. Both sizes qu0b cites belong to the ~128-bit family
 * (the 7,740 B layered set is proved at 127 bits). A 144-bit figure appears
 * in the same issue only as an XMSS agenda item, not in this comment.
 */

export const LEANSPHINCS_GAS_SOURCE =
  'https://github.com/ethereum/pm/issues/2328#issuecomment-7478586327';

/** Unaggregated leanSPHINCS-f signature size, as cited by qu0b. */
export const LEANSPHINCS_F_SIGNATURE_BYTES = 4660;

/** Approximate calldata-floor gas qu0b cites for the 4,660 B set. */
export const LEANSPHINCS_F_CALLDATA_FLOOR_GAS = 322_000;

/** Unaggregated layered leanSPHINCS signature size, as cited by qu0b (EthLib set). */
export const LEANSPHINCS_LAYERED_SIGNATURE_BYTES = 7740;

/** Approximate calldata-floor gas qu0b cites for the 7,740 B set. */
export const LEANSPHINCS_LAYERED_CALLDATA_FLOOR_GAS = 520_000;

/**
 * EIP-7976 calldata rate and the 21,000 intrinsic used only as a consistency
 * check of the rounded figures. The cited values stay the source of record.
 */
export const EIP7976_GAS_PER_CALLDATA_BYTE = 64;
export const TX_INTRINSIC_GAS = 21_000;

export function eip7976SignatureFloorGas(signatureBytes: number): number {
  return TX_INTRINSIC_GAS + EIP7976_GAS_PER_CALLDATA_BYTE * signatureBytes;
}

/** Measured Glamsterdam gasUsed (or the announce floor formula). Not estimates. */
export const MEASURED_GLAMSTERDAM = {
  /** Live Sepolia, 4 December 2026, announce with native-token metadata. */
  announceScheme3WithMetadata: 105_368,
  /** Floor formula 15,000 + 64 x calldata, view tag only, as published with the measurements. */
  announceScheme3ViewTagOnly: 103_320,
  /** Live Sepolia first payment to a fresh stealth EOA. */
  firstFundFresh: 204_600,
  /** Live Sepolia ECDSA sweep to an existing account. */
  ecdsaSweepExisting: 21_000,
  /** announce (metadata) + fund + ECDSA sweep, as published. */
  perPaymentEcdsa: 330_968,
  /** Live Sepolia first-time registerKeys(3, 1250 B). */
  registerScheme3: 4_563_569,
} as const;

/** Prague / pre-Glamsterdam mainnet figures from the ERC Cost section and the live mainnet run. */
export const MEASURED_PRAGUE = {
  announceScheme3ViewTagOnly: 69_330,
  fundOrSweep: 21_000,
  perPayment: 111_330,
} as const;

export function paymentTotal(announce: number, fund: number, spend: number): number {
  return announce + fund + spend;
}

export function cycleTotal(register: number, announce: number, fund: number, spend: number): number {
  return register + announce + fund + spend;
}

/**
 * Hegota devnet-1 (`tests-hegota-devnet@v1.0.0`, commit `370d8cba`) protocol verifier
 * constants for leanSPHINCS (`0x81a3`).
 */
export const LEANSPHINCS_DEVNET1_PK_BYTES = 40;
export const LEANSPHINCS_DEVNET1_SIGNATURE_BYTES = 6772;
export const HEGOTA_PROOF_FLOOR_GAS_PER_BYTE = 48;
export const PROTOCOL_VERIFIER_LEANSPHINCS_GAS = 23_500;

/** Hegota devnet-1 proof-byte calldata floor for a protocol verifier (`48 * proofBytes`). */
export function hegotaProtocolProofFloorGas(proofBytes: number): number {
  return HEGOTA_PROOF_FLOOR_GAS_PER_BYTE * proofBytes;
}
