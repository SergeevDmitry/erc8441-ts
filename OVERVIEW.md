# Test & Pin Coverage Overview

Quick-reference map of every test suite and pin check in `erc8441-ts`.

## Verification commands

```bash
npm run verify:pins   # Offline singleton, domain-separator, length, lockfile & overview pin check
npm run typecheck     # TypeScript strict check
npm test              # Full Vitest suite
```

Saved pin verification log: [`docs/pins-check.log`](docs/pins-check.log).

## Test Suites (`vitest run`)

| Test file | Area / Spec | Key invariants covered |
| --- | --- | --- |
| `tests/agility.test.ts` | Suite agility | Multi-suite dispatch, unknown suite rejection |
| `tests/backup-check.test.ts` | Key backup validation | Deterministic recovery and backup checks |
| `tests/combiner.test.ts` | Hybrid combiner | Domain-separated ML-KEM + secp256k1 combiner |
| `tests/conformance.test.ts` | Conformance harness | Cross-implementation ERC-8441 vector conformance |
| `tests/contracts.test.ts` | ERC-5564 / ERC-6538 ABI | `announce`, `registerKeys`, `stealthMetaAddressOf` codecs |
| `tests/coverage.test.ts` | Export coverage | Public module export completeness |
| `tests/derive.test.ts` | Key derivation | Deterministic 128-byte seed expansion |
| `tests/differential.scheme3.test.ts` | Differential scheme 3 | Cross-check against reference vectors |
| `tests/differential.test.ts` | Differential checks | Cross-check against independent derivations |
| `tests/eip8141-claimkey.test.ts
- `tests/eip8141-default-keyed.test.ts` — EIP-8141 PR 12975 default keyed account slots/selectors and PR 12999 two-tier gas caps` | EIP-8141 claim keys | Frame claim-key derivation and separation |
| `tests/eip8141-elided-hash.test.ts` | EIP-8141 elided hashes | Proof-elided tx/sig preimages, wire flag validation, and fail-closed PROOF verifier guard |
| `tests/hegota-devnet1-vectors.test.ts` | Hegota devnet-1 vectors | Cross-check wideSigHash, gas constants, and leanSPHINCS 6854B layout against tests-hegota-devnet@v1.0.0 |
| `tests/eip8141.test.ts` | EIP-8141 frames | ML-DSA-44 and leanSPHINCS frame signing & encoding |
| `tests/erc8499-master.test.ts` | ERC-8499 master keys | Master root derivation |
| `tests/erc8499-subroots.test.ts` | ERC-8499 subroots | Hierarchical subroot separation |
| `tests/erc8499.test.ts` | ERC-8499 vectors | Known-answer derivation vectors |
| `tests/erc8543.test.ts` | ERC-8543 backup | Backup format and verification |
| `tests/estimates.test.ts` | Cost estimates | Gas and calldata size estimates |
| `tests/external-review.test.ts` | External review regressions | Edge cases raised in external protocol review |
| `tests/gen-vectors.test.ts` | Vector generator | Deterministic `scheme3-v1.json` generation & sha256 check |
| `tests/hash-length.test.ts` | View-tag hash length | View-tag truncation and collision bounds |
| `tests/invalid-input.test.ts` | Negative inputs | Strict rejection of malformed bytes, points, and lengths |
| `tests/kem.test.ts` | ML-KEM-768 | ACVP and roundtrip encaps/decaps checks |
| `tests/key-validation.test.ts` | Key validation | Curve point, scalar, and encapsulation key validation |
| `tests/keys.test.ts` | Meta-address & keys | 1250-byte meta-address codec and URI roundtrip |
| `tests/known-answers.test.ts` | Known-answer vectors | Official ERC-8441 section 1/2/scheme3 KATs |
| `tests/leansphincs-40-profile.test.ts` | leanSPHINCS 40-byte profile | Updated parameter profile checks |
| `tests/multichain-dedup.test.ts` | Multichain dedup | Per-chain `(chainId, stealthAddress)` deduplication & 96-byte tracking keys |
| `tests/offset.test.ts` | Stealth offset | Scalar offset derivation and bounds |
| `tests/poisoning.test.ts` | Poisoning resistance | Malformed/poisoned announcement rejection |
| `tests/pq-160.test.ts` | 160-bit PQ profile | 160-bit security level parameter checks |
| `tests/privacy.test.ts` | Privacy invariants | Unlinkability and view-tag leakage bounds |
| `tests/receiver.test.ts` | Receiver handle | Key-holding receiver lifecycle and `close()` |
| `tests/retired-suite.test.ts` | Retired suites | Downgrade and retired suite rejection |
| `tests/roundtrip.property.test.ts` | Property tests | `fast-check` randomized send/scan/spend roundtrips |
| `tests/scanner.test.ts` | Scanner | Batch announcement scanning and filtering |
| `tests/security-level-160.test.ts` | Security level 160 | Enforcement of 160-bit defaults |
| `tests/selection-downgrade.test.ts` | Selection downgrade | Prevention of silent classical downgrade |
| `tests/sender.test.ts` | Sender | Recipient meta-address parsing and announcement build |
| `tests/soundness.test.ts` | Cryptographic soundness | Binding and non-malleability checks |
| `tests/spec-coverage.test.ts` | Spec coverage | Automated spec requirement mapping |
| `tests/spec-trace.test.ts` | Spec trace | Requirement-to-test trace verification |
| `tests/stale-meta.test.ts` | Stale meta-address | Detection of stale/rotated recipient keys |
| `tests/vector-generator-complete.test.ts` | Vector completeness | Ensures all vector sections are emitted |
| `tests/verifier-pin.test.ts` | Verifier pin | Address + codehash + parameter-set pinning |
| `tests/verify-pins.test.ts` | Pin integrity | Runs `scripts/verify-pins.mjs` and checks `OVERVIEW.md` coverage |
