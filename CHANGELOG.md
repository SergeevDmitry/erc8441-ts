# Changelog

## Unreleased

Fixed (ML-KEM-768 sizes left in vectors and tests after the 0.4.0 migration)
- `tests/vectors/invalid-input.json`, `tests/vectors/scheme3-known-answers.json` and `vectors/scheme3-v1.json` named the scheme `ML-KEM-768 + secp256k1`; they now say `ML-KEM-1024 + secp256k1`. No vector data changes in the last two, and the `vectors/scheme3-v1.json` sha256 stays `03bd84e9...`.
- Invalid-input rows II-LEN-04, II-LEN-08, II-LEN-10 and II-LEN-15 now sit one byte off the lengths (1633 and 1600 bytes instead of 1249 and 1120), and the claims of II-LEN-05, II-LEN-09 and II-OK-01 give the real lengths (1635, 1602, 1634). Every expected outcome is unchanged. `docs/INVALID-INPUT.md` follows.
- Unit tests: the one-byte-short and meta-address length cases use 1600, 1633 and 1635 bytes. The differential test flips ciphertext bytes across all 1568 bytes (it stopped at 1088). The garbage ciphertext in `tests/soundness.test.ts` is 1568 bytes, so those announcements reach decapsulation instead of failing the length check.

## 0.4.0 (22 December 2026)

Changed (ERC-8441 ML-KEM-1024 migration, ethereum/ERCs PR 2410 merged, breaking)
- `SCHEME_3` (`schemeId = 3`) moved from ML-KEM-768 to ML-KEM-1024 (FIPS 203 category 5).
- Updated wire constants: `EK_LENGTH = 1568` (was 1184), `CT_LENGTH = 1568` (was 1088), `META_ADDRESS_LENGTH = 1634` (was 1250), `EPHEMERAL_PUBKEY_LENGTH = 1601` (was 1121).
- Default KEM wrappers (`isValidEncapsulationKey`, `assertEncapsulationKey`, `kemKeygen`, `kemEncapsulate`, `kemDecapsulate`) now default to `ML_KEM_1024`. `ML_KEM_768` remains exported as a secondary backend.
- Verified `stealthKeyFor` / `computeStealthKey` / `spendKey` enforce the normative Section 2.6 MUST check that `address(stealth_sk * G) == stealthAddress`.
- Updated `tests/vectors/section-2.json` to all 24 official PR #2410 vectors (`V3-01` through `V3-20`, including all 5 ACVP FIPS203-tr1 group 5 end-to-end cases in `V3-20`), added `tests/vectors/ml-kem-1024-acvp.json` for `V3-14`/`V3-17` decapsulation keys, and regenerated all conformance, known-answer, invalid-input, spec-trace, retired-suite, stale-meta, and ERC-8543 backup vectors.


Fixed (scanLog, multiple chains)
- `scanLog` keyed its entries by scheme and stealth address only, so the same announcement seen on two chains with a `chainId` each (ERC-8441 section 2.5) collapsed into one entry: the second chain's payment was dropped and its metadata merged into the first. It now keys by scheme, `chainId` when present, and address, like `scanAnnouncements` and `scanAnnouncementsByChain`. A feed without `chainId` behaves as before. Test: `tests/multichain-dedup.test.ts`, fails on the old code.

## 0.3.0 (19 December 2026)

Added (invalid-input tables, 19 December 2026)
- `docs/INVALID-INPUT.md` and `tests/vectors/invalid-input.json`: 74 deterministic negative vectors for malformed keys, wrong lengths, invalid view tags, out-of-range derivation indices and invalid suite IDs. Regenerated with `npm run invalid-input`. `tests/invalid-input.test.ts` replays every row.
- Changed: `encodeAnnounceFor`, `nativeTransferMetadata` and `erc20TransferMetadata` throw `invalid-length` when the view tag is not an integer from 0 to 255. `Uint8Array.of` used to wrap 256 to 0.
- Changed: `deriveKeygenSeed` and `deriveKeys` throw `invalid-length` for an index that is not a non-negative safe integer, and `deriveKeygenSeed` throws `invalid-suite` for a `schemeId` that is not a non-negative safe integer. Those calls used to throw `invalid-hex` or a `RangeError`.
- Changed: `encodeRegisterKeys` and `encodeStealthMetaAddressOf` throw `invalid-suite` for a `schemeId` that is not a non-negative safe integer.

Fixed (follow-ups from the review of PR 18, 16 December 2026)
- Changed: `encodeAnnounceFor` throws `invalid-suite` when its `schemeId` argument is not the one the address was generated under (it used to encode an announcement no scanner finds). `generateStealthAddress` now returns that `schemeId`. The field is optional in the type; without it the `ephemeralPubKey` length is checked, also under schemeId 1.
- `scanLog` copies `metadata` given as a Node `Buffer`; the returned metadata used to share the caller's memory.
- `scanLog` looks up repeats of an address in a `Set` instead of comparing every pair. Same output.

Added (40-byte leanSPHINCS profile, behind a flag, 16 December 2026)
- Tracks ethereum/EIPs PRs 12930, 12931 and 12932 (open): `keccak40` (first 40 bytes of the Keccak-256 sponge, the first 32 equal `keccak256`), `leanSphincs160Message({ profile })`, `encodeProofClaim`, `proofClaimLength` and `resolveProofClaim` (32 or 40 zero bytes stand for the signature hash of that length).
- Off by default: `LEANSPHINCS40_DEFAULT_PROFILE = 'pad8'` keeps today's 32-byte msg plus 8 zero bytes. `{ profile: 'sighash40' }` is the opt-in and refuses a 32-byte digest. Nothing existing changes.
- Tests: `tests/leansphincs-40-profile.test.ts` (10 tests).

Changed (ERC-8499 sub-roots, ethereum/ERCs PR 2370 merged, breaking)
- Every ERC-8499 seed and application secret is derived from a **sub-root**, never from the root `R` directly. For the same phrase `S` and `R` are unchanged and every seed, secret and fingerprint differs. Declared in `docs/ERC-8499-SUBROOTS.md` and in the ERC's Backwards Compatibility section.
- The fingerprint of a sub-root is `HKDF-Expand(K, 0x05 || be16(4), 4)` (8 hex digits). It is no longer the first 4 bytes of SHA-256 of the `SLH-DSA-SHA2-128s` public key.
- `backupSeedFromPhrase` now returns the `E` under the sub-root `erc-8543/registry` (PR 2313 agreement, provisional) and is the same function as `backupSeedFromPhraseSubRoot`. Breaking for callers that expected the root `E` (`0x0ae173a0...c678` for `abandon` x23 `art`): the same phrase now gives `0x0e96084b...a848`.
- `backupSeedFromPhraseLegacy` returns the pre-sub-root `E` (from `R`), opt-in, so ERC-8543 registrations made against the draft text at `af759c05` can be restored.

Added
- `erc8499SubRoot`, `erc8499SubRootInfo`, `erc8499ChainSubRoot`, `erc8499StatelessSeed`, `erc8499StatefulSeed`, `erc8499Fingerprint`, `isErc8499ChainLabel`, `ERC8499_PURPOSE_SUB_ROOT`, `ERC8499_PURPOSE_FINGERPRINT`, `ERC8499_EVM_CHAIN_LABEL`, `backupSeedFromPhraseSubRoot`, `backupSeedFromPhraseLegacy`, `ERC8543_E_SUB_ROOT_LABEL`.
- `docs/ERC-8499-SUBROOTS.md`, `scripts/erc8499-vectors.py`, `tests/vectors/erc8499-merged.json`, `tests/erc8499-subroots.test.ts`. `tests/vectors/erc8499.json` is kept as the legacy (pre-sub-root) set.

Changed (160-bit defaults, 15 December 2026, breaking for EIP-8141 frame callers)
- EIP-8141 frame helpers default to 160-bit parameter sets (Magicians 30775). New schemes `leansphincs-160` (ethereum/lean-sphincs b8baf1b: 40-byte pk, 6772-byte signature, 40-byte message, context `leanSPHINCS:160-v1`) and `ml-dsa-65` (1952-byte pk, 3309-byte signature). Both have `verifier: null` until an EIP assigns an address.
- `pqClaimKey`, `buildPqFrameProof`, `parsePqFrameProof` and `encodePqVerifierInput` throw `invalid-suite` for `ml-dsa-44` and the 144-bit `leansphincs` set unless called with `{ allowBelow160: true }`. The ML-DSA-44 named helpers (`buildMldsa44FrameProof`, `signMldsa44Frame`, `mldsa44VerifierModel`, ...) are unchanged: naming the set is the opt-in.
- `buildLeanSphincsFrameProof(pk, sig, options?)` and `leanSphincsSignedMessage(msg, options?)` default to `leansphincs-160`. The 144-bit set that EIP-8141's 0x81a3 checks today needs `{ scheme: 'leansphincs', allowBelow160: true }`. The 160-bit signed message is `msg || 8 zero bytes` (lean-sphincs `MSG_LEN = 40`), provisional until EIP-8141 specifies the set.
- `assertVerifierPinned` needs an explicit `address` for a 160-bit set (no default address).

Added
- `DEFAULT_PQ_FRAME_SCHEME`, `LEANSPHINCS160_*` and `MLDSA65_*` constants, `signMldsa65Frame`, `mldsa65VerifierModel`, types `PqFrameOptions` and `LeanSphincsScheme`. `PQ_FRAME_SCHEMES` entries gain `securityBits` and `meets160`. `PQ_PARAM_SET_IDS` covers the new sets.
- `docs/SCHEME3-160.md`: where scheme 3 stands against the 160-bit target (Vitalik's post and reply 6). `docs/SECURITY-LEVEL-160.md` rows 12 to 14 gain a status line; title says review, not audit.
- Tests: `tests/pq-160.test.ts` (8 tests) and a new row 12/13 status test in `tests/security-level-160.test.ts`. `tests/eip8141-claimkey.test.ts` now names the opt-in.
- Not changed: ERC-8543 recovery keys stay ML-DSA-44 (alg 0xd1), because the deployed registry and EIP-7932 define no ML-DSA-65 type.

Added (spec-trace vectors, 15 December 2026)
- `conformance/spec-trace/`: step-by-step vectors with every intermediate value (ss_ec, ss_pq, combiner input, ss, offset base and offset, stealth_pk, address, view tag, epk || ct, one-time key) for ERC-8441 schemeId 3 (10 positive, 21 negative, 10 mismatch), ERC-5564 schemeId 1 (6, 5, 3) and a DRAFT ML-KEM-1024 suite (4, 8, 1; not in ERC-8441, no schemeId). JSON Schema in `schema.json`, reference op semantics in `ops.ts`, generator `npm run spec-trace`. Meant for a Lean / FV harness to replay step by step.
- `tests/spec-trace.test.ts`: byte-identical regeneration, schema validation (ajv, new dev dependency), full step replay, and cross-checks against the spec oracle, V3-09, `conformance/generated.json` and @ephmoney/stealth-receive. The conformance suite is unchanged (19/19).

Fixed (external review by SergeevDmitry, 14 December 2026, against 14c84f0)
- `encodeAnnounce` refuses a schemeId 3 `ephemeralPubKey` that is not 1121 bytes or whose `epk` is not a compressed point, empty `metadata`, and a schemeId that is not a non-negative safe integer. New `encodeAnnounceFor(generated, tokenMetadata?)` builds the call from a `GeneratedStealthAddress`.
- `scanLog` keeps every distinct metadata and caller seen for one address (`announcements`, `metadataConflict`); `metadata` is still the first one seen. `AnnouncementFields.caller` is new and optional. `decodeAnnouncementLog` takes `{ announcer }` to drop logs from other contracts and returns `emitter` when the log has an `address`.
- Changed: `selectSuite` throws `invalid-meta-address` for a non-empty hybrid entry that fails decoding when there is no valid later hybrid suite and no schemeId 1 entry (it returned `null`, which a wallet reads as "no stealth address"). An absent or empty entry still gives `null`.
- `generateStealthAddress` draws `esk` as 32 random bytes and draws again until they form a valid scalar (Section 2.4), instead of noble's 48-byte reduction. New `randomScalar`.
- `scanAnnouncement`, `scanLog` and `scanWithCursors` skip a `schemeId` of NaN, Infinity, a fraction, a negative or an unsafe number instead of throwing a `RangeError`. New `normalizeSchemeId`.
- `deriveStealthKey` returns `null` when the key would be zero, as `deriveStealthAddress` does at the point at infinity.
- New `confirmedHead(head, confirmations)` and documentation: `scanWithCursors` moves a cursor to `toBlock + 1`, so the reader should stop at a confirmed depth.
- README: the Node 22.18 requirement is for the conformance suite and scripts; the library keeps Node 20.19.
- Tests: `tests/external-review.test.ts`. The conformance vectors and cases are unchanged (19/19).
- Not changed: the 2.7 table row for `stealth_pk` at infinity and the 2.4 wording are ERC text, to be raised on Ethereum Magicians; negative cases for the MUSTs of Section 2.8 would be new conformance cases that other implementations have to run, so they are proposed, not added.

Added
- EXPERIMENTAL ERC-8499 sub-roots as proposed in ethereum/ERCs PR 2370 (draft, danroc): `erc8499SubRoot(parent, label)` (purpose `0x04`, `K = HKDF-Expand(parent, 0x04 || be16(64) || len8(label) || label, 64)`), `erc8499SubRootInfo`, `erc8499StatelessSeed`, `isErc8499ChainLabel`, `ERC8499_EVM_CHAIN_LABEL = 'slip44:60'`. Vectors copied from the PR at a6e9dd99 (`tests/vectors/erc8499-subroots.json`): sub-roots, stateless seeds, app secrets, `slip44:0`, a nested sub-root, the four SLH-DSA public keys, fingerprint `bfa2d783` and the label reject list. Additive only: the ERC-8499 master vectors and `backupSeedFromPhrase` (ERC-8543 `E`) are unchanged until PR 2370 merges and ERC-8543 picks the sub-root for `E`.
- EXPERIMENTAL `src/eip8141.ts`: ML-DSA-44 proof frames for the draft EIP "ML-DSA-44 Protocol Verifier" (ethereum/EIPs PR 12902, requires EIP-8141). `buildMldsa44FrameProof(pk, sig)` returns claim key `keccak256(pk)` and proof `pk || sig` (3732 bytes); `encodeMldsa44VerifierInput`, `parseMldsa44FrameProof`, `signMldsa44Frame` (pure ML-DSA-44, empty context) and `mldsa44VerifierModel`, an off-chain model of `mldsa44_verifier`. Draft EIP, provisional address `0x81a4`, gas TBD, nothing on any network. ERC-8441 spends stay secp256k1: this does not make the spend path post-quantum. Tests check lengths, the key binding, wrong-length proofs, the empty-context rule and all 15 NIST ACVP ML-DSA-44 sigVer cases (`tests/vectors/ml-dsa-44-sigver-acvp.json`).
- `docs/view-tag-hash-length.md` and `tests/hash-length.test.ts`: view tag and offset inputs are 54 and 52 bytes (one SHA-256 block, limit 55); the 2430-byte combiner input is 18 permutations at rate 136 vs 24 under SHA3-384. Prefer SHAKE256 if a later scheme moves to 48-byte outputs.

Changed
- ERC-8810 is now ERC-8543 (renumbered by z0r0z in ethereum/ERCs PR 2313). Module `src/erc8543.ts`, `ERC8543_REGISTRY`, `ERC8543_CODE_HASH`, vectors `erc8543-backup.json`, script `check-erc8543-mainnet.ts`. Constants and hashes checked against the PR text at commit af759c05: unchanged. `ERC8810_REGISTRY` and `ERC8810_CODE_HASH` stay as deprecated aliases. `STEALTH_MASTER_LABEL` keeps its bytes so 0.2.0 backups restore the same stealth keys.

Added
- `conformance/`: ERC-8441 scheme 3 conformance suite, 19 cases from the official Section 2 vectors plus frozen payments, a runner for TypeScript adapters and for any language over JSON lines on stdio, and a Rust adapter for the ERC author's reference. erc8441-ts, the Rust reference, Kohaku's TypeScript package and @ephmoney/stealth-receive `/pq` pass 19/19. `npm run conformance`.
- LeanSPHINCS spend gas estimates from qu0b's 7 December 2026 comment on ethereum/pm#2328 (unaggregated 4,660 B ~ 322k and 7,740 B ~ 520k calldata floor gas), kept apart from measured ERC-8441 receipts. The comment does not state 5.7 kB or 144-bit security; those are not used. Recomputed Glamsterdam payment and four-step totals in `src/estimates.ts` and `tests/estimates.test.ts`.
- `backupSeedFromPhrase`: `E` from an existing BIP-39 phrase per ERC-8499 (label `PQRecoveryRegistry/E/v1`), matching the ERC-8543 test case. ERC-8499 helpers `erc8499Root`, `erc8499RandomRoot`, `erc8499AppSecret`, `erc8499Info`, `normalizePhrase`, with all ERC-8499 root and application-secret vectors and its reject list (`tests/vectors/erc8499.json`).
- ERC-8543 entry reading: `encodeEntryOf`, `decodeEntryOf`, `entryStorageSlot`, `decodeEntryStorage`, `checkRecoveryEntry` (keyAuthorized, contested, key match, cutoff, with the warnings the ERC asks wallets to show).

## 0.2.0 (7 December 2026)

Added
- `chooseScheme` and `DEFAULT_SCHEME_ID`: scheme 3 (ERC-8441 hybrid ML-KEM-768 and secp256k1) is the default. A scheme 1 fallback returns the note `classical-only discovery privacy`.
- `discoveryPrivacy(schemeId)`: `hybrid` or `classical-only` discovery. `spendingPostQuantum` is always `false`, because one-time addresses are secp256k1 keys.
- EIP-7702 address poisoning check: `checkRecipientPoisoning`, `classifyRecipientCode`, `parseDelegation`, `getCodeFromProvider`, `KNOWN_POISONING_DELEGATES` with the two delegates from the Ethereum Magicians report.
- ERC-8810 backup module (PR 2): one 24-word seed for the PQ recovery entry and the scheme 3 keys.
- Stale cached meta-address check and key history scan.
- Differential fuzz against the MetaMask Snap scheme 3 path and a from-the-ERC oracle.
- Test vectors `poisoning.json`, `erc8810-backup.json`, `stale-meta.json`. README maps every test file to the vectors it runs.

Tests: 192 (was 140 at 0.1.0).

## 0.1.0 (2 December 2026)

First release: ERC-8441 scheme 3 keys, meta-address, sender, scanner, ERC-5564 methods, Announcer and registry calldata, KEM agility, retired suites. 140 tests.
