# API reference

Every export of `src/index.ts`, with its declaration, the errors it throws and the scheme it belongs to. `scripts/check-api-docs.mjs` runs in CI and fails when this file and the exports differ.

## How to read an entry

- **Declaration.** As TypeScript emits it. `Hex` is `0x${string}`, `Bytes32Like` is `Uint8Array | Hex` and `AddressLike` is `string | Uint8Array`.
- **Throws.** A name with a hyphen is the `code` of a `StealthError`. The list holds for arguments of the declared type. An argument of another type can throw something else. An `async` function rejects instead of throwing.
- **Scheme.** `3` is ERC-8441, `1` is the classical ERC-5564 scheme, `none` means it does not depend on a scheme. A function with a `suite` parameter uses schemeId 3 when it is left out.

This package has no sender, scanner or key derivation for scheme 1. It only builds and reads the scheme 1 calldata, logs and registry entries.

Spending a stealth output is a secp256k1 signature under both schemes. The proof frame exports do not change that.

## Contents

- [Constants](#constants): `src/constants.ts`
- [Combiner](#combiner): `src/combiner.ts`
- [Errors](#errors): `src/errors.ts`
- [Key generation](#key-generation): `src/keys.ts`
- [KEM](#kem): `src/kem.ts`
- [Suites](#suites): `src/suite.ts`
- [Meta-address](#meta-address): `src/meta.ts`
- [Offset and view tag](#offset-and-view-tag): `src/offset.ts`
- [Sender](#sender): `src/sender.ts`
- [Address and key derivation](#address-and-key-derivation): `src/stealth.ts`
- [ERC-5564 methods](#erc-5564-methods): `src/methods.ts`
- [Scanner](#scanner): `src/scanner.ts`
- [Receiver handle](#receiver-handle): `src/receiver.ts`
- [Scheme selection and log scans](#scheme-selection-and-log-scans): `src/selection.ts`
- [Announcer and registry calldata](#announcer-and-registry-calldata): `src/contracts.ts`
- [Keys from a master](#keys-from-a-master): `src/derive.ts`
- [Backup and the ERC-8543 recovery registry](#backup-and-the-erc-8543-recovery-registry): `src/erc8543.ts`
- [Backup check record](#backup-check-record): `src/backup-check.ts`
- [ERC-8499 key derivation](#erc-8499-key-derivation): `src/erc8499.ts`
- [Key rotation](#key-rotation): `src/rotation.ts`
- [Address poisoning check](#address-poisoning-check): `src/poisoning.ts`
- [Scheme choice and privacy notes](#scheme-choice-and-privacy-notes): `src/privacy.ts`
- [Gas figures](#gas-figures): `src/estimates.ts`
- [Proof frames (experimental)](#proof-frames-experimental): `src/eip8141.ts`
- [Verifier pin](#verifier-pin): `src/verifier-pin.ts`

## Constants

### `SCHEME_ID`

ERC-5564 schemeId registered by ERC-8441: hybrid ML-KEM-768 + secp256k1.

```ts
const SCHEME_ID = 3;
```

- Throws: nothing, it is a constant.
- Scheme: 3

### `ANNOUNCER`

The canonical ERC-5564 Announcer contract address.

```ts
const ANNOUNCER = "0x55649E01B5Df198D18D95b5cc5051630cfD45564";
```

- Throws: nothing, it is a constant.
- Scheme: 1 and 3

### `REGISTRY`

The canonical ERC-6538 registry contract address.

```ts
const REGISTRY = "0x6538E6bf4B0eBd30A8Ea093027Ac2422ce5d6538";
```

- Throws: nothing, it is a constant.
- Scheme: 1 and 3

## Combiner

### `hybridCombine`

ERC-8441 section 1.1: `SHA3-256(DS || ss_ec || ss_pq || epk || ct || viewing_pk_ec || ek)`, `DS` first, no length prefixes, full 32-byte output. Every field has a fixed length, which is checked here.

```ts
function hybridCombine(input: CombinerInput, suite?: HybridSuite): Uint8Array;
```

- Throws: `invalid-length`.
- Scheme: 3

### `CombinerInput`

The six secret and public inputs of `hybridCombine`.

```ts
type CombinerInput = {
    ssEc: Uint8Array;
    ssPq: Uint8Array;
    epk: Uint8Array;
    ct: Uint8Array;
    viewingPublicKey: Uint8Array;
    encapsulationKey: Uint8Array;
};
```

- Throws: nothing, it is a type.
- Scheme: 3

## Errors

### `StealthError`

The error class of this package. `code` is stable, `message` is for humans.

```ts
class StealthError extends Error {
    readonly code: StealthErrorCode;
    constructor(code: StealthErrorCode, message: string);
}
```

- Throws: nothing, it is a class.
- Scheme: 1 and 3

### `StealthErrorCode`

Every `code` a `StealthError` can carry.

```ts
type StealthErrorCode = 'invalid-length' | 'invalid-scalar' | 'invalid-point' | 'invalid-key' | 'invalid-meta-address' | 'invalid-encapsulation-key' | 'key-mismatch' | 'no-valid-offset' | 'invalid-hex' | 'invalid-abi' | 'invalid-suite' | 'downgrade-refused' | 'unsupported-backup' | 'backup-checksum' | 'unpinned-verifier';
```

- Throws: nothing, it is a type.
- Scheme: 1 and 3

## Key generation

### `generateKeys`

ERC-8441 section 2.1 key generation from a 128-byte seed `spending_seed(32) || viewing_ec_seed(32) || d(32) || z(32)`. Deterministic.

```ts
function generateKeys(seed: Uint8Array, suite?: HybridSuite): KeyGenOutput;
```

- Throws: `invalid-length`, `invalid-scalar`, `invalid-key`.
- Scheme: 3

### `generateRandomKeys`

Fresh keys from the platform CSPRNG.

```ts
function generateRandomKeys(suite?: HybridSuite): {
    seed: Uint8Array;
} & KeyGenOutput;
```

- Throws: nothing in practice. A drawn seed that is not valid is drawn again.
- Scheme: 3

### `KeyGenOutput`

The three outputs of key generation: meta-address, spending key (`masterKey`) and tracking key.

```ts
type KeyGenOutput = {
    metaAddress: Uint8Array;
    masterKey: Uint8Array;
    trackingKey: Uint8Array;
};
```

- Throws: nothing, it is a type.
- Scheme: 3

### `encodeTrackingKey`

Serialize a scheme 3 tracking key as exactly 96 bytes: `viewing_ec(32) || d(32) || z(32)` (ERC-8441 section 2.1).

```ts
function encodeTrackingKey(parts: TrackingKey): Uint8Array;
```

- Throws: `invalid-length`, `invalid-scalar`.
- Scheme: 3

### `decodeTrackingKey`

Parse a 96-byte scheme 3 tracking key into `{ viewingKey, d, z }` (`viewing_ec || d || z`, ERC-8441 section 2.1).

```ts
function decodeTrackingKey(trackingKey: Uint8Array): TrackingKey;
```

- Throws: `invalid-length`, `invalid-scalar`.
- Scheme: 3

### `TrackingKey`

Decoded 96-byte scheme 3 tracking key: `viewing_ec(32) || d(32) || z(32)`.

```ts
type TrackingKey = {
    viewingKey: Uint8Array;
    d: Uint8Array;
    z: Uint8Array;
};
```

- Throws: nothing, it is a type.
- Scheme: 3

## KEM

### `isValidEncapsulationKey`

ML-KEM-768 encapsulation key check (schemeId 3).

```ts
function isValidEncapsulationKey(ek: Uint8Array): boolean;
```

- Throws: nothing.
- Scheme: 3

### `ML_KEM_1024`

ML-KEM-1024 (FIPS 203 category 5).

```ts
const ML_KEM_1024: Kem;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `ML_KEM_768`

ML-KEM-768 (FIPS 203 category 3).

```ts
const ML_KEM_768: Kem;
```

- Throws: nothing, it is a constant.
- Scheme: 3

### `Kem`

A KEM backend for the hybrid scheme.

```ts
interface Kem {
    readonly name: string;
    readonly hpkeKemId: number;
    readonly seedLength: number;
    readonly encapsulationKeyLength: number;
    readonly decapsulationKeyLength: number;
    readonly ciphertextLength: number;
    readonly sharedSecretLength: number;
    readonly encapsulationRandomnessLength: number;
    isValidEncapsulationKey(ek: Uint8Array): boolean;
    keygen(seed: Uint8Array): {
        ek: Uint8Array;
        dk: Uint8Array;
    };
    encapsulate(ek: Uint8Array, randomness?: Uint8Array): {
        ct: Uint8Array;
        ss: Uint8Array;
    };
    decapsulate(ct: Uint8Array, dk: Uint8Array): Uint8Array;
}
```

- Throws: nothing, it is a type.
- Scheme: 3

## Suites

### `defineSuite`

Validate a definition and derive the wire lengths. Does not register it.

```ts
function defineSuite(definition: SuiteDefinition): HybridSuite;
```

- Throws: `invalid-suite`.
- Scheme: 3

### `registeredSuites`

The registered suites: schemeId 3 and any added with `registerSuite`.

```ts
function registeredSuites(): HybridSuite[];
```

- Throws: nothing.
- Scheme: 3

### `registerSuite`

Register a suite so `suiteFor` and the registry calldata helpers know it. Throws when the `schemeId` or the combiner domain is already taken: a suite is never replaced in place.

```ts
function registerSuite(suite: HybridSuite): HybridSuite;
```

- Throws: `invalid-suite`.
- Scheme: 3

### `suiteFor`

The registered suite for a `schemeId`, or `undefined`.

```ts
function suiteFor(schemeId: number | bigint): HybridSuite | undefined;
```

- Throws: nothing.
- Scheme: 3

### `SCHEME_3`

ERC-8441 `schemeId` 3: secp256k1 ECDH + ML-KEM-768.

```ts
const SCHEME_3: HybridSuite;
```

- Throws: nothing, it is a constant.
- Scheme: 3

### `SCHEME_NAME`

The scheme name bound into `deriveKeygenSeed` for schemeId 3.

```ts
const SCHEME_NAME = "schemeId 3 (direct KEM, hybrid)";
```

- Throws: nothing, it is a constant.
- Scheme: 3

### `HybridSuite`

A hybrid suite: secp256k1 ECDH combined with one KEM backend, bound to one ERC-5564 `schemeId`.

```ts
type HybridSuite = {
    readonly schemeId: number;
    readonly name: string;
    readonly kem: Kem;
    readonly combinerDomain: string;
    readonly metaAddressLength: number;
    readonly ephemeralPubKeyLength: number;
    readonly keygenSeedLength: number;
    readonly trackingKeyLength: number;
};
```

- Throws: nothing, it is a type.
- Scheme: 3

### `SuiteDefinition`

The input of `defineSuite`.

```ts
type SuiteDefinition = {
    schemeId: number;
    name: string;
    kem: Kem;
    combinerDomain: string;
};
```

- Throws: nothing, it is a type.
- Scheme: 3

## Meta-address

### `decodeMetaAddress`

Decode and validate a meta-address. Rejects any length other than 1250, a point that is not a compressed secp256k1 point, and an `ek` that fails the FIPS 203 encapsulation key check.

```ts
function decodeMetaAddress(bytes: Uint8Array, suite?: HybridSuite): MetaAddress;
```

- Throws: `invalid-point`, `invalid-meta-address`, `invalid-encapsulation-key`.
- Scheme: 3

### `encodeMetaAddress`

`meta = spending_pk(33) || viewing_pk_ec(33) || ek(1184)`, 1250 bytes (ERC-8441 section 2.2).

```ts
function encodeMetaAddress(meta: MetaAddress, suite?: HybridSuite): Uint8Array;
```

- Throws: `invalid-length`.
- Scheme: 3

### `metaAddressToUri`

ERC-5564 text form: `st:<chain>:0x` followed by the 2500 hex digits.

```ts
function metaAddressToUri(meta: MetaAddress, chain?: string, suite?: HybridSuite): string;
```

- Throws: `invalid-length`.
- Scheme: 3

### `parseMetaAddressUri`

Parse `st:<chain>:0x<2500 hex>` or bare hex. Length tells schemeId 3 apart from schemeId 1, so a 66-byte schemeId 1 meta-address is rejected here, never read as two keys.

```ts
function parseMetaAddressUri(value: string, suite?: HybridSuite): MetaAddress;
```

- Throws: `invalid-hex`, `invalid-point`, `invalid-meta-address`, `invalid-encapsulation-key`.
- Scheme: 3

### `MetaAddress`

A decoded meta-address: two compressed points and the encapsulation key.

```ts
type MetaAddress = {
    spendingPublicKey: Uint8Array;
    viewingPublicKey: Uint8Array;
    encapsulationKey: Uint8Array;
};
```

- Throws: nothing, it is a type.
- Scheme: 3

## Offset and view tag

### `offsetFromBase`

ERC-8441 section 1: `H(ss)` from a 32-byte `base` digest. Returns `null` when `base` is not in `1..n-1`.

```ts
function offsetFromBase(base: Uint8Array): bigint | null;
```

- Throws: `invalid-length`.
- Scheme: 3

### `offsetFromSecret`

`H(ss)`, or `null` when the range check fails (sender: draw again, scanner: skip).

```ts
function offsetFromSecret(sharedSecret: Uint8Array): bigint | null;
```

- Throws: `invalid-length`.
- Scheme: 3

### `viewTag`

ERC-8441 section 1: `view_tag(ss) = SHA256("pq-stealth/view-tag/v1" || ss)[0]`, one byte.

```ts
function viewTag(sharedSecret: Uint8Array): number;
```

- Throws: `invalid-length`.
- Scheme: 3

## Sender

### `generateStealthAddress`

Pay a meta-address: a fresh one-time address, `epk || ct` and the view tag. Pass `testing` randomness in tests only.

```ts
function generateStealthAddress(metaAddress: Uint8Array, testing?: TestRandomness, suite?: HybridSuite): GeneratedStealthAddress;
```

- Throws: `invalid-length`, `invalid-scalar`, `invalid-point`, `invalid-meta-address`, `invalid-encapsulation-key`. Also `no-valid-offset`, when `H(ss)` is out of range (probability below 2^-127).
- Scheme: 3

### `GeneratedStealthAddress`

What `generateStealthAddress` returns: the address, `epk || ct` and the view tag.

```ts
type GeneratedStealthAddress = {
    stealthAddress: Hex;
    ephemeralPubKey: Uint8Array;
    viewTag: number;
    schemeId?: number;
};
```

- Throws: nothing, it is a type.
- Scheme: 3

### `TestRandomness`

Fixed randomness for tests.

```ts
type TestRandomness = {
    ephemeralSecretKey: Uint8Array;
    encapsulationRandomness: Uint8Array;
};
```

- Throws: nothing, it is a type.
- Scheme: 3

## Address and key derivation

### `deriveStealthAddress`

`stealth_pk = spending_pk + H(ss)*G`, as an address. `null` when `H(ss)` fails its range check or the sum is the point at infinity (sender: draw again, scanner: skip).

```ts
function deriveStealthAddress(spendingPublicKey: Uint8Array, sharedSecret: Uint8Array): Hex | null;
```

- Throws: `invalid-length`, `invalid-point`.
- Scheme: 3

### `deriveStealthKey`

`stealth_sk = (spending_sk + H(ss)) mod n`, 32 bytes. `null` when `H(ss)` fails its range check or the key would be zero.

```ts
function deriveStealthKey(spendingKey: Uint8Array, sharedSecret: Uint8Array): Uint8Array | null;
```

- Throws: `invalid-length`, `invalid-scalar`.
- Scheme: 3

## ERC-5564 methods

### `checkStealthAddress`

ERC-5564 `checkStealthAddress` for schemeId 3. Derives the payment secret and compares the derived address.

```ts
function checkStealthAddress(stealthAddress: string | Uint8Array, ephemeralPubKey: Uint8Array, viewingKey: Uint8Array, spendingPublicKey: Uint8Array, suite?: HybridSuite): boolean;
```

- Throws: `invalid-length`, `invalid-scalar`, `invalid-point`.
- Scheme: 3

### `computeStealthKey`

ERC-5564 `computeStealthKey` for schemeId 3. Throws when `ephemeralPubKey` is malformed or when the key does not control `stealthAddress`.

```ts
function computeStealthKey(stealthAddress: string | Uint8Array, ephemeralPubKey: Uint8Array, viewingKey: Uint8Array, spendingKey: Uint8Array, suite?: HybridSuite): Uint8Array;
```

- Throws: `invalid-length`, `invalid-scalar`, `invalid-key`, `key-mismatch`. Also `no-valid-offset`, when `H(ss)` is out of range (probability below 2^-127).
- Scheme: 3

### `spendKey`

`stealthKeyFor` for a `Match` returned by the scanner.

```ts
function spendKey(masterKey: Uint8Array, match: Match): Uint8Array;
```

- Throws: `invalid-length`, `invalid-scalar`, `key-mismatch`. Also `no-valid-offset`, when `H(ss)` is out of range (probability below 2^-127).
- Scheme: 3

### `stealthKeyFor`

The one-time private key `(spending_sk + H(ss)) mod n` for a payment secret. Throws, never returns a key, unless `address(stealth_sk*G)` equals `stealthAddress`.

```ts
function stealthKeyFor(spendingKey: Uint8Array, stealthAddress: string | Uint8Array, sharedSecret: Uint8Array): Uint8Array;
```

- Throws: `invalid-length`, `invalid-scalar`, `key-mismatch`. Also `no-valid-offset`, when `H(ss)` is out of range (probability below 2^-127).
- Scheme: 3

## Scanner

### `bindScanner`

As `createScanner`, and also compares the keys recomputed from the tracking key with the registered meta-address (section 2.5). A corrupted tracking key fails here, not silently later.

```ts
function bindScanner(trackingKey: Uint8Array, metaAddress: MetaAddress, suite?: HybridSuite): Scanner;
```

- Throws: `invalid-length`, `invalid-scalar`, `invalid-point`, `key-mismatch`.
- Scheme: 3

### `createScanner`

Build a scanner from the 96-byte tracking key `viewing_ec || d || z` and `spending_pk`. Throws on a key of the wrong length, an invalid `viewing_ec`, or an invalid `spending_pk`, rather than returning a scanner that silently finds nothing.

```ts
function createScanner(trackingKey: Uint8Array, spendingPublicKey: Uint8Array, suite?: HybridSuite): Scanner;
```

- Throws: `invalid-length`, `invalid-scalar`, `invalid-point`.
- Scheme: 3

### `normalizeChainId`

A `chainId` as a bigint, or `null` when it is not a uint256: NaN, Infinity, a fraction, a negative or an unsafe integer number, or a bigint outside 0 to 2^256 - 1.

```ts
function normalizeChainId(value: unknown): bigint | null;
```

- Throws: nothing.
- Scheme: none

### `normalizeSchemeId`

A `schemeId` as a bigint, or `null` when it is not a uint256: NaN, Infinity, a fraction, a negative or an unsafe integer number, or a bigint outside 0 to 2^256 - 1. Values that come from JSON can be any of these, so scanning treats them as a skip instead of letting `BigInt()` throw.

```ts
function normalizeSchemeId(value: unknown): bigint | null;
```

- Throws: nothing.
- Scheme: none

### `scanAnnouncement`

ERC-8441 section 2.5 for one announcement. Returns the match, or `null` for every skip of section 2.7, malformed input included.

```ts
function scanAnnouncement(scanner: Scanner, announcement: AnnouncementFields): Match | null;
```

- Throws: nothing.
- Scheme: 3

### `scanAnnouncements`

Scan many announcements, deduplicating matches by stealth address (replays are permissionless). The first announcement wins and its metadata is not authenticated: use `scanLog` when you need every metadata and caller seen for one address.

```ts
function scanAnnouncements(scanner: Scanner, announcements: Iterable<AnnouncementFields>): Match[];
```

- Throws: nothing.
- Scheme: 3

### `AnnouncementFields`

One announcement as the scanners take it.

```ts
type AnnouncementFields = {
    schemeId?: number | bigint;
    chainId?: number | bigint;
    caller?: string | Uint8Array;
    stealthAddress: string | Uint8Array;
    ephemeralPubKey: Uint8Array;
    metadata: Uint8Array;
};
```

- Throws: nothing, it is a type.
- Scheme: 3

### `Match`

A payment the scanner found. `sharedSecret` is secret.

```ts
type Match = {
    chainId?: bigint;
    stealthAddress: Hex;
    sharedSecret: Uint8Array;
};
```

- Throws: nothing, it is a type.
- Scheme: 3

### `Scanner`

Keys a scanner recomputes once from the tracking key and then reuses (ERC-8441 section 2.8).

```ts
type Scanner = {
    viewingKey: Uint8Array;
    viewingPublicKey: Uint8Array;
    spendingPublicKey: Uint8Array;
    encapsulationKey: Uint8Array;
    decapsulationKey: Uint8Array;
    suite?: HybridSuite;
};
```

- Throws: nothing, it is a type.
- Scheme: 3

## Receiver handle

### `createReceiver`

Open a receiver from a seed or from `spending_sk` + tracking key. Inputs are copied, so the caller keeps ownership of (and responsibility for) its own buffers.

```ts
function createReceiver(keys: ReceiverKeys, suite?: HybridSuite): Receiver;
```

- Throws: `invalid-length`, `invalid-hex`, `invalid-scalar`, `invalid-key`. After `close()`, the methods of the handle throw `invalid-key`. `deriveStealthKey` on the handle throws as `spendKey` does.
- Scheme: 3

### `Receiver`

A key-holding receiver handle.

```ts
type Receiver = {
    readonly publicMetaAddress: Uint8Array;
    readonly publicMetaAddressHex: Hex;
    readonly closed: boolean;
    scan(announcements: Iterable<AnnouncementFields>): Match[];
    scanByChain(announcements: Iterable<ChainAnnouncement>): ChainMatch[];
    scanOne(announcement: AnnouncementFields): Match | null;
    deriveStealthKey(match: Match): Uint8Array;
    close(): void;
};
```

- Throws: nothing, it is a type.
- Scheme: 3

### `ReceiverKeys`

Either the 128-byte keygen seed, or `spending_sk` and the 96-byte tracking key, as bytes or hex.

```ts
type ReceiverKeys = {
    seed: Uint8Array | string;
} | {
    spendingKey: Uint8Array | string;
    trackingKey: Uint8Array | string;
};
```

- Throws: nothing, it is a type.
- Scheme: 3

### `deduplicationKey`

Canonical per-chain deduplication key `${chainId}:${stealthAddress.toLowerCase()}` (ERC-8441 section 2.5).

```ts
function deduplicationKey(chainId: bigint, stealthAddress: Hex): string;
```

- Throws: nothing.
- Scheme: 3

### `scanAnnouncementsByChain`

Scan announcements across multiple chains, deduplicating matches by `(chainId, stealthAddress)` (ERC-8441 section 2.5).

```ts
function scanAnnouncementsByChain(scanner: Scanner, announcements: Iterable<ChainAnnouncement>): ChainMatch[];
```

- Throws: nothing.
- Scheme: 3

### `ChainAnnouncement`

An announcement tagged with the chain ID where it was observed (ERC-8441 section 2.5).

```ts
type ChainAnnouncement = AnnouncementFields & {
    chainId: number | bigint;
};
```

- Throws: nothing, it is a type.
- Scheme: 3

### `ChainMatch`

A match tagged with its normalized chain ID, deduplicated per `(chainId, stealthAddress)`.

```ts
type ChainMatch = Match & {
    chainId: bigint;
};
```

- Throws: nothing, it is a type.
- Scheme: 3

## Scheme selection and log scans

### `confirmedHead`

The highest block a reader should ask for: `head - confirmations`, never below 0. Pass this as `toBlock`'s ceiling in a `SchemeReader`.

```ts
function confirmedHead(head: bigint, confirmations: bigint): bigint;
```

- Throws: `invalid-length`.
- Scheme: none

### `createScannerSet`

Build a scanner set. Throws on two scanners for one `schemeId`.

```ts
function createScannerSet(scanners: readonly Scanner[]): ScannerSet;
```

- Throws: `invalid-suite`.
- Scheme: 3

### `scanLog`

Scan announcements (for example from `decodeAnnouncementLog`) with a scanner set. Each announcement is processed only under the scanner for the `schemeId` it carries (section 2.3). Entries are keyed by scheme, `chainId` when the announcement has one, and stealth address, so the same address announced on two chains is two entries.

```ts
function scanLog(set: ScannerSet, announcements: Iterable<AnnouncementFields>): LogMatch[];
```

- Throws: nothing.
- Scheme: 3

### `scanWithCursors`

Scan every suite in the set from its own cursor (pattern from z0r0z/tacit PR 263). Each scheme is read and scanned independently: a failed read or a throwing scanner for one `schemeId` keeps that scheme's cursor where it was and is reported in `errors`, while every other scheme advances to `toBlock + 1`.

```ts
function scanWithCursors(set: ScannerSet, cursors: ReadonlyMap<number, bigint>, read: SchemeReader, startBlock?: bigint): Promise<CursorScanResult>;
```

- Throws: nothing when a read or a scan fails: the failure is in `errors`, per `schemeId`.
- Scheme: 3

### `selectSuite`

Sender-side choice from a fresh registry read: the first usable suite of `preference`, or `null` when the recipient has no usable entry. Never falls back to schemeId 1 unless `allowClassicalFallback` is `true`.

```ts
function selectSuite(entries: RegistryEntries, preference?: readonly HybridSuite[], options?: {
    allowClassicalFallback?: false;
}): SuiteChoice | null;
function selectSuite(entries: RegistryEntries, preference: readonly HybridSuite[] | undefined, options: SelectOptions): SuiteChoice | ClassicalChoice | null;
```

- Throws: `invalid-meta-address`, `downgrade-refused`.
- Scheme: 1 and 3

### `CLASSICAL_SCHEME_ID`

ERC-5564 `schemeId` 1: classical secp256k1, no KEM.

```ts
const CLASSICAL_SCHEME_ID = 1;
```

- Throws: nothing, it is a constant.
- Scheme: 1

### `ClassicalChoice`

A classical schemeId 1 choice: `spending_pk(33) || viewing_pk(33)`.

```ts
type ClassicalChoice = {
    suite: null;
    schemeId: typeof CLASSICAL_SCHEME_ID;
    metaAddress: Uint8Array;
};
```

- Throws: nothing, it is a type.
- Scheme: 1

### `CursorScanResult`

What `scanWithCursors` returns: matches, the next cursors and the failures per `schemeId`.

```ts
type CursorScanResult = {
    matches: LogMatch[];
    cursors: Map<number, bigint>;
    errors: Map<number, unknown>;
};
```

- Throws: nothing, it is a type.
- Scheme: 3

### `LogMatch`

One paid address found by `scanLog`, with every metadata and caller seen for it.

```ts
type LogMatch = {
    schemeId: number;
    match: Match;
    metadata: Uint8Array;
    announcements: ObservedAnnouncement[];
    metadataConflict: boolean;
};
```

- Throws: nothing, it is a type.
- Scheme: 3

### `ObservedAnnouncement`

One announcement that matched a stealth address: its metadata and, when known, the caller.

```ts
type ObservedAnnouncement = {
    metadata: Uint8Array;
    caller?: Hex;
};
```

- Throws: nothing, it is a type.
- Scheme: 3

### `RegistryEntries`

ERC-6538 entries a sender has just read for one registrant, keyed by `schemeId`.

```ts
type RegistryEntries = ReadonlyMap<number, Uint8Array | null>;
```

- Throws: nothing, it is a type.
- Scheme: 1 and 3

### `ScannerSet`

Scanners keyed by `schemeId`: every suite the recipient ever registered, retired ones included.

```ts
type ScannerSet = ReadonlyMap<number, Scanner>;
```

- Throws: nothing, it is a type.
- Scheme: 3

### `SchemeBatch`

Announcements a reader fetched for one `schemeId`, up to and including block `toBlock`.

```ts
type SchemeBatch = {
    toBlock: bigint;
    announcements: Iterable<AnnouncementFields>;
};
```

- Throws: nothing, it is a type.
- Scheme: 3

### `SchemeReader`

Fetch announcements for `schemeId` from block `fromBlock` (inclusive).

```ts
type SchemeReader = (schemeId: number, fromBlock: bigint) => SchemeBatch | Promise<SchemeBatch>;
```

- Throws: nothing, it is a type.
- Scheme: 3

### `SelectOptions`

Options of `selectSuite`. `allowClassicalFallback: true` permits a schemeId 1 result.

```ts
type SelectOptions = {
    allowClassicalFallback?: boolean;
};
```

- Throws: nothing, it is a type.
- Scheme: 1 and 3

### `SuiteChoice`

A usable hybrid entry: its suite and meta-address.

```ts
type SuiteChoice = {
    suite: HybridSuite;
    metaAddress: Uint8Array;
};
```

- Throws: nothing, it is a type.
- Scheme: 3

## Announcer and registry calldata

### `decodeAnnouncementLog`

Decode an `Announcement` log. `null` for any other event or a malformed log, so a log scan skips it.

```ts
function decodeAnnouncementLog(log: {
    topics: readonly string[];
    data: string;
    address?: string;
}, options?: {
    announcer?: string | Uint8Array;
}): AnnouncementLog | null;
```

- Throws: nothing.
- Scheme: 1 and 3

### `decodeStealthMetaAddressResult`

Decode the `eth_call` result of `stealthMetaAddressOf`. `null` for an empty entry, which a sender MUST treat as unregistered.

```ts
function decodeStealthMetaAddressResult(returnData: string | Uint8Array, suite?: HybridSuite): MetaAddress | null;
```

- Throws: `invalid-hex`, `invalid-point`, `invalid-meta-address`, `invalid-encapsulation-key`, `invalid-abi`.
- Scheme: 3

### `encodeAnnounce`

Calldata for `announce(uint256 schemeId, address stealthAddress, bytes ephemeralPubKey, bytes metadata)`. This is the call a sender makes right before paying, so it refuses what no scanner could find: a `schemeId` that is not a non-negative safe integer, an empty `metadata` (the view tag is `metadata[0]`, every scanner skips an announcement without it), and for a registered hybrid suite an `ephemeralPubKey` of the wrong length (1121 bytes under schemeId 3) or whose first 33 bytes are not a compressed secp256k1 point.

```ts
function encodeAnnounce(call: AnnouncementCall): Hex;
```

- Throws: `invalid-length`, `invalid-hex`, `invalid-point`, `invalid-suite`.
- Scheme: 1 and 3

### `encodeAnnounceFor`

Calldata for `announce` built from what `generateStealthAddress` returned, so the address, the `epk || ct` and the view tag cannot be mixed up. `tokenMetadata` is the optional ERC-5564 part that follows the view tag, for example `nativeTransferMetadata(generated.viewTag, amount).slice(1)`. `generated.viewTag` must be an integer from 0 to 255.

```ts
function encodeAnnounceFor(generated: GeneratedStealthAddress, tokenMetadata?: Uint8Array, schemeId?: number): Hex;
```

- Throws: `invalid-length`, `invalid-hex`, `invalid-point`, `invalid-suite`.
- Scheme: 1 and 3

### `encodeRegisterKeys`

Calldata for `registerKeys(uint256 schemeId, bytes stealthMetaAddress)`. A value for schemeId 3, or for any other registered hybrid suite, is validated first.

```ts
function encodeRegisterKeys(metaAddress: Uint8Array, schemeId?: number): Hex;
```

- Throws: `invalid-suite`, `invalid-hex`, `invalid-point`, `invalid-meta-address`, `invalid-encapsulation-key`.
- Scheme: 1 and 3

### `encodeStealthMetaAddressOf`

Calldata for `stealthMetaAddressOf(address registrant, uint256 schemeId)`.

```ts
function encodeStealthMetaAddressOf(registrant: string | Uint8Array, schemeId?: number): Hex;
```

- Throws: `invalid-suite`, `invalid-length`, `invalid-hex`.
- Scheme: 1 and 3

### `erc20TransferMetadata`

ERC-5564 metadata for an ERC-20 payment: view tag, `transfer` selector, token, amount. The view tag must be an integer from 0 to 255.

```ts
function erc20TransferMetadata(tag: number, token: string | Uint8Array, amount: bigint): Uint8Array;
```

- Throws: `invalid-length`, `invalid-hex`.
- Scheme: 1 and 3

### `nativeTransferMetadata`

ERC-5564 metadata for a native ETH payment: view tag, `0xeeeeeeee`, `0xEeee...EEeE`, amount. The view tag must be an integer from 0 to 255.

```ts
function nativeTransferMetadata(tag: number, amountWei: bigint): Uint8Array;
```

- Throws: `invalid-length`, `invalid-hex`.
- Scheme: 1 and 3

### `ANNOUNCEMENT_TOPIC`

`keccak256("Announcement(uint256,address,address,bytes,bytes)")`.

```ts
const ANNOUNCEMENT_TOPIC: Hex;
```

- Throws: nothing, it is a constant.
- Scheme: 1 and 3

### `AnnouncementCall`

The arguments of `encodeAnnounce`.

```ts
type AnnouncementCall = {
    schemeId?: number;
    stealthAddress: string | Uint8Array;
    ephemeralPubKey: Uint8Array;
    metadata: Uint8Array;
};
```

- Throws: nothing, it is a type.
- Scheme: 1 and 3

### `AnnouncementLog`

A decoded `Announcement` event.

```ts
type AnnouncementLog = {
    emitter?: Hex;
    schemeId: bigint;
    stealthAddress: Hex;
    caller: Hex;
    ephemeralPubKey: Uint8Array;
    metadata: Uint8Array;
};
```

- Throws: nothing, it is a type.
- Scheme: 1 and 3

## Keys from a master

### `deriveKeygenSeed`

`HKDF-SHA256(ikm = master, salt = absent, info = DS || u64be(schemeId) || u64be(|name|) || name || u64be(j), L = length)`. Absent salt means HashLen zero bytes (RFC 5869).

```ts
function deriveKeygenSeed(master: Uint8Array, schemeId: number, schemeName: string, index: number, length: number): Uint8Array;
```

- Throws: `invalid-length`, `invalid-suite`.
- Scheme: 3

### `deriveKeys`

Derive schemeId 3 keys from a 32-byte master, starting at `startIndex`. A seed that keygen rejects (probability about 2^-127) advances the index.

```ts
function deriveKeys(master: Uint8Array, startIndex?: number, suite?: HybridSuite): KeyGenOutput & {
    keygenIndex: number;
};
```

- Throws: `invalid-length`, `invalid-key`.
- Scheme: 3

## Backup and the ERC-8543 recovery registry

### `backupSeedToWords`

`E` as 24 BIP-39 words (English list): its 256 bits and an 8-bit SHA-256 checksum.

```ts
function backupSeedToWords(seed: Uint8Array): string;
```

- Throws: `invalid-length`, `invalid-key`.
- Scheme: none

### `deriveBackup`

Everything one 24-word backup restores for `account`: the ERC-8543 entry values and the scheme 3 key set. Throws if any two derived secrets coincide (a domain-separation failure, never expected).

```ts
function deriveBackup(seed: Uint8Array, account: AddressLike, options?: BackupOptions): Backup;
```

- Throws: `invalid-length`, `invalid-hex`, `invalid-key`. `RangeError` for a number that is not an integer.
- Scheme: 3

### `deriveRecoveryKey`

`ML-DSA-44.KeyGen_internal(xi)` (FIPS 204 Algorithm 6) and its ERC-8543 commitment under `0xD1`.

```ts
function deriveRecoveryKey(seed: Uint8Array, account: AddressLike): RecoveryKey;
```

- Throws: `invalid-length`, `invalid-hex`, `invalid-key`.
- Scheme: none

### `deriveRecoveryKeySeed`

ML-DSA-44 seed `xi = keccak256(abi.encode(ML_DSA_44_KEY_TAG, E, account))`.

```ts
function deriveRecoveryKeySeed(seed: Uint8Array, account: AddressLike): Uint8Array;
```

- Throws: `invalid-length`, `invalid-hex`, `invalid-key`.
- Scheme: none

### `deriveRotationSecret`

`keccak256(abi.encode(SECRET_TAG, E, chainid, account, nonce))`, `nonce` = the entry's rotation count.

```ts
function deriveRotationSecret(seed: Uint8Array, chainId: bigint | number, account: AddressLike, nonce: number): Uint8Array;
```

- Throws: `invalid-length`, `invalid-hex`, `invalid-key`. `RangeError` for a number that is not an integer.
- Scheme: none

### `deriveStealthMaster`

ERC-8441 scheme 3 keygen master from the same seed: `keccak256(abi.encode(STEALTH_MASTER_TAG, E, account))`. Not from ERC-8543 or ERC-8441.

```ts
function deriveStealthMaster(seed: Uint8Array, account: AddressLike): Uint8Array;
```

- Throws: `invalid-length`, `invalid-hex`, `invalid-key`.
- Scheme: 3

### `encodeRecoveryRegister`

Calldata for `register(uint8 alg, bytes32 commitment, bytes32 rotationHash)`. Building it sends nothing.

```ts
function encodeRecoveryRegister(alg: number, commitment: Bytes32Like, rotationHashValue: Bytes32Like): Hex;
```

- Throws: `invalid-length`, `invalid-hex`, `invalid-key`.
- Scheme: none

### `backupSeedFromPhrase`

`E` from a phrase the wallet already has. Default: merged ERC-8499, through the sub-root `erc-8543/registry` (same as `backupSeedFromPhraseSubRoot`).

```ts
function backupSeedFromPhrase(phrase: string, passphrase?: string): Uint8Array;
```

- Throws: `invalid-key`.
- Scheme: none

### `backupSeedFromPhraseLegacy`

Legacy, opt-in: `E` from a phrase the wallet already has, as the ERC-8543 draft text (ethereum/ERCs PR 2313 at af759c05) writes it: the ERC-8499 application secret for account `0` under the label `PQRecoveryRegistry/E/v1`, taken from the root `R`. Merged ERC-8499 forbids deriving from a root, so this exists only to restore registrations made with it.

```ts
function backupSeedFromPhraseLegacy(phrase: string, passphrase?: string): Uint8Array;
```

- Throws: `invalid-key`.
- Scheme: none

### `backupSeedFromPhraseSubRoot`

`E` under merged ERC-8499: `K = sub-root(R, "erc-8543/registry")`, then the application secret for account `0` under `PQRecoveryRegistry/E/v1` from `K`. This is the same function as `backupSeedFromPhrase`; the name stays for callers that adopted it before it became the default.

```ts
function backupSeedFromPhraseSubRoot(phrase: string, passphrase?: string): Uint8Array;
```

- Throws: `invalid-key`.
- Scheme: none

### `checkRecoveryEntry`

What a wallet should tell the user about the entry for their account, against the key it derived. Records facts only; the recovery policy is the consumer's (fork, account or validator).

```ts
function checkRecoveryEntry(entry: RecoveryEntry, expected: {
    alg: number;
    publicKey: Uint8Array;
} | {
    alg: number;
    commitment: Bytes32Like;
}, cutoff?: bigint | number): RecoveryEntryCheck;
```

- Throws: `invalid-length`, `invalid-hex`, `invalid-key`. `RangeError` for a number that is not an integer.
- Scheme: none

### `decodeEntryOf`

Decodes the 8-word ABI return of `entryOf`. Throws on a short return or a non-canonical word.

```ts
function decodeEntryOf(returnData: Bytes32Like): RecoveryEntry;
```

- Throws: `invalid-hex`, `invalid-abi`.
- Scheme: none

### `decodeEntryStorage`

Decodes the three storage words at `entryStorageSlot(account)`, with the packing ERC-8543 fixes.

```ts
function decodeEntryStorage(base: Bytes32Like, plus1: Bytes32Like, plus2: Bytes32Like): RecoveryEntry;
```

- Throws: `invalid-length`, `invalid-hex`.
- Scheme: none

### `encodeEntryOf`

Calldata for `entryOf(address)`. A view call: building it sends nothing.

```ts
function encodeEntryOf(account: AddressLike): Hex;
```

- Throws: `invalid-length`, `invalid-hex`.
- Scheme: none

### `entryStorageSlot`

Storage slot of an account's entry: `keccak256(abi.encode(account, uint256(0)))`. Fields sit at `base`, `base + 1`, `base + 2`.

```ts
function entryStorageSlot(account: AddressLike): Hex;
```

- Throws: `invalid-length`, `invalid-hex`.
- Scheme: none

### `generateBackupSeed`

32 fresh bytes from the platform CSPRNG. Never derive `E` from the account's secp256k1 key.

```ts
function generateBackupSeed(): Uint8Array;
```

- Throws: nothing.
- Scheme: none

### `recoveryCommitment`

`keccak256(abi.encodePacked(uint8 alg, pk))`. Same as the registry's `commitmentOf(alg, pk)`.

```ts
function recoveryCommitment(alg: number, publicKey: Uint8Array): Hex;
```

- Throws: `invalid-length`, `invalid-key`.
- Scheme: none

### `recoveryNativeAddress`

Last 20 bytes of the commitment: the EIP-7932 `keccak(alg || pk)[12:]` address ERC-8543 says the key would control natively. EIP-8051 text currently describes `keccak256(pubkey)[12:]` instead, so treat this as ERC-8543's reading, not settled protocol.

```ts
function recoveryNativeAddress(commitment: Bytes32Like): Hex;
```

- Throws: `invalid-length`, `invalid-hex`.
- Scheme: none

### `registerDigest`

EIP-712 values for `registerFor`: the struct hash, the domain separator and the digest to sign.

```ts
function registerDigest(message: RegisterMessage): {
    structHash: Hex;
    domainSeparator: Hex;
    digest: Hex;
};
```

- Throws: `invalid-length`, `invalid-hex`, `invalid-key`. `RangeError` for a number that is not an integer.
- Scheme: none

### `rotationHash`

`keccak256(abi.encode(ROTATION_TAG, chainid, registry, account, secret))`, as `rotationHashOf`.

```ts
function rotationHash(chainId: bigint | number, registry: AddressLike, account: AddressLike, secret: Bytes32Like): Hex;
```

- Throws: `invalid-length`, `invalid-hex`. `RangeError` for a number that is not an integer.
- Scheme: none

### `sealHash`

`keccak256(abi.encode(SEAL_TAG, chainid, registry, account, alg, commitment, nextRotationHash, secret))`, as `sealOf`.

```ts
function sealHash(chainId: bigint | number, registry: AddressLike, account: AddressLike, alg: number, commitment: Bytes32Like, nextRotationHash: Bytes32Like, secret: Bytes32Like): Hex;
```

- Throws: `invalid-length`, `invalid-hex`, `invalid-key`. `RangeError` for a number that is not an integer.
- Scheme: none

### `wordsToBackupSeed`

The 32 bytes the 24 words encode. This is BIP-39 entropy, not the PBKDF2 BIP-39 seed.

```ts
function wordsToBackupSeed(words: string): Uint8Array;
```

- Throws: `invalid-key`.
- Scheme: none

### `ALG_ML_DSA_44`

EIP-7932 algorithm type of ML-DSA-44 (FIPS 204), assigned by EIP-8051 and listed in ERC-8543.

```ts
const ALG_ML_DSA_44 = 209;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `BACKUP_SEED_LENGTH`

Length of the backup seed `E` in bytes.

```ts
const BACKUP_SEED_LENGTH = 32;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `ERC8543_CODE_HASH`

Runtime code hash ERC-8543 gives for every chain.

```ts
const ERC8543_CODE_HASH = "0x7f1f76240688d5064125d2a3601cd0e23e1296ca2703394140729d6929bbc59d";
```

- Throws: nothing, it is a constant.
- Scheme: none

### `ERC8543_E_LABEL`

Label ERC-8543 gives for taking `E` from an existing BIP-39 phrase through ERC-8499.

```ts
const ERC8543_E_LABEL = "PQRecoveryRegistry/E/v1";
```

- Throws: nothing, it is a constant.
- Scheme: none

### `ERC8543_E_SUB_ROOT_LABEL`

Sub-root label for ERC-8543's `E` agreed in ethereum/ERCs PR 2313 (not yet in the ERC-8543 text).

```ts
const ERC8543_E_SUB_ROOT_LABEL = "erc-8543/registry";
```

- Throws: nothing, it is a constant.
- Scheme: none

### `ERC8543_REGISTRY`

ERC-8543 registry, the same address on Ethereum, Base, Arbitrum One and OP Mainnet.

```ts
const ERC8543_REGISTRY = "0x0000000000002128fD14004c9f5EA831e93f2022";
```

- Throws: nothing, it is a constant.
- Scheme: none

### `ERC8810_CODE_HASH`

Deprecated name of `ERC8543_CODE_HASH`.

```ts
const ERC8810_CODE_HASH: typeof ERC8543_CODE_HASH;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `ERC8810_REGISTRY`

Deprecated name of `ERC8543_REGISTRY`.

```ts
const ERC8810_REGISTRY: typeof ERC8543_REGISTRY;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `MAX_SIGNATURE_LIFETIME`

ERC-8543 limit on a `registerFor` signature deadline, in seconds (7 days).

```ts
const MAX_SIGNATURE_LIFETIME = 604800;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `ML_DSA_44_KEY_TAG`

`keccak256("PQRecoveryRegistry/ml-dsa-44/v1")`.

```ts
const ML_DSA_44_KEY_TAG: Hex;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `ML_DSA_44_PUBLIC_KEY_LENGTH`

ML-DSA-44 public key length (FIPS 204 encoding, not the expanded verifier form).

```ts
const ML_DSA_44_PUBLIC_KEY_LENGTH = 1312;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `REGISTER_TYPEHASH`

EIP-712 `REGISTER_TYPEHASH` of ERC-8543.

```ts
const REGISTER_TYPEHASH: Hex;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `ROTATION_DELAY`

ERC-8543 rotation delay, in seconds (7 days).

```ts
const ROTATION_DELAY = 604800;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `ROTATION_TAG`

`keccak256("PQRecoveryRegistry/rotation/v1")`.

```ts
const ROTATION_TAG: Hex;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `SEAL_TAG`

`keccak256("PQRecoveryRegistry/seal/v1")`.

```ts
const SEAL_TAG: Hex;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `SECRET_TAG`

`keccak256("PQRecoveryRegistry/secret/v1")`.

```ts
const SECRET_TAG: Hex;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `STEALTH_MASTER_LABEL`

Label of the stealth master. The old ERC number in it is kept on purpose: another label gives other keys.

```ts
const STEALTH_MASTER_LABEL = "erc8441-ts/erc-8810-backup/erc-8441-scheme-3-master/v1";
```

- Throws: nothing, it is a constant.
- Scheme: 3

### `STEALTH_MASTER_TAG`

`keccak256` of `STEALTH_MASTER_LABEL`.

```ts
const STEALTH_MASTER_TAG: Hex;
```

- Throws: nothing, it is a constant.
- Scheme: 3

### `Backup`

Everything `deriveBackup` restores. Holds secrets.

```ts
type Backup = {
    account: Hex;
    recovery: RecoveryKey & {
        chainId: bigint;
        nonce: number;
        secret: Uint8Array;
        rotationHash: Hex;
    };
    stealth: KeyGenOutput & {
        keygenIndex: number;
        master: Uint8Array;
    };
};
```

- Throws: nothing, it is a type.
- Scheme: 3

### `BackupOptions`

Options of `deriveBackup`.

```ts
type BackupOptions = {
    chainId?: bigint | number;
    nonce?: number;
    registry?: AddressLike;
    keygenIndex?: number;
    suite?: HybridSuite;
};
```

- Throws: nothing, it is a type.
- Scheme: 3

### `RecoveryEntry`

`IPQRecoveryRegistry.Entry` as `entryOf` returns it and as storage packs it.

```ts
type RecoveryEntry = {
    commitment: Hex;
    rotationHash: Hex;
    registeredAt: bigint;
    updatedAt: bigint;
    nonce: number;
    alg: number;
    keyAuthorized: boolean;
    contestedAt: bigint;
};
```

- Throws: nothing, it is a type.
- Scheme: none

### `RecoveryEntryCheck`

What `checkRecoveryEntry` found, with warnings to show.

```ts
type RecoveryEntryCheck = {
    registered: boolean;
    matchesKey: boolean;
    keyAuthorized: boolean;
    contested: boolean;
    beforeCutoff: boolean | undefined;
    warnings: string[];
};
```

- Throws: nothing, it is a type.
- Scheme: none

### `RecoveryKey`

The ML-DSA-44 recovery key and its commitment. Holds secrets.

```ts
type RecoveryKey = {
    keySeed: Uint8Array;
    publicKey: Uint8Array;
    secretKey: Uint8Array;
    alg: number;
    commitment: Hex;
};
```

- Throws: nothing, it is a type.
- Scheme: none

### `RegisterMessage`

The EIP-712 message of `registerFor`. `registry` defaults to `ERC8543_REGISTRY`.

```ts
type RegisterMessage = {
    chainId: bigint | number;
    registry?: AddressLike;
    account: AddressLike;
    alg: number;
    commitment: Bytes32Like;
    rotationHash: Bytes32Like;
    deadline: bigint | number;
};
```

- Throws: nothing, it is a type.
- Scheme: none

## Backup check record

### `assertMetaAddressMatchesBackup`

A meta-address read from somewhere else (ERC-6538 registry, a cache, a QR code) is accepted only if it is the one a verified record covers.

```ts
function assertMetaAddressMatchesBackup(record: BackupCheck, metaAddress: Uint8Array | Hex): void;
```

- Throws: `invalid-length`, `invalid-hex`, `invalid-point`, `invalid-meta-address`, `invalid-encapsulation-key`, `invalid-abi`, `unsupported-backup`, `backup-checksum`.
- Scheme: 3

### `backupCheckChecksum`

The checksum over the public data. Refuses an unknown version or schemeId before hashing.

```ts
function backupCheckChecksum(fields: Omit<BackupCheck, 'checksum'>): Hex;
```

- Throws: `invalid-length`, `invalid-hex`, `invalid-point`, `invalid-meta-address`, `invalid-encapsulation-key`, `invalid-abi`, `unsupported-backup`.
- Scheme: 3

### `createBackupCheck`

Build the record when the backup is made. Holds no secret.

```ts
function createBackupCheck(seed: Uint8Array, account: string | Uint8Array, options?: BackupOptions): BackupCheck;
```

- Throws: `invalid-length`, `invalid-hex`, `invalid-key`, `unsupported-backup`. `RangeError` for a number that is not an integer.
- Scheme: 3

### `encodeBackupCheckText`

Compact text form without the meta-address (it can be re-derived): prefix:version:schemeId:account:index:commitment:checksum.

```ts
function encodeBackupCheckText(record: BackupCheck): string;
```

- Throws: `invalid-length`, `invalid-hex`, `invalid-point`, `invalid-meta-address`, `invalid-encapsulation-key`, `invalid-abi`, `unsupported-backup`, `backup-checksum`.
- Scheme: 3

### `parseBackupCheckText`

Parse the text form. Refuses an unknown prefix, version or schemeId before anything else.

```ts
function parseBackupCheckText(text: string, metaAddress: Uint8Array | Hex): BackupCheck;
```

- Throws: `invalid-length`, `invalid-hex`, `invalid-point`, `invalid-meta-address`, `invalid-encapsulation-key`, `invalid-abi`, `unsupported-backup`, `backup-checksum`.
- Scheme: 3

### `verifyBackupCheck`

Check a record and the restored seed against it. Order: version and schemeId (refuse unknown), then the checksum over the recorded public data (refuse a swapped meta-address or commitment), then the seed must restore exactly the recorded meta-address and commitment.

```ts
function verifyBackupCheck(record: BackupCheck, seed?: Uint8Array): void;
```

- Throws: `invalid-length`, `invalid-hex`, `invalid-point`, `invalid-key`, `invalid-meta-address`, `invalid-encapsulation-key`, `invalid-abi`, `unsupported-backup`, `backup-checksum`, `key-mismatch`.
- Scheme: 3

### `BACKUP_CHECK_LABEL`

Label of the backup check record.

```ts
const BACKUP_CHECK_LABEL = "erc8441-ts/backup-check/v1";
```

- Throws: nothing, it is a constant.
- Scheme: 3

### `BACKUP_CHECK_SCHEME_ID`

Only schemeId 3 (ERC-8441, ML-KEM-768 + secp256k1) is supported by version 1.

```ts
const BACKUP_CHECK_SCHEME_ID: number;
```

- Throws: nothing, it is a constant.
- Scheme: 3

### `BACKUP_CHECK_TAG`

`keccak256` of `BACKUP_CHECK_LABEL`.

```ts
const BACKUP_CHECK_TAG: Hex;
```

- Throws: nothing, it is a constant.
- Scheme: 3

### `BACKUP_CHECK_VERSION`

The only record version this package reads and writes.

```ts
const BACKUP_CHECK_VERSION = 1;
```

- Throws: nothing, it is a constant.
- Scheme: 3

### `BackupCheck`

The backup check record. Holds no secret.

```ts
type BackupCheck = {
    version: number;
    schemeId: number;
    account: Hex;
    keygenIndex: number;
    metaAddress: Hex;
    recoveryCommitment: Hex;
    checksum: Hex;
};
```

- Throws: nothing, it is a type.
- Scheme: 3

## ERC-8499 key derivation

### `erc8499AppSecret`

`secret = HKDF-Expand(K, 0x03 || be32(account) || be16(L) || len8(label) || label, L)`. Secret.

```ts
function erc8499AppSecret(subRoot: Uint8Array, label: string, account?: number, length?: number): Uint8Array;
```

- Throws: `invalid-length`.
- Scheme: none

### `erc8499ChainSubRoot`

The sub-root of a chain (default every EVM chain, `slip44:60`) straight from a phrase. Secret.

```ts
function erc8499ChainSubRoot(phrase: string, passphrase?: string, label?: string): Uint8Array;
```

- Throws: `invalid-key`.
- Scheme: none

### `erc8499Fingerprint`

`fingerprint = HKDF-Expand(K, 0x05 || be16(4), 4)`, 8 hex digits. Derived from a sub-root, never from a root.

```ts
function erc8499Fingerprint(subRoot: Uint8Array): string;
```

- Throws: `invalid-length`.
- Scheme: none

### `erc8499Info`

`info = purpose || be32(account) || be16(L) || len8(name) || name || tail`.

```ts
function erc8499Info(purpose: number, account: number, length: number, name: Uint8Array, tail?: Uint8Array): Uint8Array;
```

- Throws: `invalid-length`.
- Scheme: none

### `erc8499StatefulSeed`

`seed = HKDF-Expand(K, 0x02 || be32(account) || be16(L) || len8(t) || t || context || instance, L)`, the optional stateful seed. `context` and `instance` are 32 bytes each.

```ts
function erc8499StatefulSeed(subRoot: Uint8Array, keyType: string, context: Uint8Array, instance: Uint8Array, length?: number, account?: number): Uint8Array;
```

- Throws: `invalid-length`.
- Scheme: none

### `erc8499StatelessSeed`

`seed = HKDF-Expand(K, 0x01 || be32(account) || be16(L) || len8(t) || t, L)`, a stateless seed under a sub-root. Secret.

```ts
function erc8499StatelessSeed(subRoot: Uint8Array, keyType: string, length: number, account?: number): Uint8Array;
```

- Throws: `invalid-length`.
- Scheme: none

### `erc8499SubRoot`

`K = HKDF-Expand(parent, 0x04 || be16(64) || len8(label) || label, 64)`, a sub-root (ERC-8499). `parent` is a root or a sub-root.

```ts
function erc8499SubRoot(parent: Uint8Array, label: string, parentIsRoot?: boolean): Uint8Array;
```

- Throws: `invalid-length`, `invalid-key`.
- Scheme: none

### `erc8499SubRootInfo`

`info = 0x04 || be16(64) || len8(label) || label`, the info of a sub-root. No account.

```ts
function erc8499SubRootInfo(label: string): Uint8Array;
```

- Throws: `invalid-length`, `invalid-key`.
- Scheme: none

### `isErc8499ChainLabel`

True for `slip44:<coin type>`, the coin type in decimal without leading zeros and below 2^31.

```ts
function isErc8499ChainLabel(label: string): boolean;
```

- Throws: nothing.
- Scheme: none

### `erc8499RandomRoot`

`R` from at least 32 bytes of CSPRNG input, for a key holder without a phrase.

```ts
function erc8499RandomRoot(ikm: Uint8Array): Uint8Array;
```

- Throws: `invalid-length`.
- Scheme: none

### `erc8499Root`

`R = HKDF-Extract(salt = "HBKD/v1", IKM = BIP39-Seed(M, P))`, 64 bytes. Secret.

```ts
function erc8499Root(phrase: string, passphrase?: string): Uint8Array;
```

- Throws: `invalid-key`.
- Scheme: none

### `normalizePhrase`

Brings what a user typed into the form ERC-8499 hashes: NFKD, lower case, single spaces. Throws on a word outside the English list or a failed BIP-39 checksum (ERC-8499 MUST reject both).

```ts
function normalizePhrase(phrase: string): string;
```

- Throws: `invalid-key`.
- Scheme: none

### `ERC8499_EVM_CHAIN_LABEL`

The chain label of every EVM chain, whatever its chain ID.

```ts
const ERC8499_EVM_CHAIN_LABEL = "slip44:60";
```

- Throws: nothing, it is a constant.
- Scheme: none

### `ERC8499_PURPOSE_FINGERPRINT`

Purpose byte of a sub-root's fingerprint (ERCs PR 2370 head 2f158bcd).

```ts
const ERC8499_PURPOSE_FINGERPRINT = 5;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `ERC8499_PURPOSE_SUB_ROOT`

Purpose byte of a sub-root (ERC-8499 with sub-roots, ethereum/ERCs PR 2370).

```ts
const ERC8499_PURPOSE_SUB_ROOT = 4;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `ERC8499_PURPOSE_APP_SECRET`

Purpose byte of an application secret.

```ts
const ERC8499_PURPOSE_APP_SECRET = 3;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `ERC8499_PURPOSE_STATEFUL`

Purpose byte of a stateful seed.

```ts
const ERC8499_PURPOSE_STATEFUL = 2;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `ERC8499_PURPOSE_STATELESS`

Purpose byte of a stateless seed.

```ts
const ERC8499_PURPOSE_STATELESS = 1;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `ERC8499_SALT`

The HKDF-Extract salt of an ERC-8499 root.

```ts
const ERC8499_SALT = "HBKD/v1";
```

- Throws: nothing, it is a constant.
- Scheme: none

## Key rotation

### `checkCachedMetaAddress`

Compare a cached meta-address with a fresh registry read (`null` or empty = unregistered). The cache itself must be a valid meta-address of `suite`, otherwise this throws: a corrupt cache is a caller bug, not a registry state.

```ts
function checkCachedMetaAddress(cached: Uint8Array, fresh: Uint8Array | null, suite?: HybridSuite): CachedMetaAddressStatus;
```

- Throws: `invalid-point`, `invalid-meta-address`, `invalid-encapsulation-key`.
- Scheme: 3

### `createKeyHistory`

Bind one scanner per key generation, each checked against its own meta-address. Throws on a duplicate generation, a duplicate meta-address, a tracking key that does not belong to its meta-address, or a `current` generation that is not in the list.

```ts
function createKeyHistory(generations: readonly KeyGeneration[], current: number, suite?: HybridSuite): KeyHistory;
```

- Throws: `invalid-length`, `invalid-scalar`, `invalid-point`, `invalid-meta-address`, `invalid-encapsulation-key`, `invalid-suite`, `key-mismatch`.
- Scheme: 3

### `metaAddressHash`

`keccak256(meta)`, the form ERC-8441 section 4 commits to. Handy as a cache key.

```ts
function metaAddressHash(metaAddress: Uint8Array): Hex;
```

- Throws: nothing.
- Scheme: 3

### `scanKeyHistory`

Scan announcements under every generation. A match under a non-current generation is a payment made from a stale cached meta-address: it is returned with `stale: true` so the wallet can tell the user, and so the sender can be asked to refresh. Deduplicated by `(chainId, stealthAddress)` when `chainId` is present, or by stealth address for single-chain feeds.

```ts
function scanKeyHistory(history: KeyHistory, announcements: Iterable<AnnouncementFields>): HistoryMatch[];
```

- Throws: nothing.
- Scheme: 3

### `CachedMetaAddressStatus`

What `checkCachedMetaAddress` found: `current`, `stale`, `cleared` or `invalid`.

```ts
type CachedMetaAddressStatus = {
    status: 'current';
    metaAddress: Uint8Array;
} | {
    status: 'stale';
    metaAddress: Uint8Array;
    cachedHash: Hex;
    currentHash: Hex;
} | {
    status: 'cleared';
} | {
    status: 'invalid';
};
```

- Throws: nothing, it is a type.
- Scheme: 3

### `HistoryMatch`

A match with the key generation it was paid to.

```ts
type HistoryMatch = {
    match: Match;
    generation: number;
    stale: boolean;
    metaHash: Hex;
};
```

- Throws: nothing, it is a type.
- Scheme: 3

### `KeyGeneration`

One generation of keys, the input of `createKeyHistory`.

```ts
type KeyGeneration = {
    generation: number;
    trackingKey: Uint8Array;
    metaAddress: Uint8Array;
};
```

- Throws: nothing, it is a type.
- Scheme: 3

### `KeyHistory`

The bound scanners of every generation.

```ts
type KeyHistory = {
    suite: HybridSuite;
    current: number;
    entries: readonly {
        generation: number;
        metaHash: Hex;
        scanner: Scanner;
    }[];
};
```

- Throws: nothing, it is a type.
- Scheme: 3

## Address poisoning check

### `checkRecipientPoisoning`

Read `eth_getCode(recipient)` and classify it. Call this before showing a recipient taken from history.

```ts
function checkRecipientPoisoning(recipient: string, getCode: GetCode, list?: readonly string[]): Promise<PoisoningCheck>;
```

- Throws: `TypeError` when `recipient` is not a 20-byte hex address. A failed `getCode` call is passed on.
- Scheme: none

### `classifyRecipientCode`

Classify code already read for `recipient`. Pure, no RPC.

```ts
function classifyRecipientCode(recipient: string, code: string | null | undefined, list?: readonly string[]): PoisoningCheck;
```

- Throws: `TypeError` when `recipient` is not a 20-byte hex address.
- Scheme: none

### `getCodeFromProvider`

A `GetCode` backed by an EIP-1193 provider.

```ts
function getCodeFromProvider(provider: Eip1193Like): GetCode;
```

- Throws: nothing itself. The returned function passes on a failed provider request.
- Scheme: none

### `parseDelegation`

The delegate address from EIP-7702 code `0xef0100 || address`, lowercased, or `null` when the code is empty, malformed or ordinary contract code.

```ts
function parseDelegation(code: string | null | undefined): string | null;
```

- Throws: nothing.
- Scheme: none

### `DELEGATION_PREFIX`

EIP-7702 delegation designator prefix.

```ts
const DELEGATION_PREFIX = "0xef0100";
```

- Throws: nothing, it is a constant.
- Scheme: none

### `KNOWN_POISONING_DELEGATES`

Delegates seen behind EIP-7702 look-alike accounts.

```ts
const KNOWN_POISONING_DELEGATES: readonly string[];
```

- Throws: nothing, it is a constant.
- Scheme: none

### `POISONING_LIST_SOURCE`

Where the initial delegate list comes from.

```ts
const POISONING_LIST_SOURCE: string;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `POISONING_WARNING`

Warning text a wallet can show as is.

```ts
const POISONING_WARNING: string;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `Eip1193Like`

Minimal EIP-1193 provider shape (MetaMask, a Snap's `ethereum`, viem transports).

```ts
type Eip1193Like = {
    request: (args: {
        method: string;
        params?: unknown[];
    }) => Promise<unknown>;
};
```

- Throws: nothing, it is a type.
- Scheme: none

### `GetCode`

Reads code at an address.

```ts
type GetCode = (address: string) => Promise<string>;
```

- Throws: nothing, it is a type.
- Scheme: none

### `PoisoningCheck`

The result of a poisoning check.

```ts
type PoisoningCheck = {
    recipient: string;
    code: string;
    delegate: string | null;
    knownPoisoning: boolean;
    warning: string | null;
};
```

- Throws: nothing, it is a type.
- Scheme: none

## Scheme choice and privacy notes

### `chooseScheme`

Sender-side choice with scheme 3 as the default. Returns scheme 3 for a valid scheme 3 entry, else a 66-byte scheme 1 entry with `CLASSICAL_ONLY_NOTE`, or `null` when neither is usable.

```ts
function chooseScheme(entries: ReadonlyMap<number, Uint8Array | null>): SchemeChoice | null;
```

- Throws: nothing.
- Scheme: 1 and 3

### `discoveryPrivacy`

Discovery privacy of a scheme. Throws for schemes this package does not describe.

```ts
function discoveryPrivacy(schemeId: number | bigint): DiscoveryPrivacy;
```

- Throws: `invalid-suite`.
- Scheme: 1 and 3

### `CLASSICAL_ONLY_NOTE`

Note shown or returned whenever scheme 1 is used.

```ts
const CLASSICAL_ONLY_NOTE = "classical-only discovery privacy";
```

- Throws: nothing, it is a constant.
- Scheme: 1

### `DEFAULT_SCHEME_ID`

The scheme new code should use by default: ERC-8441 scheme 3 (hybrid ML-KEM-768 + secp256k1).

```ts
const DEFAULT_SCHEME_ID = 3;
```

- Throws: nothing, it is a constant.
- Scheme: 3

### `SCHEME_1_ID`

ERC-5564 scheme 1 (secp256k1 with view tags).

```ts
const SCHEME_1_ID = 1;
```

- Throws: nothing, it is a constant.
- Scheme: 1

### `SCHEME_1_META_ADDRESS_LENGTH`

Length of an ERC-5564 scheme 1 meta-address: compressed spending key then viewing key.

```ts
const SCHEME_1_META_ADDRESS_LENGTH = 66;
```

- Throws: nothing, it is a constant.
- Scheme: 1

### `DiscoveryPrivacy`

What protects payment discovery under a scheme. Spending is secp256k1 under both.

```ts
type DiscoveryPrivacy = {
    schemeId: number;
    discovery: 'hybrid' | 'classical-only';
    spendingPostQuantum: false;
    note: string | null;
};
```

- Throws: nothing, it is a type.
- Scheme: 1 and 3

### `SchemeChoice`

The result of `chooseScheme`.

```ts
type SchemeChoice = DiscoveryPrivacy & {
    metaAddress: Uint8Array;
};
```

- Throws: nothing, it is a type.
- Scheme: 1 and 3

## Gas figures

### `cycleTotal`

Sum of the four gas figures of a first payment cycle.

```ts
function cycleTotal(register: number, announce: number, fund: number, spend: number): number;
```

- Throws: nothing.
- Scheme: 3

### `eip7976SignatureFloorGas`

`21000 + 64 * signatureBytes`, an estimate and not a measurement.

```ts
function eip7976SignatureFloorGas(signatureBytes: number): number;
```

- Throws: nothing.
- Scheme: none

### `paymentTotal`

Sum of the three gas figures of one payment.

```ts
function paymentTotal(announce: number, fund: number, spend: number): number;
```

- Throws: nothing.
- Scheme: 3

### `EIP7976_GAS_PER_CALLDATA_BYTE`

EIP-7976 floor gas per calldata byte, used in the estimates.

```ts
const EIP7976_GAS_PER_CALLDATA_BYTE = 64;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `LEANSPHINCS_F_CALLDATA_FLOOR_GAS`

Approximate calldata-floor gas qu0b cites for the 4,660 B set.

```ts
const LEANSPHINCS_F_CALLDATA_FLOOR_GAS = 322000;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `LEANSPHINCS_F_SIGNATURE_BYTES`

Unaggregated leanSPHINCS-f signature size, as cited by qu0b.

```ts
const LEANSPHINCS_F_SIGNATURE_BYTES = 4660;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `LEANSPHINCS_GAS_SOURCE`

Where the cited leanSPHINCS gas figures come from.

```ts
const LEANSPHINCS_GAS_SOURCE = "https://github.com/ethereum/pm/issues/2328#issuecomment-7478586327";
```

- Throws: nothing, it is a constant.
- Scheme: none

### `LEANSPHINCS_LAYERED_CALLDATA_FLOOR_GAS`

Approximate calldata-floor gas qu0b cites for the 7,740 B set.

```ts
const LEANSPHINCS_LAYERED_CALLDATA_FLOOR_GAS = 520000;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `LEANSPHINCS_LAYERED_SIGNATURE_BYTES`

Unaggregated layered leanSPHINCS signature size, as cited by qu0b (EthLib set).

```ts
const LEANSPHINCS_LAYERED_SIGNATURE_BYTES = 7740;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `MEASURED_GLAMSTERDAM`

Measured Glamsterdam gasUsed (or the announce floor formula).

```ts
const MEASURED_GLAMSTERDAM: {
    readonly announceScheme3WithMetadata: 105368;
    readonly announceScheme3ViewTagOnly: 103320;
    readonly firstFundFresh: 204600;
    readonly ecdsaSweepExisting: 21000;
    readonly perPaymentEcdsa: 330968;
    readonly registerScheme3: 4563569;
};
```

- Throws: nothing, it is a constant.
- Scheme: 3

### `MEASURED_PRAGUE`

Prague / pre-Glamsterdam mainnet figures from the ERC Cost section and the live mainnet run.

```ts
const MEASURED_PRAGUE: {
    readonly announceScheme3ViewTagOnly: 69330;
    readonly fundOrSweep: 21000;
    readonly perPayment: 111330;
};
```

- Throws: nothing, it is a constant.
- Scheme: 3

### `TX_INTRINSIC_GAS`

Intrinsic gas of a transaction, used in the estimates.

```ts
const TX_INTRINSIC_GAS = 21000;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `LEANSPHINCS_DEVNET1_PK_BYTES`

Hegota devnet-1 leanSPHINCS public key size in bytes (40 bytes).

```ts
const LEANSPHINCS_DEVNET1_PK_BYTES = 40;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `LEANSPHINCS_DEVNET1_SIGNATURE_BYTES`

Hegota devnet-1 leanSPHINCS signature size in bytes (6772 bytes).

```ts
const LEANSPHINCS_DEVNET1_SIGNATURE_BYTES = 6772;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `HEGOTA_PROOF_FLOOR_GAS_PER_BYTE`

Hegota devnet-1 proof calldata floor gas per proof byte (48 gas/byte).

```ts
const HEGOTA_PROOF_FLOOR_GAS_PER_BYTE = 48;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `PROTOCOL_VERIFIER_LEANSPHINCS_GAS`

Hegota devnet-1 protocol verifier execution gas for `LEANSPHINCS_VERIFIER` (`0x81a3`).

```ts
const PROTOCOL_VERIFIER_LEANSPHINCS_GAS = 23500;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `hegotaProtocolProofFloorGas`

Returns the Hegota devnet-1 proof-byte calldata floor for a protocol verifier (`48 * proofBytes`).

```ts
function hegotaProtocolProofFloorGas(proofBytes: number): number;
```

- Throws: nothing.
- Scheme: none

## Proof frames (experimental)

### `buildMldsa44FrameProof`

Builds the claim key and proof for an EIP-8141 proof frame targeting `MLDSA44_VERIFIER`. Checks only lengths, as the verifier does: every byte string of the right length decodes, and signature validity (hints, norm of z, c~) is decided by verification, not here.

```ts
function buildMldsa44FrameProof(pk: Uint8Array, sig: Uint8Array): Mldsa44FrameProof;
```

- Throws: `invalid-length`.
- Scheme: none

### `encodeMldsa44VerifierInput`

`key || msg || proof`, the input the protocol verifier evaluates. `msg` is 32 bytes (zero = canonical sig hash).

```ts
function encodeMldsa44VerifierInput(key: Uint8Array, msg: Uint8Array, proof: Uint8Array): Uint8Array;
```

- Throws: `invalid-length`.
- Scheme: none

### `mldsa44VerifierModel`

Off-chain model of `mldsa44_verifier(input)` from PR 12902: length check, `key == keccak256(pk)`, then pure ML-DSA-44 verify with the empty context over the 32-byte `msg`. Returns false, never throws, on malformed input.

```ts
function mldsa44VerifierModel(input: Uint8Array): boolean;
```

- Throws: nothing.
- Scheme: none

### `parseMldsa44FrameProof`

Splits a proof back into `pk` and `sig`. Throws on any length other than 3732 (the EIP makes a 3731 or 3733 byte proof an invalid transaction).

```ts
function parseMldsa44FrameProof(proof: Uint8Array): {
    pk: Uint8Array;
    sig: Uint8Array;
};
```

- Throws: `invalid-length`.
- Scheme: none

### `signMldsa44Frame`

Signs a 32-byte frame message with pure ML-DSA-44 and builds the proof. It does not check that `publicKey` belongs to `secretKey`.

```ts
function signMldsa44Frame(secretKey: Uint8Array, publicKey: Uint8Array, msg: Uint8Array): Mldsa44FrameProof;
```

- Throws: `invalid-length`, `invalid-key`. `RangeError` or `Error` from the ML-DSA code for a secret key of the wrong length or form.
- Scheme: none

### `buildLeanSphincsFrameProof`

leanSPHINCS proof frame builder. No signing or verification here.

```ts
function buildLeanSphincsFrameProof(pk: Uint8Array, sig: Uint8Array, options?: PqFrameOptions & {
    scheme?: LeanSphincsScheme;
}): PqFrameProof;
```

- Throws: `invalid-length`, `invalid-suite`.
- Scheme: none

### `buildPqFrameProof`

Claim key and `pk || sig` proof for either scheme. Lengths only; validity is the verifier's job.

```ts
function buildPqFrameProof(scheme: PqFrameScheme, pk: Uint8Array, sig: Uint8Array, options?: PqFrameOptions): PqFrameProof;
```

- Throws: `invalid-length`, `invalid-suite`.
- Scheme: none

### `encodePqVerifierInput`

`key || msg || proof` for either scheme, with the claim key recomputed from the proof and compared.

```ts
function encodePqVerifierInput(scheme: PqFrameScheme, key: Uint8Array, msg: Uint8Array, proof: Uint8Array, options?: PqFrameOptions): Uint8Array;
```

- Throws: `invalid-length`, `invalid-suite`, `key-mismatch`.
- Scheme: none

### `leanSphincsSignedMessage`

The message leanSPHINCS signs inside the verifier: the 32-byte frame `msg` zero padded to the set's `MSG_LEN`. For the 144-bit set that is four zero bytes (`leansphincs_verify(pk, msg + b"\x00" * 4, signature)` in EIP-8141 after PR 12912).

```ts
function leanSphincsSignedMessage(msg: Uint8Array, options?: PqFrameOptions & {
    scheme?: LeanSphincsScheme;
}): Uint8Array;
```

- Throws: `invalid-length`, `invalid-suite`.
- Scheme: none

### `leanSphincs160Message`

The 40-byte message the 160-bit leanSPHINCS verifier checks: `msg` zero padded (`pad8`, the default) or `sigHash40` as is (`sighash40`).

```ts
function leanSphincs160Message(input: {
    profile?: LeanSphincs40Profile;
    msg?: Uint8Array;
    sigHash40?: Uint8Array;
}): Uint8Array;
```

- Throws: `invalid-length`, `invalid-suite`.
- Scheme: none

### `keccak40`

`keccak40(preimage)`: Keccak-f[1600], rate 136, domain byte 0x01, first 40 squeezed bytes. The first 32 bytes are exactly `keccak256(preimage)`, so no extra permutation is needed.

```ts
function keccak40(preimage: Uint8Array): Uint8Array;
```

- Throws: nothing.
- Scheme: none

### `encodeProofClaim`

`claim = k || m || key || msg` (EIPs PR 12930): key and msg 32 to 64 bytes, key not all zero.

```ts
function encodeProofClaim(key: Uint8Array, msg: Uint8Array): Uint8Array;
```

- Throws: `invalid-length`, `invalid-key`.
- Scheme: none

### `proofClaimLength`

`claim_length(data)` of EIPs PR 12930. Throws where the EIP's asserts fail.

```ts
function proofClaimLength(data: Uint8Array): number;
```

- Throws: `invalid-length`, `invalid-key`.
- Scheme: none

### `resolveProofClaim`

`resolve_claim(data, sig_hash_40)` of EIPs PR 12931: a msg of exactly 32 or 40 zero bytes stands for the signature hash of that length; every other msg (also all-zero of other lengths) is literal.

```ts
function resolveProofClaim(data: Uint8Array, sigHash40: Uint8Array): Uint8Array;
```

- Throws: `invalid-length`, `invalid-key`.
- Scheme: none

### `FRAME_TX_TYPE`

EIP-8141 frame transaction type byte (`0x06`).

```ts
const FRAME_TX_TYPE = 6;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `ATOMIC_BATCH_FLAG`

EIP-8141 atomic batch flag (bit 2, `0x04`), valid with `DEFAULT` and `SENDER` modes.

```ts
const ATOMIC_BATCH_FLAG = 4;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `ELIDED_FLAG`

EIP-8141 elided proof data flag (bit 6, `0x40`), valid with no mode on wire frames and set only in proof-elided hash preimages (EIPs PR 12882).

```ts
const ELIDED_FLAG = 64;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `ERC7913_VERIFY_SELECTOR`

ERC-7913 `verify(bytes,bytes32,bytes)` 4-byte selector (`0x024ad318`), which returns a magic value without reverting on invalid signatures.

```ts
const ERC7913_VERIFY_SELECTOR: `0x${string}`;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `Eip8141FrameMode`

EIP-8141 frame execution modes.

```ts
type Eip8141FrameMode = 'DEFAULT' | 'VERIFY' | 'SENDER' | 'PROOF';
```

- Throws: nothing, it is a type.
- Scheme: none

### `ProofVerifierSemantics`

Semantics descriptor for a contract wired as an EIP-8141 PROOF-frame verifier.

```ts
type ProofVerifierSemantics = {
    address: `0x${string}`;
    revertsOnInvalid: boolean;
    selector?: `0x${string}`;
    returnsBoolean?: boolean;
};
```

- Throws: nothing, it is a type.
- Scheme: none

### `validateWireFrameFlags`

Validates EIP-8141 frame flags received on the wire (EIPs PR 12882). Rejects `ELIDED_FLAG (0x40)`, reserved bits (3..5 and 7+), and mode-incompatible flags across all modes.

```ts
function validateWireFrameFlags(mode: Eip8141FrameMode, flags: number): void;
```

- Throws: `invalid-abi`.
- Scheme: none

### `elideProofFrameData`

Elides raw proof bytes for EIP-8141 proof-elided hashing: `key (32) || msg (32) || uint32be(proof.length)` (68 bytes, never embedding raw proof bytes).

```ts
function elideProofFrameData(key: Uint8Array, msg: Uint8Array, proof: Uint8Array): Uint8Array;
```

- Throws: `invalid-length`.
- Scheme: none

### `eip8141ElidedTxPreimage`

Builds the EIP-8141 proof-elided transaction hash preimage `0x06 || rlp(elided)`.

```ts
function eip8141ElidedTxPreimage(rlpElidedPayload: Uint8Array): Uint8Array;
```

- Throws: `invalid-abi`.
- Scheme: none

### `eip8141ElidedSigPreimage`

Builds the domain-separated EIP-8141 proof-elided signature hash preimage `0x06 || 0x00 || rlp(elided)`, structurally disjoint from `eip8141ElidedTxPreimage`.

```ts
function eip8141ElidedSigPreimage(rlpElidedPayload: Uint8Array): Uint8Array;
```

- Throws: `invalid-abi`.
- Scheme: none

### `assertRevertingProofVerifier`

Fail-closed guard for contracts wired into EIP-8141 PROOF frames (Magicians EIP-8141 #215). Blocks raw ERC-7913 (`0x024ad318`), boolean non-reverting verifiers, and any verifier without `revertsOnInvalid: true`.

```ts
function assertRevertingProofVerifier(verifier: ProofVerifierSemantics): void;
```

- Throws: `invalid-abi`, `unpinned-verifier`.
- Scheme: none

### `parsePqFrameProof`

Splits a proof of either scheme into `pk` and `sig`; throws on any other length.

```ts
function parsePqFrameProof(scheme: PqFrameScheme, proof: Uint8Array, options?: PqFrameOptions): {
    pk: Uint8Array;
    sig: Uint8Array;
};
```

- Throws: `invalid-length`, `invalid-suite`.
- Scheme: none

### `pqClaimKey`

The claim key of a post-quantum proof frame: the full 32-byte `keccak256(pk)`, never a 20-byte address. ML-DSA-44 (PR 12902) and leanSPHINCS (EIP-8141 after PR 12912) use the same rule, so a wallet stores one 32-byte id per spend key and tests it with `HASCLAIM(verifier, key, msg)`.

```ts
function pqClaimKey(scheme: PqFrameScheme, pk: Uint8Array, options?: PqFrameOptions): Uint8Array;
```

- Throws: `invalid-length`, `invalid-suite`.
- Scheme: none

### `mldsa65VerifierModel`

Off-chain model of an ML-DSA-65 verifier with the same layout as PR 12902 (`key || msg || pk || sig`, claim key `keccak256(pk)`). No EIP assigns an ML-DSA-65 protocol verifier yet.

```ts
function mldsa65VerifierModel(input: Uint8Array): boolean;
```

- Throws: nothing.
- Scheme: none

### `signMldsa65Frame`

Signs a 32-byte frame message with pure ML-DSA-65 and builds the proof. It does not check that `publicKey` belongs to `secretKey`.

```ts
function signMldsa65Frame(secretKey: Uint8Array, publicKey: Uint8Array, msg: Uint8Array): PqFrameProof;
```

- Throws: `invalid-length`, `invalid-key`. `RangeError` or `Error` from the ML-DSA code for a secret key of the wrong length or form.
- Scheme: none

### `MLDSA44_INPUT_LENGTH`

Verifier input: `key (32) || msg (32) || proof (3732)`.

```ts
const MLDSA44_INPUT_LENGTH: number;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `MLDSA44_PK_LENGTH`

FIPS 204 ML-DSA-44 `pkEncode` length.

```ts
const MLDSA44_PK_LENGTH = 1312;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `MLDSA44_PROOF_LENGTH`

`pk || sig`, the proof of an ML-DSA-44 proof frame.

```ts
const MLDSA44_PROOF_LENGTH = 3732;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `MLDSA44_SIG_LENGTH`

FIPS 204 ML-DSA-44 `sigEncode` length.

```ts
const MLDSA44_SIG_LENGTH = 2420;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `MLDSA44_VERIFIER`

Provisional devnet address of `MLDSA44_VERIFIER` in PR 12902 (`address(0x81a4)`).

```ts
const MLDSA44_VERIFIER: `0x${string}`;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `LEANSPHINCS_INPUT_LENGTH`

Verifier input: `key (32) || msg (32) || pk (36) || signature (5646)` = 5746 bytes.

```ts
const LEANSPHINCS_INPUT_LENGTH: number;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `LEANSPHINCS_PK_LENGTH`

leanSPHINCS public key: 20-byte `PK.seed` || 20-byte `PK.root` (Hegota devnet-1).

```ts
const LEANSPHINCS_PK_LENGTH = 40;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `LEANSPHINCS_MSG_LENGTH`

leanSPHINCS message length in Hegota devnet-1 (40 bytes, matching `wideSigHash`).

```ts
const LEANSPHINCS_MSG_LENGTH = 40;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `LEANSPHINCS_CLAIM_LENGTHS`

Claim length header bytes `[40, 40]` for `LEANSPHINCS_VERIFIER` input in Hegota devnet-1.

```ts
const LEANSPHINCS_CLAIM_LENGTHS: Readonly<Uint8Array>;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `LEANSPHINCS_PROOF_LENGTH`

`pk || signature`, the proof of a leanSPHINCS proof frame.

```ts
const LEANSPHINCS_PROOF_LENGTH: number;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `LEANSPHINCS_SIG_LENGTH`

leanSPHINCS signature length in Hegota devnet-1.

```ts
const LEANSPHINCS_SIG_LENGTH = 6772;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `LEANSPHINCS_VERIFIER`

Provisional devnet address of `LEANSPHINCS_VERIFIER` in EIP-8141 (`address(0x81a3)`), as merged in ethereum/EIPs PR 12912 (11 Dec 2026), which follows ethereum/lean-sphincs.

```ts
const LEANSPHINCS_VERIFIER: `0x${string}`;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `PQ_FRAME_SCHEMES`

Lengths, security level and provisional verifier address of every proof scheme.

```ts
const PQ_FRAME_SCHEMES: Readonly<Record<PqFrameScheme, Readonly<PqFrameParams>>>;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `LEANSPHINCS40_DEFAULT_PROFILE`

The profile `leanSphincs160Message` uses when none is given.

```ts
const LEANSPHINCS40_DEFAULT_PROFILE: LeanSphincs40Profile;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `DEFAULT_PQ_FRAME_SCHEME`

The scheme a caller gets when it does not name one: the 160-bit leanSPHINCS set.

```ts
const DEFAULT_PQ_FRAME_SCHEME: PqFrameScheme;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `LEANSPHINCS160_CONTEXT`

Parameter set label of the 160-bit set, as lean-sphincs frames it.

```ts
const LEANSPHINCS160_CONTEXT = "leanSPHINCS:160-v1";
```

- Throws: nothing, it is a constant.
- Scheme: none

### `LEANSPHINCS160_MSG_LENGTH`

leanSPHINCS 160-bit message length (`MSG_LEN` in lean-sphincs evm/sphincs.py).

```ts
const LEANSPHINCS160_MSG_LENGTH = 40;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `LEANSPHINCS160_PK_LENGTH`

leanSPHINCS 160-bit public key length: 20-byte `PK.seed` and 20-byte `PK.root`.

```ts
const LEANSPHINCS160_PK_LENGTH = 40;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `LEANSPHINCS160_SIG_LENGTH`

leanSPHINCS 160-bit signature: 20 + 17 * 11 * 20 + (904 + 904 + 1204) = 6772 bytes.

```ts
const LEANSPHINCS160_SIG_LENGTH = 6772;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `MLDSA65_PK_LENGTH`

ML-DSA-65 public key length (FIPS 204).

```ts
const MLDSA65_PK_LENGTH = 1952;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `MLDSA65_SIG_LENGTH`

ML-DSA-65 signature length (FIPS 204).

```ts
const MLDSA65_SIG_LENGTH = 3309;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `LeanSphincs40Profile`

`pad8`: today's provisional rule (32-byte msg || 8 zero bytes).

```ts
type LeanSphincs40Profile = 'pad8' | 'sighash40';
```

- Throws: nothing, it is a type.
- Scheme: none

### `LeanSphincsScheme`

The two leanSPHINCS sets: `leansphincs-160` (default) and the 144-bit `leansphincs` of EIP-8141 today.

```ts
type LeanSphincsScheme = Extract<PqFrameScheme, 'leansphincs-160' | 'leansphincs'>;
```

- Throws: nothing, it is a type.
- Scheme: none

### `Mldsa44FrameProof`

Another name for `PqFrameProof`.

```ts
type Mldsa44FrameProof = PqFrameProof;
```

- Throws: nothing, it is a type.
- Scheme: none

### `PqFrameOptions`

`allowBelow160: true` is the explicit opt-in for `ml-dsa-44` and the 144-bit `leansphincs` set.

```ts
type PqFrameOptions = {
    allowBelow160?: boolean;
};
```

- Throws: nothing, it is a type.
- Scheme: none

### `PqFrameProof`

A post-quantum proof frame: 32-byte claim key and `pk || sig`.

```ts
type PqFrameProof = {
    key: Uint8Array;
    proof: Uint8Array;
};
```

- Throws: nothing, it is a type.
- Scheme: none

### `PqFrameScheme`

Post-quantum protocol verifiers whose claim key is `keccak256(pk)` and whose proof is `pk || sig`.

```ts
type PqFrameScheme = 'leansphincs-160' | 'ml-dsa-65' | 'ml-dsa-44' | 'leansphincs';
```

- Throws: nothing, it is a type.
- Scheme: none

## Verifier pin

### `assertVerifierPinned`

Checks that the verifier at the pinned address is the one the caller reviewed, by code hash or, for a precompile, by known-answer tests.

```ts
function assertVerifierPinned(pin: VerifierPin, io: VerifierIo, kats?: readonly VerifierKat[]): Promise<PinnedVerifier>;
```

- Throws: `invalid-hex`, `invalid-suite`, `unpinned-verifier`. A failed `getCode` call is passed on.
- Scheme: none

### `parseVerifierWord`

`true` or `false` for a 32-byte word equal to 1 or 0, `null` for anything else.

```ts
function parseVerifierWord(raw: string): boolean | null;
```

- Throws: nothing.
- Scheme: none

### `EMPTY_CODE_HASH`

keccak256 of an account with no code (EXTCODEHASH of an existing account without code).

```ts
const EMPTY_CODE_HASH: string;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `PQ_PARAM_SET_IDS`

Parameter set ids of the EIP-8141 proof schemes as this package encodes them.

```ts
const PQ_PARAM_SET_IDS: Readonly<Record<PqFrameScheme, string>>;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `PinnedVerifier`

What `assertVerifierPinned` accepted, and how.

```ts
type PinnedVerifier = {
    kind: 'contract';
    address: string;
    codeHash: string;
    paramSet: string;
} | {
    kind: 'precompile';
    address: string;
    katsPassed: number;
    paramSet: string;
};
```

- Throws: nothing, it is a type.
- Scheme: none

### `VerifierIo`

The two RPC reads `assertVerifierPinned` needs.

```ts
type VerifierIo = {
    getCode: (address: string) => Promise<string | null | undefined>;
    call?: (address: string, data: string) => Promise<string>;
};
```

- Throws: nothing, it is a type.
- Scheme: none

### `VerifierKat`

A known-answer test: an input and whether it must verify.

```ts
type VerifierKat = {
    input: Uint8Array;
    valid: boolean;
};
```

- Throws: nothing, it is a type.
- Scheme: none

### `VerifierPin`

What the caller reviewed about a verifier.

```ts
type VerifierPin = {
    scheme: PqFrameScheme;
    address?: string;
    paramSet: string;
    codeHashes?: readonly string[];
    allowPrecompile?: boolean;
};
```

- Throws: nothing, it is a type.
- Scheme: none

## EIP-8141 default keyed account and gas caps

### `DEFAULT_ACCOUNT`

Reserved address representing the EIP-8141 default code (`address(0x8141)`, EIPs PR 12975).

```ts
const DEFAULT_ACCOUNT: `0x${string}`;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `KEY_SLOT`

Starting storage slot for a keyed account's `verifier || k || key` layout (EIPs PR 12975).

```ts
const KEY_SLOT: `0x${string}`;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `SET_DELEGATE_SELECTOR`

1-byte default-code selector for set-delegate (`0x00`, EIPs PR 12975).

```ts
const SET_DELEGATE_SELECTOR = 0;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `SET_DELEGATE_DATA_LENGTH`

Exact calldata length for set-delegate: 1-byte selector || 20-byte delegate (21 bytes).

```ts
const SET_DELEGATE_DATA_LENGTH = 21;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `SET_KEY_SELECTOR`

1-byte default-code selector for set-key (`0x01`, EIPs PR 12975).

```ts
const SET_KEY_SELECTOR = 1;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `SET_KEY_MIN_DATA_LENGTH`

Minimum calldata length for set-key: 1-byte selector || 20-byte verifier || 32-byte key (53 bytes).

```ts
const SET_KEY_MIN_DATA_LENGTH = 53;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `SET_KEY_MAX_DATA_LENGTH`

Maximum calldata length for set-key: 1-byte selector || 20-byte verifier || 64-byte key (85 bytes).

```ts
const SET_KEY_MAX_DATA_LENGTH = 85;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `VOUCH_SELECTOR`

1-byte default-code selector for vouch (`0x02`, EIPs PR 12975).

```ts
const VOUCH_SELECTOR = 2;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `VOUCH_DATA_LENGTH`

Exact calldata length for vouch: 1-byte selector || 64-byte payload (65 bytes).

```ts
const VOUCH_DATA_LENGTH = 65;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `TX_MAX_GAS_LIMIT`

EIP-7825 execution gas cap for frame transactions (`16_777_216n`, EIPs PR 12999).

```ts
const TX_MAX_GAS_LIMIT = 16777216n;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `TX_MAX_TOTAL_GAS_LIMIT`

EIP-8037 combined execution + state gas cap for frame transactions (`4_294_967_295n`, EIPs PR 12999).

```ts
const TX_MAX_TOTAL_GAS_LIMIT = 4294967295n;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `encodeSetDelegateData`

Encodes EIP-8141 default-code `SET_DELEGATE` calldata: `0x00 || delegate` (21 bytes). Rejects non-20-byte addresses, the zero address, and `DEFAULT_ACCOUNT`.

```ts
function encodeSetDelegateData(delegate: Uint8Array): Uint8Array;
```

- Throws: `invalid-length`, `invalid-key`.
- Scheme: none

### `encodeSetKeyData`

Encodes EIP-8141 default-code `SET_KEY` calldata: `0x01 || verifier || key` (53..85 bytes). Rejects non-20-byte verifier, key lengths outside 32..64 bytes, and all-zero keys.

```ts
function encodeSetKeyData(verifier: Uint8Array, key: Uint8Array): Uint8Array;
```

- Throws: `invalid-length`, `invalid-key`.
- Scheme: none

### `packAccountKeySlots`

Packs `verifier (20B) || k (1B) || key (kB)` into 2 or 3 consecutive 32-byte storage words starting at `KEY_SLOT`, right-padded with zeros.

```ts
function packAccountKeySlots(verifier: Uint8Array, key: Uint8Array): Uint8Array[];
```

- Throws: `invalid-length`.
- Scheme: none

### `unpackAccountKeySlots`

Unpacks 2 or 3 consecutive 32-byte storage words starting at `KEY_SLOT` back into `{ verifier, key }`.

```ts
function unpackAccountKeySlots(slots: readonly Uint8Array[]): {
    verifier: Uint8Array;
    key: Uint8Array;
};
```

- Throws: `invalid-length`.
- Scheme: none

### `validateFrameTxGasLimits`

Validates EIP-8141 two-tier transaction gas limits per EIPs PR 12999 (`TX_MAX_GAS_LIMIT` and `TX_MAX_TOTAL_GAS_LIMIT`).

```ts
function validateFrameTxGasLimits(input: FrameTxGasLimitInput): FrameTxGasLimitCheck;
```

- Throws: `invalid-length`.
- Scheme: none

### `FrameGasLimitEntry`

Execution and state gas limits for one EIP-8141 frame.

```ts
type FrameGasLimitEntry = {
    execution: bigint;
    state: bigint;
};
```

- Throws: nothing, it is a type.
- Scheme: none

### `FrameTxGasLimitInput`

Input to `validateFrameTxGasLimits`.

```ts
type FrameTxGasLimitInput = {
    intrinsicGas: bigint;
    calldataFloorGas: bigint;
    frames: readonly FrameGasLimitEntry[];
};
```

- Throws: nothing, it is a type.
- Scheme: none

### `FrameTxGasLimitCheck`

Validated gas totals returned by `validateFrameTxGasLimits`.

```ts
type FrameTxGasLimitCheck = {
    totalFrameExecutionGas: bigint;
    totalFrameStateGas: bigint;
    maxExecutionGas: bigint;
    maxGas: bigint;
};
```

- Throws: nothing, it is a type.
- Scheme: none

### `SECP256K1_VERIFIER`

Address of `SECP256K1_VERIFIER` in EIP-8141 / Hegota devnet-1 (`address(0x81a1)`).

```ts
const SECP256K1_VERIFIER: `0x${string}`;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `SECP256K1_PROOF_LENGTH`

Signature proof length for `SECP256K1_VERIFIER` (`r || s || v`, 65 bytes).

```ts
const SECP256K1_PROOF_LENGTH = 65;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `SECP256K1_CLAIM_LENGTHS`

Claim length header bytes `[32, 32]` for `SECP256K1_VERIFIER` input.

```ts
const SECP256K1_CLAIM_LENGTHS: Readonly<Uint8Array>;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `SECP256K1_INPUT_LENGTH`

Total encoded input length for `SECP256K1_VERIFIER` (`2 + 32 + 32 + 65 = 131` bytes).

```ts
const SECP256K1_INPUT_LENGTH: number;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `encodeLeanSphincsVerifierInput`

Encodes Hegota devnet-1 `LEANSPHINCS_VERIFIER` input: `0x28 || 0x28 || pk(40) || msg(40) || sig(6772)` (6854 bytes).

```ts
function encodeLeanSphincsVerifierInput(pk: Uint8Array, msg: Uint8Array, sig: Uint8Array): Uint8Array;
```

- Throws: `invalid-length`, `invalid-key`.
- Scheme: none

### `parseLeanSphincsVerifierInput`

Parses a 6854-byte Hegota devnet-1 `LEANSPHINCS_VERIFIER` input back into `{ pk, msg, sig }`.

```ts
function parseLeanSphincsVerifierInput(input: Uint8Array): {
    pk: Uint8Array;
    msg: Uint8Array;
    sig: Uint8Array;
};
```

- Throws: `invalid-length`, `invalid-key`.
- Scheme: none

### `wideSigHash`

Hegota devnet-1 40-byte frame signature hash (`SHAKE256(signingPreimage, 40)`).

```ts
function wideSigHash(signingPreimage: Uint8Array): Uint8Array;
```

- Throws: `invalid-abi`.
- Scheme: none

### `canonicalSigHash`

Hegota devnet-1 canonical 32-byte frame signature hash and transaction hash (first 32 bytes of `wideSigHash(signingPreimage)`).

```ts
function canonicalSigHash(signingPreimage: Uint8Array): Uint8Array;
```

- Throws: `invalid-abi`.
- Scheme: none

### `TX_FRAME_INTRINSIC`

Hegota devnet-1 base intrinsic gas for frame transactions (`12000`).

```ts
const TX_FRAME_INTRINSIC = 12000;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `TX_PER_FRAME`

Hegota devnet-1 per-frame gas cost (`475`).

```ts
const TX_PER_FRAME = 475;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `TX_FRAME_FLOOR_PER_BYTE`

Hegota devnet-1 calldata floor gas per encoded frame byte (`64`).

```ts
const TX_FRAME_FLOOR_PER_BYTE = 64;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `TX_FRAME_PROOF_FLOOR_PER_BYTE`

Hegota devnet-1 proof floor gas per proof byte for protocol verifiers (`48`).

```ts
const TX_FRAME_PROOF_FLOOR_PER_BYTE = 48;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `PROTOCOL_VERIFIER_SECP256K1`

Hegota devnet-1 protocol verifier execution gas for `SECP256K1_VERIFIER` (`3000`).

```ts
const PROTOCOL_VERIFIER_SECP256K1 = 3000;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `PROTOCOL_VERIFIER_LEANSPHINCS`

Hegota devnet-1 protocol verifier execution gas for `LEANSPHINCS_VERIFIER` (`23500`).

```ts
const PROTOCOL_VERIFIER_LEANSPHINCS = 23500;
```

- Throws: nothing, it is a constant.
- Scheme: none

### `protocolProofFloorGas`

Returns the protocol-verifier proof calldata floor gas in Hegota devnet-1 (`48 * proofBytes`).

```ts
function protocolProofFloorGas(proofBytes: number): number;
```

- Throws: `invalid-length`.
- Scheme: none
