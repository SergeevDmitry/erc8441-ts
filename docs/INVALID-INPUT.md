# Invalid-input tables

How this package treats bad keys, lengths, view tags, derivation indices and suite IDs. The cases below are the deterministic vectors in `tests/vectors/invalid-input.json`. `tests/invalid-input.test.ts` regenerates that file byte for byte from official V3-09 and known-answer KA-A0, then replays every row.

Byte strings in the vector file are `0x` lowercase hex. `NaN` and `Infinity` are stored as `{ "special": "NaN" }` and `{ "special": "Infinity" }`, because JSON has no encoding for them.

SLIP-0028 is not implemented here. Derivation-index rows cover ERC-8441 keygen indices (`deriveKeygenSeed`, `deriveKeys`) and ERC-8499 account numbers. Official ERC-8441 vectors stay in `tests/vectors/section-1.json` (6 rows) and `tests/vectors/section-2.json` (23 rows).

Regenerate:

```shell
npm run invalid-input
```

## Outcomes

| Outcome | Meaning |
| --- | --- |
| throw `code` | the call throws `StealthError` with that `code` |
| skip | the scanner returns `null` and continues |
| undefined | `suiteFor` has no registered suite |
| accept | the call succeeds |

A scanner skip is not an error. A sender or a key helper that would publish or store a value nobody can use throws.

## Malformed keys

| Id | Call | Input | Expect |
| --- | --- | --- | --- |
| II-KEY-01 | `decodeMetaAddress` | spending_pk tag `0x04` | throw `invalid-point` |
| II-KEY-02 | `decodeMetaAddress` | spending_pk tag `0x06` | throw `invalid-point` |
| II-KEY-03 | `decodeMetaAddress` | spending_pk x = 0 | throw `invalid-point` |
| II-KEY-04 | `decodeMetaAddress` | spending_pk x = p | throw `invalid-point` |
| II-KEY-05 | `decodeMetaAddress` | viewing_pk_ec tag `0x00` | throw `invalid-point` |
| II-KEY-06 | `decodeMetaAddress` | viewing_pk_ec x = 5 | throw `invalid-point` |
| II-KEY-07 | `decodeMetaAddress` | ek of all `0xff` | throw `invalid-encapsulation-key` |
| II-KEY-08 | `generateKeys` | spending_seed 0 | throw `invalid-scalar` |
| II-KEY-09 | `generateKeys` | spending_seed n | throw `invalid-scalar` |
| II-KEY-10 | `generateKeys` | spending_seed equals viewing_ec_seed | throw `invalid-key` |
| II-KEY-11 | `createScanner` | viewing_ec 0 | throw `invalid-scalar` |
| II-KEY-12 | `createScanner` | spending_pk tag `0x04` | throw `invalid-point` |
| II-KEY-13 | `scanAnnouncement` | epk tag `0x04` | skip |
| II-KEY-14 | `scanAnnouncement` | epk x = 0 | skip |
| II-KEY-15 | `computeStealthKey` | epk tag `0x04` | throw `invalid-key` |
| II-KEY-16 | `parseMetaAddressUri` | spending_pk tag `0x04` | throw `invalid-point` |
| II-OK-01 | `decodeMetaAddress` | valid 1634-byte meta-address | accept |

## Wrong lengths

| Id | Call | Input | Expect |
| --- | --- | --- | --- |
| II-LEN-01 | `generateKeys` | seed 127 bytes | throw `invalid-length` |
| II-LEN-02 | `generateKeys` | seed 96 bytes | throw `invalid-length` |
| II-LEN-03 | `generateKeys` | seed 129 bytes | throw `invalid-length` |
| II-LEN-04 | `decodeMetaAddress` | meta-address 1633 bytes | throw `invalid-meta-address` |
| II-LEN-05 | `decodeMetaAddress` | meta-address 1635 bytes | throw `invalid-meta-address` |
| II-LEN-06 | `decodeMetaAddress` | 66-byte scheme 1 form | throw `invalid-meta-address` |
| II-LEN-07 | `createScanner` | tracking key 95 bytes | throw `invalid-length` |
| II-LEN-08 | `scanAnnouncement` | ephemeralPubKey 1600 bytes | skip |
| II-LEN-09 | `scanAnnouncement` | ephemeralPubKey 1602 bytes | skip |
| II-LEN-10 | `encodeAnnounce` | schemeId 3, ephemeralPubKey 1600 bytes | throw `invalid-length` |
| II-LEN-11 | `viewTag` | shared secret 31 bytes | throw `invalid-length` |
| II-LEN-12 | `deriveKeygenSeed` | master 31 bytes | throw `invalid-length` |
| II-LEN-13 | `deriveKeygenSeed` | length 0 | throw `invalid-length` |
| II-LEN-14 | `deriveKeygenSeed` | length 8161 | throw `invalid-length` |
| II-LEN-15 | `generateStealthAddress` | meta-address 1633 bytes | throw `invalid-meta-address` |

## Invalid view tags

A view tag is one byte, `metadata[0]`. Values 0 and 255 are valid. `Uint8Array.of` would wrap 256 to 0, so the announce helpers refuse a tag that is not an integer from 0 to 255.

| Id | Call | Input | Expect |
| --- | --- | --- | --- |
| II-TAG-01 | `scanAnnouncement` | empty metadata | skip |
| II-TAG-02 | `scanAnnouncement` | view tag off by one | skip |
| II-TAG-03 | `scanAnnouncement` | wrong byte 0, right tag in byte 1 | skip |
| II-TAG-04 | `encodeAnnounce` | empty metadata | throw `invalid-length` |
| II-TAG-05 | `encodeAnnounceFor` | view tag 256 | throw `invalid-length` |
| II-TAG-06 | `encodeAnnounceFor` | view tag -1 | throw `invalid-length` |
| II-TAG-07 | `encodeAnnounceFor` | view tag 1.5 | throw `invalid-length` |
| II-TAG-08 | `encodeAnnounceFor` | view tag NaN | throw `invalid-length` |
| II-TAG-09 | `nativeTransferMetadata` | tag 256 | throw `invalid-length` |
| II-TAG-10 | `erc20TransferMetadata` | tag -1 | throw `invalid-length` |
| II-TAG-11 | `nativeTransferMetadata` | tag 0 | accept |
| II-TAG-12 | `nativeTransferMetadata` | tag 255 | accept |
| II-OK-02 | `scanAnnouncement` | matching view tag | accept |

## Out-of-range derivation indices

Keygen indices are non-negative safe integers. `deriveKeys` also needs room for 1024 attempts inside that range. ERC-8499 accounts are integers in `[0, 2^32 - 1]`.

| Id | Call | Input | Expect |
| --- | --- | --- | --- |
| II-IDX-01 | `deriveKeygenSeed` | index -1 | throw `invalid-length` |
| II-IDX-02 | `deriveKeygenSeed` | index 1.5 | throw `invalid-length` |
| II-IDX-03 | `deriveKeygenSeed` | index NaN | throw `invalid-length` |
| II-IDX-04 | `deriveKeygenSeed` | index Infinity | throw `invalid-length` |
| II-IDX-05 | `deriveKeygenSeed` | index 2^53 | throw `invalid-length` |
| II-IDX-06 | `deriveKeys` | startIndex -1 | throw `invalid-length` |
| II-IDX-07 | `deriveKeys` | startIndex NaN | throw `invalid-length` |
| II-IDX-08 | `deriveKeys` | startIndex MAX_SAFE_INTEGER | throw `invalid-length` |
| II-IDX-09 | `deriveKeys` | startIndex 0 | accept |
| II-IDX-10 | `erc8499AppSecret` | account -1 | throw `invalid-length` |
| II-IDX-11 | `erc8499AppSecret` | account 2^32 | throw `invalid-length` |
| II-IDX-12 | `erc8499AppSecret` | account 1.5 | throw `invalid-length` |

## Invalid suite IDs

Hybrid `schemeId` values are non-negative safe integers other than 1 and 2. Scanning skips an unknown or non-integer `schemeId`. Sender and registry helpers throw.

| Id | Call | Input | Expect |
| --- | --- | --- | --- |
| II-SUITE-01 | `defineSuite` | schemeId -1 | throw `invalid-suite` |
| II-SUITE-02 | `defineSuite` | schemeId 1 | throw `invalid-suite` |
| II-SUITE-03 | `defineSuite` | schemeId 2 | throw `invalid-suite` |
| II-SUITE-04 | `defineSuite` | schemeId 1.5 | throw `invalid-suite` |
| II-SUITE-05 | `defineSuite` | schemeId NaN | throw `invalid-suite` |
| II-SUITE-06 | `encodeAnnounce` | schemeId -1 | throw `invalid-suite` |
| II-SUITE-07 | `encodeAnnounce` | schemeId 1.5 | throw `invalid-suite` |
| II-SUITE-08 | `encodeRegisterKeys` | schemeId -1 | throw `invalid-suite` |
| II-SUITE-09 | `encodeStealthMetaAddressOf` | schemeId 1.5 | throw `invalid-suite` |
| II-SUITE-10 | `encodeAnnounceFor` | schemeId 1 for a scheme 3 payment | throw `invalid-suite` |
| II-SUITE-11 | `discoveryPrivacy` | schemeId 2 | throw `invalid-suite` |
| II-SUITE-12 | `discoveryPrivacy` | schemeId 99 | throw `invalid-suite` |
| II-SUITE-13 | `suiteFor` | schemeId 99 | undefined |
| II-SUITE-14 | `scanAnnouncement` | schemeId 1 | skip |
| II-SUITE-15 | `scanAnnouncement` | schemeId NaN | skip |
| II-SUITE-16 | `deriveKeygenSeed` | schemeId -1 | throw `invalid-suite` |
| II-SUITE-17 | `deriveKeygenSeed` | schemeId 1.5 | throw `invalid-suite` |
