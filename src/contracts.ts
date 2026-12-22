import { keccak_256 } from '@noble/hashes/sha3.js';

import { address, addressBytes20, bytes, decodeBytesAt, encodeCall, uint256 } from './abi.ts';
import { bigIntToBytes, bytesEqual, bytesToBigInt, concatBytes, fromHex, toHex, utf8ToBytes, type Hex } from './bytes.ts';
import { checksumAddress, parseCompressedPoint } from './curve.ts';
import { POINT_LENGTH, SCHEME_ID } from './constants.ts';
import { StealthError } from './errors.ts';
import { decodeMetaAddress, type MetaAddress } from './meta.ts';
import { SCHEME_1_ID } from './privacy.ts';
import type { GeneratedStealthAddress } from './sender.ts';
import { SCHEME_3, suiteFor, type HybridSuite } from './suite.ts';

/** `keccak256("Announcement(uint256,address,address,bytes,bytes)")` */
export const ANNOUNCEMENT_TOPIC: Hex = toHex(keccak_256(utf8ToBytes('Announcement(uint256,address,address,bytes,bytes)')));

/** ERC-5564's marker for a native-token transfer in metadata: `0xeeeeeeee` and the `0xEeee...` token. */
const NATIVE_SELECTOR = new Uint8Array(4).fill(0xee);
const NATIVE_TOKEN = new Uint8Array(20).fill(0xee);
const ERC20_TRANSFER_SELECTOR = Uint8Array.of(0xa9, 0x05, 0x9c, 0xbb);

/** A view tag is one byte. `Uint8Array.of` would wrap 256 to 0 and turn NaN into 0. */
function assertViewTag(tag: number): void {
  if (!Number.isInteger(tag) || tag < 0 || tag > 255) {
    throw new StealthError('invalid-length', 'view tag must be an integer from 0 to 255');
  }
}

function assertSchemeId(schemeId: number): void {
  if (!Number.isSafeInteger(schemeId) || schemeId < 0) {
    throw new StealthError('invalid-suite', 'schemeId must be a non-negative safe integer');
  }
}

export type AnnouncementCall = {
  schemeId?: number;
  stealthAddress: string | Uint8Array;
  ephemeralPubKey: Uint8Array;
  metadata: Uint8Array;
};

/**
 * Calldata for `announce(uint256 schemeId, address stealthAddress, bytes ephemeralPubKey, bytes metadata)`.
 *
 * This is the call a sender makes right before paying, so it refuses what no scanner could find:
 * a `schemeId` that is not a non-negative safe integer, an empty `metadata` (the view tag is
 * `metadata[0]`, every scanner skips an announcement without it), and for a registered hybrid
 * suite an `ephemeralPubKey` of the wrong length (1601 bytes under schemeId 3) or whose first 33
 * bytes are not a compressed secp256k1 point. Throws `StealthError`. See
 * {@link encodeAnnounceFor} to build the call from a `GeneratedStealthAddress`.
 */
export function encodeAnnounce(call: AnnouncementCall): Hex {
  const schemeId = call.schemeId ?? SCHEME_ID;

  if (!Number.isSafeInteger(schemeId) || schemeId < 0) {
    throw new StealthError('invalid-suite', 'schemeId must be a non-negative safe integer');
  }

  if (call.metadata.length === 0) {
    throw new StealthError('invalid-length', 'metadata is empty: metadata[0] is the view tag, and scanners skip an announcement without it');
  }

  const suite = suiteFor(schemeId);

  if (suite !== undefined) {
    if (call.ephemeralPubKey.length !== suite.ephemeralPubKeyLength) {
      throw new StealthError('invalid-length', `ephemeralPubKey must be ${suite.ephemeralPubKeyLength} bytes (epk || ct) under schemeId ${schemeId}, got ${call.ephemeralPubKey.length}`);
    }

    if (parseCompressedPoint(call.ephemeralPubKey.slice(0, POINT_LENGTH)) === null) {
      throw new StealthError('invalid-point', 'the first 33 bytes of ephemeralPubKey are not a compressed secp256k1 point');
    }
  }

  return toHex(
    encodeCall('announce(uint256,address,bytes,bytes)', [
      uint256(BigInt(schemeId)),
      address(call.stealthAddress),
      bytes(call.ephemeralPubKey),
      bytes(call.metadata),
    ]),
  );
}

/**
 * Calldata for `announce` built from what `generateStealthAddress` returned, so the address, the
 * `epk || ct` and the view tag cannot be mixed up. `tokenMetadata` is the optional ERC-5564 part
 * that follows the view tag, for example `nativeTransferMetadata(generated.viewTag, amount).slice(1)`.
 *
 * `schemeId` must be the one the address was generated under, or no scanner finds the payment: a
 * different one throws `invalid-suite`. A `generated` without a `schemeId` is checked by the length
 * of its `ephemeralPubKey`, also under schemeId 1 (33 bytes), and throws `invalid-length`.
 */
export function encodeAnnounceFor(
  generated: GeneratedStealthAddress,
  tokenMetadata: Uint8Array = new Uint8Array(0),
  schemeId: number = SCHEME_ID,
): Hex {
  assertViewTag(generated.viewTag);

  if (generated.schemeId !== undefined && generated.schemeId !== schemeId) {
    throw new StealthError('invalid-suite', `the stealth address was generated under schemeId ${generated.schemeId}, not ${schemeId}`);
  }

  // encodeAnnounce checks the length for registered hybrid suites; schemeId 1 is not one of them.
  if (schemeId === SCHEME_1_ID && generated.ephemeralPubKey.length !== POINT_LENGTH) {
    throw new StealthError('invalid-length', `ephemeralPubKey must be ${POINT_LENGTH} bytes under schemeId ${schemeId}, got ${generated.ephemeralPubKey.length}`);
  }

  return encodeAnnounce({
    schemeId,
    stealthAddress: generated.stealthAddress,
    ephemeralPubKey: generated.ephemeralPubKey,
    metadata: concatBytes(Uint8Array.of(generated.viewTag), tokenMetadata),
  });
}

/**
 * Calldata for `registerKeys(uint256 schemeId, bytes stealthMetaAddress)`. A value for schemeId 3, or
 * for any other registered hybrid suite, is validated first. An empty value is allowed: it clears an entry, which ERC-8441 section 2.3
 * recommends for a schemeId 1 entry once a recipient moves to schemeId 3.
 */
export function encodeRegisterKeys(metaAddress: Uint8Array, schemeId: number = SCHEME_ID): Hex {
  assertSchemeId(schemeId);

  const suite = suiteFor(schemeId);

  if (suite !== undefined && metaAddress.length > 0) {
    decodeMetaAddress(metaAddress, suite);
  }

  return toHex(encodeCall('registerKeys(uint256,bytes)', [uint256(BigInt(schemeId)), bytes(metaAddress)]));
}

/** Calldata for `stealthMetaAddressOf(address registrant, uint256 schemeId)`. */
export function encodeStealthMetaAddressOf(registrant: string | Uint8Array, schemeId: number = SCHEME_ID): Hex {
  assertSchemeId(schemeId);

  return toHex(encodeCall('stealthMetaAddressOf(address,uint256)', [address(registrant), uint256(BigInt(schemeId))]));
}

/**
 * Decode the `eth_call` result of `stealthMetaAddressOf`. `null` for an empty entry, which a sender
 * MUST treat as unregistered. Anything else is validated as a meta-address of `suite` (schemeId 3 by
 * default).
 */
export function decodeStealthMetaAddressResult(
  returnData: string | Uint8Array,
  suite: HybridSuite = SCHEME_3,
): MetaAddress | null {
  const data = typeof returnData === 'string' ? fromHex(returnData) : returnData;
  const value = decodeBytesAt(data, 0);

  return value.length === 0 ? null : decodeMetaAddress(value, suite);
}

/** ERC-5564 metadata for a native ETH payment: view tag, `0xeeeeeeee`, `0xEeee...EEeE`, amount. */
export function nativeTransferMetadata(tag: number, amountWei: bigint): Uint8Array {
  assertViewTag(tag);

  return concatBytes(Uint8Array.of(tag), NATIVE_SELECTOR, NATIVE_TOKEN, bigIntToBytes(amountWei, 32));
}

/** ERC-5564 metadata for an ERC-20 payment: view tag, `transfer` selector, token, amount. */
export function erc20TransferMetadata(tag: number, token: string | Uint8Array, amount: bigint): Uint8Array {
  assertViewTag(tag);

  return concatBytes(Uint8Array.of(tag), ERC20_TRANSFER_SELECTOR, addressBytes20(token), bigIntToBytes(amount, 32));
}

export type AnnouncementLog = {
  /** The contract that emitted the log, only when the input log carried `address`. */
  emitter?: Hex;
  schemeId: bigint;
  stealthAddress: Hex;
  caller: Hex;
  ephemeralPubKey: Uint8Array;
  metadata: Uint8Array;
};

function topicAddress(topic: string): Hex | null {
  const word = fromHex(topic);

  return word.length === 32 && word.slice(0, 12).every((byte) => byte === 0) ? checksumAddress(word.slice(12)) : null;
}

/**
 * Decode an `Announcement` log. `null` for any other event or a malformed log, so a log scan skips
 * it. This reads the log only: it does not check the scheme or the lengths (use `scanAnnouncement`).
 *
 * Any contract can emit an event with this topic, so a reader that does not filter by emitter will
 * scan logs from contracts that are not the Announcer. Pass `{ announcer }` (for example
 * `ANNOUNCER`) with the log's `address`: a log from another contract, or without an `address`,
 * gives `null`. Without the option the log's `address` is still returned as `emitter` when present.
 */
export function decodeAnnouncementLog(
  log: { topics: readonly string[]; data: string; address?: string },
  options: { announcer?: string | Uint8Array } = {},
): AnnouncementLog | null {
  try {
    if (log.topics.length !== 4 || log.topics[0]!.toLowerCase() !== ANNOUNCEMENT_TOPIC) {
      return null;
    }

    const emitter = log.address === undefined ? undefined : addressBytes20(log.address);

    if (options.announcer !== undefined && (emitter === undefined || !bytesEqual(emitter, addressBytes20(options.announcer)))) {
      return null;
    }

    const data = fromHex(log.data);
    const stealthAddress = topicAddress(log.topics[2]!);
    const caller = topicAddress(log.topics[3]!);

    if (stealthAddress === null || caller === null) {
      return null;
    }

    return {
      ...(emitter === undefined ? {} : { emitter: checksumAddress(emitter) }),
      schemeId: bytesToBigInt(fromHex(log.topics[1]!)),
      stealthAddress,
      caller,
      ephemeralPubKey: decodeBytesAt(data, 0),
      metadata: decodeBytesAt(data, 32),
    };
  } catch (error) {
    if (error instanceof StealthError) {
      return null;
    }

    throw error;
  }
}
