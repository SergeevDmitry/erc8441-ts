import { keccak_256 } from '@noble/hashes/sha3.js';

import { addressBytes20 } from './abi.ts';
import { bytesEqual, concatBytes, fromHex, toHex, utf8ToBytes, type Hex } from './bytes.ts';
import { checksumAddress } from './curve.ts';
import { deriveBackup, type BackupOptions } from './erc8543.ts';
import { StealthError } from './errors.ts';
import { decodeMetaAddress } from './meta.ts';
import { SCHEME_3 } from './suite.ts';

/**
 * Backup check record for the one-backup-two-things seed (ERC-8543 entry + ERC-8441 scheme 3 keys).
 *
 * The 24 words carry only a BIP-39 checksum over `E`: it catches a mistyped word, not a backup restored
 * against the wrong public data. The record below is kept next to the words (it holds no secret) and
 * its checksum covers the public meta-address and the ERC-8543 recovery commitment the words must
 * restore, plus the format version, the schemeId, the account and the keygen index. Restoring then
 *
 * 1. refuses an unknown format version or schemeId outright (never guesses), and
 * 2. refuses a record whose meta-address or commitment was swapped (checksum mismatch), and
 * 3. refuses words that do not restore the recorded meta-address and commitment.
 *
 * Same idea as ERC-8519 PR 2364 (checksum over the public key, refuse an unknown scheme). This record
 * is this package's convention, not part of ERC-8441 or ERC-8543.
 */

export const BACKUP_CHECK_VERSION = 1;
/** Only schemeId 3 (ERC-8441, ML-KEM-1024 + secp256k1) is supported by version 1. */
export const BACKUP_CHECK_SCHEME_ID: number = SCHEME_3.schemeId;
export const BACKUP_CHECK_LABEL = 'erc8441-ts/backup-check/v1';
export const BACKUP_CHECK_TAG: Hex = toHex(keccak_256(utf8ToBytes(BACKUP_CHECK_LABEL)));
const TEXT_PREFIX = 'erc8441-backup-check';

export type BackupCheck = {
  version: number;
  schemeId: number;
  account: Hex;
  keygenIndex: number;
  /** The public ERC-8441 meta-address (1634 bytes) the words must restore. */
  metaAddress: Hex;
  /** The public ERC-8543 commitment the words must restore. */
  recoveryCommitment: Hex;
  /** `keccak256(abi.encode(TAG, version, schemeId, account, keygenIndex, keccak256(metaAddress), recoveryCommitment))` */
  checksum: Hex;
};

const uintWord = (value: number): Uint8Array => {
  if (!Number.isSafeInteger(value) || value < 0) throw new StealthError('invalid-abi', 'expected a non-negative safe integer');
  const word = new Uint8Array(32);
  let v = BigInt(value);
  for (let i = 31; i >= 0 && v > 0n; i--) {
    word[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return word;
};

function assertSupported(version: unknown, schemeId: unknown): void {
  if (version !== BACKUP_CHECK_VERSION) {
    throw new StealthError('unsupported-backup', `unknown backup check version ${String(version)}; this package reads version ${BACKUP_CHECK_VERSION} only`);
  }
  if (schemeId !== BACKUP_CHECK_SCHEME_ID) {
    throw new StealthError('unsupported-backup', `unknown schemeId ${String(schemeId)} in backup check; only ${BACKUP_CHECK_SCHEME_ID} is supported`);
  }
}

/** The checksum over the public data. Refuses an unknown version or schemeId before hashing. */
export function backupCheckChecksum(fields: Omit<BackupCheck, 'checksum'>): Hex {
  assertSupported(fields.version, fields.schemeId);

  const meta = fromHex(fields.metaAddress);
  decodeMetaAddress(meta, SCHEME_3);
  const commitment = fromHex(fields.recoveryCommitment);
  if (commitment.length !== 32) throw new StealthError('invalid-length', 'recovery commitment must be 32 bytes');

  return toHex(
    keccak_256(
      concatBytes(
        fromHex(BACKUP_CHECK_TAG),
        uintWord(fields.version),
        uintWord(fields.schemeId),
        concatBytes(new Uint8Array(12), addressBytes20(fields.account)),
        uintWord(fields.keygenIndex),
        keccak_256(meta),
        commitment,
      ),
    ),
  );
}

/** Build the record when the backup is made. Holds no secret. */
export function createBackupCheck(seed: Uint8Array, account: string | Uint8Array, options: BackupOptions = {}): BackupCheck {
  if (options.suite && options.suite.schemeId !== BACKUP_CHECK_SCHEME_ID) {
    throw new StealthError('unsupported-backup', `backup check version ${BACKUP_CHECK_VERSION} covers schemeId ${BACKUP_CHECK_SCHEME_ID} only`);
  }
  const backup = deriveBackup(seed, account, options);
  const fields = {
    version: BACKUP_CHECK_VERSION,
    schemeId: BACKUP_CHECK_SCHEME_ID,
    account: backup.account,
    keygenIndex: backup.stealth.keygenIndex,
    metaAddress: toHex(backup.stealth.metaAddress),
    recoveryCommitment: backup.recovery.commitment,
  };

  return { ...fields, checksum: backupCheckChecksum(fields) };
}

/**
 * Check a record and the restored seed against it. Order: version and schemeId (refuse unknown),
 * then the checksum over the recorded public data (refuse a swapped meta-address or commitment),
 * then the seed must restore exactly the recorded meta-address and commitment. Throws on any failure.
 */
export function verifyBackupCheck(record: BackupCheck, seed?: Uint8Array): void {
  assertSupported(record.version, record.schemeId);

  const expected = fromHex(backupCheckChecksum(record));
  if (!bytesEqual(expected, fromHex(record.checksum))) {
    throw new StealthError('backup-checksum', 'backup check checksum does not cover this meta-address and commitment: the record was altered');
  }

  if (seed === undefined) return;

  const backup = deriveBackup(seed, record.account, { keygenIndex: record.keygenIndex });
  if (
    !bytesEqual(backup.stealth.metaAddress, fromHex(record.metaAddress)) ||
    !bytesEqual(fromHex(backup.recovery.commitment), fromHex(record.recoveryCommitment))
  ) {
    throw new StealthError('key-mismatch', 'these words do not restore the recorded meta-address and recovery commitment');
  }
}

/**
 * A meta-address read from somewhere else (ERC-6538 registry, a cache, a QR code) is accepted only if it
 * is the one a verified record covers.
 */
export function assertMetaAddressMatchesBackup(record: BackupCheck, metaAddress: Uint8Array | Hex): void {
  verifyBackupCheck(record);
  const meta = typeof metaAddress === 'string' ? fromHex(metaAddress) : metaAddress;
  if (!bytesEqual(meta, fromHex(record.metaAddress))) {
    throw new StealthError('backup-checksum', 'meta-address differs from the one this backup check covers');
  }
}

/** Compact text form without the meta-address (it can be re-derived): prefix:version:schemeId:account:index:commitment:checksum. */
export function encodeBackupCheckText(record: BackupCheck): string {
  verifyBackupCheck(record);
  return [TEXT_PREFIX, record.version, record.schemeId, checksumAddress(addressBytes20(record.account)), record.keygenIndex, record.recoveryCommitment, record.checksum].join(':');
}

/**
 * Parse the text form. Refuses an unknown prefix, version or schemeId before anything else. The
 * meta-address must be supplied (re-derived from the words or read from the registry) and is then
 * covered by the checksum.
 */
export function parseBackupCheckText(text: string, metaAddress: Uint8Array | Hex): BackupCheck {
  const parts = text.trim().split(':');
  if (parts.length !== 7 || parts[0] !== TEXT_PREFIX) throw new StealthError('unsupported-backup', 'not an erc8441-ts backup check');
  const version = /^\d+$/.test(parts[1]!) ? Number(parts[1]) : NaN;
  const schemeId = /^\d+$/.test(parts[2]!) ? Number(parts[2]) : NaN;
  assertSupported(version, schemeId);
  const keygenIndex = /^\d+$/.test(parts[4]!) ? Number(parts[4]) : NaN;
  const record: BackupCheck = {
    version,
    schemeId,
    account: checksumAddress(addressBytes20(parts[3]!)),
    keygenIndex,
    metaAddress: typeof metaAddress === 'string' ? metaAddress : toHex(metaAddress),
    recoveryCommitment: parts[5] as Hex,
    checksum: parts[6] as Hex,
  };
  verifyBackupCheck(record);
  return record;
}
