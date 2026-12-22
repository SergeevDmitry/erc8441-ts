export { SCHEME_ID } from './constants.ts';
export { hybridCombine } from './combiner.ts';
export type { CombinerInput } from './combiner.ts';
export { StealthError } from './errors.ts';
export type { StealthErrorCode } from './errors.ts';
export { decodeTrackingKey, encodeTrackingKey, generateKeys, generateRandomKeys } from './keys.ts';
export type { KeyGenOutput, TrackingKey } from './keys.ts';
export { isValidEncapsulationKey, ML_KEM_1024, ML_KEM_768 } from './kem.ts';
export type { Kem } from './kem.ts';
export { defineSuite, registeredSuites, registerSuite, SCHEME_3, suiteFor } from './suite.ts';
export type { HybridSuite, SuiteDefinition } from './suite.ts';
export { decodeMetaAddress, encodeMetaAddress, metaAddressToUri, parseMetaAddressUri } from './meta.ts';
export type { MetaAddress } from './meta.ts';
export { offsetFromBase, offsetFromSecret, viewTag } from './offset.ts';
export { generateStealthAddress } from './sender.ts';
export type { GeneratedStealthAddress, TestRandomness } from './sender.ts';
export { deriveStealthAddress, deriveStealthKey } from './stealth.ts';
export { checkStealthAddress, computeStealthKey, spendKey, stealthKeyFor } from './methods.ts';
export { bindScanner, createScanner, normalizeChainId, normalizeSchemeId, scanAnnouncement, scanAnnouncements } from './scanner.ts';
export type { AnnouncementFields, Match, Scanner } from './scanner.ts';
export { createReceiver, deduplicationKey, scanAnnouncementsByChain } from './receiver.ts';
export type { ChainAnnouncement, ChainMatch, Receiver, ReceiverKeys } from './receiver.ts';
export { CLASSICAL_SCHEME_ID, confirmedHead, createScannerSet, scanLog, scanWithCursors, selectSuite } from './selection.ts';
export type {
  ClassicalChoice,
  CursorScanResult,
  LogMatch,
  ObservedAnnouncement,
  RegistryEntries,
  ScannerSet,
  SchemeBatch,
  SchemeReader,
  SelectOptions,
  SuiteChoice,
} from './selection.ts';
export {
  ANNOUNCEMENT_TOPIC,
  decodeAnnouncementLog,
  decodeStealthMetaAddressResult,
  encodeAnnounce,
  encodeAnnounceFor,
  encodeRegisterKeys,
  encodeStealthMetaAddressOf,
  erc20TransferMetadata,
  nativeTransferMetadata,
} from './contracts.ts';
export type { AnnouncementCall, AnnouncementLog } from './contracts.ts';
export { ANNOUNCER, REGISTRY } from './constants.ts';
export { deriveKeygenSeed, deriveKeys, SCHEME_NAME } from './derive.ts';
export {
  ALG_ML_DSA_44,
  BACKUP_SEED_LENGTH,
  backupSeedToWords,
  deriveBackup,
  deriveRecoveryKey,
  deriveRecoveryKeySeed,
  deriveRotationSecret,
  deriveStealthMaster,
  encodeRecoveryRegister,
  backupSeedFromPhrase,
  backupSeedFromPhraseLegacy,
  backupSeedFromPhraseSubRoot,
  checkRecoveryEntry,
  decodeEntryOf,
  decodeEntryStorage,
  encodeEntryOf,
  entryStorageSlot,
  ERC8543_CODE_HASH,
  ERC8543_E_LABEL,
  ERC8543_E_SUB_ROOT_LABEL,
  ERC8543_REGISTRY,
  ERC8810_CODE_HASH,
  ERC8810_REGISTRY,
  generateBackupSeed,
  MAX_SIGNATURE_LIFETIME,
  ML_DSA_44_KEY_TAG,
  ML_DSA_44_PUBLIC_KEY_LENGTH,
  recoveryCommitment,
  recoveryNativeAddress,
  REGISTER_TYPEHASH,
  registerDigest,
  ROTATION_DELAY,
  ROTATION_TAG,
  rotationHash,
  SEAL_TAG,
  sealHash,
  SECRET_TAG,
  STEALTH_MASTER_LABEL,
  STEALTH_MASTER_TAG,
  wordsToBackupSeed,
} from './erc8543.ts';
export type { Backup, BackupOptions, RecoveryEntry, RecoveryEntryCheck, RecoveryKey, RegisterMessage } from './erc8543.ts';
export {
  assertMetaAddressMatchesBackup,
  BACKUP_CHECK_LABEL,
  BACKUP_CHECK_SCHEME_ID,
  BACKUP_CHECK_TAG,
  BACKUP_CHECK_VERSION,
  backupCheckChecksum,
  createBackupCheck,
  encodeBackupCheckText,
  parseBackupCheckText,
  verifyBackupCheck,
} from './backup-check.ts';
export type { BackupCheck } from './backup-check.ts';
export {
  erc8499AppSecret,
  erc8499ChainSubRoot,
  erc8499Fingerprint,
  erc8499Info,
  erc8499StatefulSeed,
  erc8499StatelessSeed,
  erc8499SubRoot,
  erc8499SubRootInfo,
  isErc8499ChainLabel,
  ERC8499_EVM_CHAIN_LABEL,
  ERC8499_PURPOSE_FINGERPRINT,
  ERC8499_PURPOSE_SUB_ROOT,
  erc8499RandomRoot,
  erc8499Root,
  ERC8499_PURPOSE_APP_SECRET,
  ERC8499_PURPOSE_STATEFUL,
  ERC8499_PURPOSE_STATELESS,
  ERC8499_SALT,
  normalizePhrase,
} from './erc8499.ts';
export { checkCachedMetaAddress, createKeyHistory, metaAddressHash, scanKeyHistory } from './rotation.ts';
export type { CachedMetaAddressStatus, HistoryMatch, KeyGeneration, KeyHistory } from './rotation.ts';
export {
  checkRecipientPoisoning,
  classifyRecipientCode,
  DELEGATION_PREFIX,
  getCodeFromProvider,
  KNOWN_POISONING_DELEGATES,
  parseDelegation,
  POISONING_LIST_SOURCE,
  POISONING_WARNING,
} from './poisoning.ts';
export type { Eip1193Like, GetCode, PoisoningCheck } from './poisoning.ts';
export {
  chooseScheme,
  CLASSICAL_ONLY_NOTE,
  DEFAULT_SCHEME_ID,
  discoveryPrivacy,
  SCHEME_1_ID,
  SCHEME_1_META_ADDRESS_LENGTH,
} from './privacy.ts';
export type { DiscoveryPrivacy, SchemeChoice } from './privacy.ts';

export {
  cycleTotal,
  eip7976SignatureFloorGas,
  EIP7976_GAS_PER_CALLDATA_BYTE,
  LEANSPHINCS_F_CALLDATA_FLOOR_GAS,
  LEANSPHINCS_F_SIGNATURE_BYTES,
  LEANSPHINCS_GAS_SOURCE,
  LEANSPHINCS_LAYERED_CALLDATA_FLOOR_GAS,
  LEANSPHINCS_LAYERED_SIGNATURE_BYTES,
  MEASURED_GLAMSTERDAM,
  MEASURED_PRAGUE,
  paymentTotal,
  TX_INTRINSIC_GAS,
  LEANSPHINCS_DEVNET1_PK_BYTES,
  LEANSPHINCS_DEVNET1_SIGNATURE_BYTES,
  HEGOTA_PROOF_FLOOR_GAS_PER_BYTE,
  PROTOCOL_VERIFIER_LEANSPHINCS_GAS,
  hegotaProtocolProofFloorGas,
} from './estimates.ts';
export {
  buildMldsa44FrameProof,
  encodeMldsa44VerifierInput,
  MLDSA44_INPUT_LENGTH,
  MLDSA44_PK_LENGTH,
  MLDSA44_PROOF_LENGTH,
  MLDSA44_SIG_LENGTH,
  MLDSA44_VERIFIER,
  mldsa44VerifierModel,
  parseMldsa44FrameProof,
  signMldsa44Frame,
  SECP256K1_VERIFIER,
  SECP256K1_PROOF_LENGTH,
  SECP256K1_CLAIM_LENGTHS,
  SECP256K1_INPUT_LENGTH,
  LEANSPHINCS_CLAIM_LENGTHS,
  LEANSPHINCS_INPUT_LENGTH,
  LEANSPHINCS_MSG_LENGTH,
  LEANSPHINCS_PK_LENGTH,
  LEANSPHINCS_PROOF_LENGTH,
  LEANSPHINCS_SIG_LENGTH,
  LEANSPHINCS_VERIFIER,
  encodeLeanSphincsVerifierInput,
  parseLeanSphincsVerifierInput,
  wideSigHash,
  canonicalSigHash,
  TX_FRAME_INTRINSIC,
  TX_PER_FRAME,
  TX_FRAME_FLOOR_PER_BYTE,
  TX_FRAME_PROOF_FLOOR_PER_BYTE,
  PROTOCOL_VERIFIER_SECP256K1,
  PROTOCOL_VERIFIER_LEANSPHINCS,
  protocolProofFloorGas,
  PQ_FRAME_SCHEMES,
  buildLeanSphincsFrameProof,
  buildPqFrameProof,
  encodePqVerifierInput,
  leanSphincsSignedMessage,
  leanSphincs160Message,
  keccak40,
  encodeProofClaim,
  proofClaimLength,
  resolveProofClaim,
  LEANSPHINCS40_DEFAULT_PROFILE,
  parsePqFrameProof,
  pqClaimKey,
  DEFAULT_PQ_FRAME_SCHEME,
  LEANSPHINCS160_CONTEXT,
  LEANSPHINCS160_MSG_LENGTH,
  LEANSPHINCS160_PK_LENGTH,
  LEANSPHINCS160_SIG_LENGTH,
  MLDSA65_PK_LENGTH,
  MLDSA65_SIG_LENGTH,
  mldsa65VerifierModel,
  signMldsa65Frame,
  FRAME_TX_TYPE,
  ATOMIC_BATCH_FLAG,
  ELIDED_FLAG,
  ERC7913_VERIFY_SELECTOR,
  validateWireFrameFlags,
  elideProofFrameData,
  eip8141ElidedTxPreimage,
  eip8141ElidedSigPreimage,
  assertRevertingProofVerifier,
} from './eip8141.ts';
export type {
  Eip8141FrameMode,
  LeanSphincs40Profile,
  LeanSphincsScheme,
  Mldsa44FrameProof,
  PqFrameOptions,
  PqFrameProof,
  PqFrameScheme,
  ProofVerifierSemantics,
} from './eip8141.ts';
export {
  EMPTY_CODE_HASH,
  PQ_PARAM_SET_IDS,
  assertVerifierPinned,
  parseVerifierWord,
} from './verifier-pin.ts';
export type { PinnedVerifier, VerifierIo, VerifierKat, VerifierPin } from './verifier-pin.ts';

export {
  DEFAULT_ACCOUNT,
  KEY_SLOT,
  SET_DELEGATE_DATA_LENGTH,
  SET_DELEGATE_SELECTOR,
  SET_KEY_MAX_DATA_LENGTH,
  SET_KEY_MIN_DATA_LENGTH,
  SET_KEY_SELECTOR,
  TX_MAX_GAS_LIMIT,
  TX_MAX_TOTAL_GAS_LIMIT,
  VOUCH_DATA_LENGTH,
  VOUCH_SELECTOR,
  encodeSetDelegateData,
  encodeSetKeyData,
  packAccountKeySlots,
  unpackAccountKeySlots,
  validateFrameTxGasLimits,
} from './eip8141.ts';
export type { FrameGasLimitEntry, FrameTxGasLimitCheck, FrameTxGasLimitInput } from './eip8141.ts';
