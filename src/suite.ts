import { DS_COMBINER, POINT_LENGTH, SCALAR_LENGTH, SCHEME_ID } from './constants.ts';
import { StealthError } from './errors.ts';
import { ML_KEM_1024, type Kem } from './kem.ts';

/**
 * A hybrid suite: secp256k1 ECDH combined with one KEM backend, bound to one ERC-5564 `schemeId`.
 *
 * The `schemeId` is the KEM identifier on the wire. It is already in every `Announcement` log and is
 * the key of every ERC-6538 registry entry, so swapping the KEM needs no in-band KEM id byte and no
 * contract change: a new KEM is a new `schemeId`, a new combiner domain separator and new vectors.
 * A suite is frozen once registered, so historical announcements keep their derivation rules.
 */
export type HybridSuite = {
  /** ERC-5564 `schemeId`. 3 is ERC-8441 with ML-KEM-1024. */
  readonly schemeId: number;
  /** Bound into the HKDF keygen derivation (`deriveKeys`). */
  readonly name: string;
  readonly kem: Kem;
  /** Combiner domain separator. Must be unique per suite. */
  readonly combinerDomain: string;
  /** `spending_pk(33) || viewing_pk_ec(33) || ek` */
  readonly metaAddressLength: number;
  /** `epk(33) || ct` */
  readonly ephemeralPubKeyLength: number;
  /** `spending_seed(32) || viewing_ec_seed(32) || kem seed` */
  readonly keygenSeedLength: number;
  /** `viewing_ec(32) || kem seed` */
  readonly trackingKeyLength: number;
};

export type SuiteDefinition = {
  schemeId: number;
  name: string;
  kem: Kem;
  combinerDomain: string;
};

/** Validate a definition and derive the wire lengths. Does not register it. */
export function defineSuite(definition: SuiteDefinition): HybridSuite {
  const { schemeId, name, kem, combinerDomain } = definition;

  if (!Number.isSafeInteger(schemeId) || schemeId < 0) {
    throw new StealthError('invalid-suite', 'schemeId must be a non-negative safe integer');
  }

  if (schemeId === 1 || schemeId === 2) {
    throw new StealthError('invalid-suite', 'schemeId 1 and 2 are not hybrid KEM schemes');
  }

  if (kem.sharedSecretLength !== 32) {
    throw new StealthError('invalid-suite', 'the hybrid combiner needs a 32-byte KEM shared secret');
  }

  for (const [label, value] of [
    ['seedLength', kem.seedLength],
    ['encapsulationKeyLength', kem.encapsulationKeyLength],
    ['decapsulationKeyLength', kem.decapsulationKeyLength],
    ['ciphertextLength', kem.ciphertextLength],
  ] as const) {
    if (!Number.isSafeInteger(value) || value <= 0) {
      throw new StealthError('invalid-suite', `kem.${label} must be a positive integer`);
    }
  }

  if (name.length === 0 || combinerDomain.length === 0) {
    throw new StealthError('invalid-suite', 'name and combinerDomain must be non-empty');
  }

  return Object.freeze({
    schemeId,
    name,
    kem,
    combinerDomain,
    metaAddressLength: 2 * POINT_LENGTH + kem.encapsulationKeyLength,
    ephemeralPubKeyLength: POINT_LENGTH + kem.ciphertextLength,
    keygenSeedLength: 2 * SCALAR_LENGTH + kem.seedLength,
    trackingKeyLength: SCALAR_LENGTH + kem.seedLength,
  });
}

/** `SchemeId3::NAME` in the Rust crates. It is bound into the derivation. */
export const SCHEME_NAME = 'schemeId 3 (direct KEM, hybrid)';

/** ERC-8441 `schemeId` 3: secp256k1 ECDH + ML-KEM-1024. Frozen. */
export const SCHEME_3: HybridSuite = defineSuite({
  schemeId: SCHEME_ID,
  name: SCHEME_NAME,
  kem: ML_KEM_1024,
  combinerDomain: DS_COMBINER,
});

const registry = new Map<number, HybridSuite>([[SCHEME_3.schemeId, SCHEME_3]]);

/**
 * Register a suite so `suiteFor` and the registry calldata helpers know it. Throws when the
 * `schemeId` or the combiner domain is already taken: a suite is never replaced in place.
 */
export function registerSuite(suite: HybridSuite): HybridSuite {
  const existing = registry.get(suite.schemeId);

  if (existing === suite) {
    return suite;
  }

  if (existing !== undefined) {
    throw new StealthError('invalid-suite', `schemeId ${suite.schemeId} is already registered (${existing.kem.name})`);
  }

  for (const other of registry.values()) {
    if (other.combinerDomain === suite.combinerDomain) {
      throw new StealthError('invalid-suite', 'combinerDomain must be unique per suite');
    }
  }

  registry.set(suite.schemeId, suite);

  return suite;
}

/** The registered suite for a `schemeId`, or `undefined`. */
export function suiteFor(schemeId: number | bigint): HybridSuite | undefined {
  const id = typeof schemeId === 'bigint' ? (schemeId <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(schemeId) : -1) : schemeId;

  return registry.get(id);
}

export function registeredSuites(): HybridSuite[] {
  return [...registry.values()];
}
