/**
 * A third, minimal ERC-8441 scheme 3 implementation for differential tests, written from the ERC
 * text (sections 1, 1.1, 2.1, 2.2, 2.4, 2.5 and 3) straight on top of the primitives. It shares no
 * code with src/ and is deliberately naive: no validation beyond what the spec procedure needs, no
 * caching, no error codes. Malformed input makes it return null, never throw. Test-only.
 *
 * The HKDF keygen seed is the kohaku-stealth / namnc convention (not in the ERC), reimplemented
 * from its description: HKDF-SHA256(master, no salt, info = "pq-stealth/keygen/v1" || u64be(3) ||
 * u64be(|name|) || name || u64be(j), 128).
 */
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { keccak_256, sha3_256 } from '@noble/hashes/sha3.js';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { ml_kem1024 } from '@noble/post-quantum/ml-kem.js';

const N = secp256k1.Point.CURVE().n;
const G = secp256k1.Point.BASE;
const enc = utf8ToBytes;
const big = (b: Uint8Array): bigint => BigInt(`0x${bytesToHex(b) || '0'}`);
const be = (v: bigint, len: number): Uint8Array => hexToBytes(v.toString(16).padStart(len * 2, '0'));
const okScalar = (b: Uint8Array): boolean => b.length === 32 && big(b) > 0n && big(b) < N;
const hex = (b: Uint8Array): string => `0x${bytesToHex(b)}`;

export type OracleKeys = { meta: Uint8Array; spendingSk: Uint8Array; viewingSk: Uint8Array; dk: Uint8Array };

/** Section 2.1 from the HKDF seed at the first index >= start that gives valid scalars. */
export function oracleKeys(master: Uint8Array, start = 0): OracleKeys & { index: number } {
  const name = enc('schemeId 3 (direct KEM, hybrid)');

  for (let j = start; j < start + 1024; j++) {
    const info = concatBytes(enc('pq-stealth/keygen/v1'), be(3n, 8), be(BigInt(name.length), 8), name, be(BigInt(j), 8));
    const seed = hkdf(sha256, master, undefined, info, 128);
    const [s, v, d, z] = [0, 32, 64, 96].map((at) => seed.slice(at, at + 32)) as [Uint8Array, Uint8Array, Uint8Array, Uint8Array];
    const sh = hex(s);

    if (!okScalar(s) || !okScalar(v) || sh === hex(v) || sh === hex(d) || sh === hex(z)) {
      continue;
    }

    const { publicKey: ek, secretKey: dk } = ml_kem1024.keygen(concatBytes(d, z));
    const meta = concatBytes(G.multiply(big(s)).toBytes(true), G.multiply(big(v)).toBytes(true), ek);

    return { meta, spendingSk: s, viewingSk: v, dk, index: j };
  }

  throw new Error('oracle: no valid seed');
}

function combine(ssEc: Uint8Array, ssPq: Uint8Array, epk: Uint8Array, ct: Uint8Array, vpk: Uint8Array, ek: Uint8Array): Uint8Array {
  return sha3_256(concatBytes(enc('pq-stealth/hybrid-payment/v1'), ssEc, ssPq, epk, ct, vpk, ek));
}

function offset(ss: Uint8Array): bigint | null {
  const h = big(sha256(concatBytes(enc('pq-stealth/offset/v1'), ss)));

  return h > 0n && h < N ? h : null;
}

const viewTagOf = (ss: Uint8Array): number => sha256(concatBytes(enc('pq-stealth/view-tag/v1'), ss))[0]!;

function addressOf(point: InstanceType<typeof secp256k1.Point>): string {
  return hex(keccak_256(point.toBytes(false).slice(1)).slice(12));
}

/** Section 2.4 with fixed randomness. Lowercase address. */
export function oracleSend(meta: Uint8Array, esk: Uint8Array, m: Uint8Array): { address: string; epkCt: Uint8Array; viewTag: number } | null {
  const S = secp256k1.Point.fromBytes(meta.slice(0, 33));
  const vpk = meta.slice(33, 66);
  const ek = meta.slice(66);
  const epk = G.multiply(big(esk)).toBytes(true);
  const ssEc = secp256k1.Point.fromBytes(vpk).multiply(big(esk)).toBytes(true).slice(1);
  const { cipherText: ct, sharedSecret: ssPq } = ml_kem1024.encapsulate(ek, m);
  const ss = combine(ssEc, ssPq, epk, ct, vpk, ek);
  const h = offset(ss);

  if (h === null) {
    return null;
  }

  return { address: addressOf(S.add(G.multiply(h))), epkCt: concatBytes(epk, ct), viewTag: viewTagOf(ss) };
}

/** Read one ABI `bytes` argument whose head word sits at `head`. */
function abiBytes(data: Uint8Array, head: number): Uint8Array | null {
  if (head + 32 > data.length) return null;
  const off = Number(big(data.slice(head, head + 32)));
  if (off + 32 > data.length) return null;
  const len = Number(big(data.slice(off, off + 32)));
  if (off + 32 + len > data.length) return null;
  return data.slice(off + 32, off + 32 + len);
}

/** Section 2.5 over a raw Announcement log. Lowercase matched address, or null. */
export function oracleScan(keys: OracleKeys, log: { topics: string[]; data: string }): string | null {
  try {
    if (log.topics.length !== 4 || big(hexToBytes(log.topics[1]!.slice(2))) !== 3n) return null;

    const data = hexToBytes(log.data.slice(2));
    const epkCt = abiBytes(data, 0);
    const metadata = abiBytes(data, 32);

    if (epkCt === null || metadata === null || epkCt.length !== 1601 || metadata.length < 1) return null;

    const stealthAddress = `0x${log.topics[2]!.slice(-40)}`.toLowerCase();
    const epk = epkCt.slice(0, 33);
    const ct = epkCt.slice(33);

    if (epk[0] !== 2 && epk[0] !== 3) return null;

    const ssEc = secp256k1.Point.fromBytes(epk).multiply(big(keys.viewingSk)).toBytes(true).slice(1);
    const ssPq = ml_kem1024.decapsulate(ct, keys.dk);
    const meta = keys.meta;
    const ss = combine(ssEc, ssPq, epk, ct, meta.slice(33, 66), meta.slice(66));

    if (viewTagOf(ss) !== metadata[0]) return null;

    const h = offset(ss);

    if (h === null) return null;

    const address = addressOf(secp256k1.Point.fromBytes(meta.slice(0, 33)).add(G.multiply(h)));

    return address === stealthAddress ? address : null;
  } catch {
    return null;
  }
}

/** Section 2.1 from a 128-byte keygen seed that is already known to be valid. */
export function oracleKeysFromSeed(seed: Uint8Array): OracleKeys {
  const [s, v] = [seed.slice(0, 32), seed.slice(32, 64)];
  const { publicKey: ek, secretKey: dk } = ml_kem1024.keygen(seed.slice(64));

  return { meta: concatBytes(G.multiply(big(s)).toBytes(true), G.multiply(big(v)).toBytes(true), ek), spendingSk: s, viewingSk: v, dk };
}

/** Section 2.6: `(spending_sk + H(ss)) mod n` for a well-formed `epk || ct`. Does not check the address. */
export function oracleStealthKey(keys: OracleKeys, epkCt: Uint8Array): Uint8Array {
  const epk = epkCt.slice(0, 33);
  const ct = epkCt.slice(33);
  const ssEc = secp256k1.Point.fromBytes(epk).multiply(big(keys.viewingSk)).toBytes(true).slice(1);
  const ss = combine(ssEc, ml_kem1024.decapsulate(ct, keys.dk), epk, ct, keys.meta.slice(33, 66), keys.meta.slice(66));

  return be((big(keys.spendingSk) + offset(ss)!) % N, 32);
}
