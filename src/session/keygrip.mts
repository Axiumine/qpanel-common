import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'

import { sha256Hex } from './digest.mjs'
import { KeygripError } from './errors.mjs'
import type { Keyspace } from './keyspace.mjs'

/** What the Keygrip record needs of a keyspace: the name of its one key. A keyspace made with no session keys is enough. */
export type KeygripKeys = Pick<Keyspace, 'keygrip'>
import { SESSION_CAP_DAYS_REMEMBERED } from './lifetime.mjs'

/**
 * The cookie-signing keys of the refresh cookie (`refresh_token.sig`), kept in Redis **wrapped** under `KEYGRIP_KEK` so
 * that every service signs and verifies with the same set (blueprint ADR-034). One hash at `<prefix>keygrip`:
 *
 * | Field | Holds |
 * |---|---|
 * | `version` | an integer, bumped by every rotation and authenticated as the AAD of `wrapped` |
 * | `wrapped` | base64 of `iv(12) ‖ tag(16) ‖ ciphertext`, the AES-256-GCM seal of the JSON key array |
 * | `fp` | the first 12 hex characters of the SHA-256 of the key **ids**, in the clear |
 *
 * ⚠️ **Wrapped, and that is the whole security argument for keeping keys in Redis at all.** A dump of Redis yields opaque
 * session digests; raw signing keys next to them would turn one read into the ability to mint any cookie. The KEK lives
 * in the environment of each service and is never written to Redis.
 *
 * The record is the one key with no TTL: a key set that expired would stop every service from booting.
 */

/**
 * The HMAC algorithm every service signs and verifies the refresh cookie with: `new Keygrip(keys, KEYGRIP_ALGORITHM)`. ⚠️ **The
 * four services must agree on it**: a cookie signed with one algorithm never verifies under another, so a service that
 * hard-codes its own logs every user out of the others. It is a name, not a dependency: this package does not import `keygrip`.
 */
export const KEYGRIP_ALGORITHM = 'sha512'

/** The IV length this format writes, in bytes: the GCM standard, used as the counter block directly. */
export const KEYGRIP_IV_BYTES = 12

/** The GCM tag length this format writes, in bytes: the full tag. */
export const KEYGRIP_TAG_BYTES = 16

/** Bytes a decoded `KEYGRIP_KEK` must be: AES-256 takes a 256-bit key and nothing else. */
export const KEYGRIP_KEK_BYTES = 32

/** Bytes of key material a rotation mints: an HMAC-SHA key of 64 bytes (anything past 128 would be hashed down, shorter weakens the MAC). */
export const KEYGRIP_KEY_BYTES = 64

/**
 * How many keys the array may hold. ⚠️ A refusal, not a trim: a sixth would have to come from retiring a key early, and
 * every key demoted less than `SESSION_CAP_DAYS_REMEMBERED` days ago is still verifying somebody's remembered cookie.
 */
export const KEYGRIP_MAX_KEYS = 5

/** Never fewer than this many keys survive a rotation: a one-entry array is a fleet with no grace period at all. */
const KEYGRIP_MIN_KEYS = 2

const DAY_MS = 86_400_000

/**
 * One cookie-signing key, as stored inside the wrapped record. The array is **newest first**: `Keygrip` signs with index 0
 * and verifies against every entry. ⚠️ `material` is the secret itself (base64 of 64 random bytes) and exists in the clear
 * only inside a process that already holds the KEK: never log it, never return it, never write it to Redis unwrapped.
 */
export interface KeygripKey {
  /** A short opaque label, `k1`, `k7`: what the fingerprint is computed over. */
  id: string
  material: string
  /** ISO-8601. Drives retirement: a key older than the longest session can no longer be verifying anything. */
  createdAt: string
}

/** Source of random bytes. `node:crypto`'s by default; injected by tests and by nothing else. */
export type RandomBytes = (size: number) => Buffer

/**
 * Decodes `KEYGRIP_KEK` (the value of the variable, read by the service: this package reads no environment) into the raw
 * AES-256 key, or throws `KeygripError('KEYGRIP_KEK_MISMATCH')`. ⚠️ **The single decode site**, and the message names no part
 * of the KEK: it is printed to a boot log, the least protected place there is.
 */
export function readKek(value: string | undefined): Buffer {
  if (value !== undefined) {
    const kek = Buffer.from(value, 'base64')

    if (kek.length === KEYGRIP_KEK_BYTES) return kek
  }

  throw new KeygripError('KEYGRIP_KEK_MISMATCH')
}

/**
 * The public name of a key set: `sha256(ids joined by ':')`, first 12 hex characters. ⚠️ **Over the ids, never the
 * material**: it is written to Redis in the clear and shown on screens. It answers "do the services agree?" in a form a
 * person compares at a glance, which 64 hex characters is not.
 */
export function keygripFingerprint(keys: readonly KeygripKey[]): string {
  return sha256Hex(keys.map((key) => key.id).join(':')).slice(0, 12)
}

/**
 * Wraps the whole key array into the single opaque string Redis holds: `iv(12) ‖ tag(16) ‖ ciphertext`, base64. One field
 * rather than three, because three fields can be half-written and half-read, and reading a new ciphertext against an old tag
 * is an unwrap error at boot on a service that was running a second ago.
 *
 * ⚠️ **The version is the AAD, as well as a field.** A blob is bound to the version number it was wrapped under, so a blob
 * from version 3 does not unwrap under the number 4: someone who can write to Redis but cannot decrypt cannot pair an old
 * `wrapped` with the new `version`. ⚠️ **That is all it does, and it is not a defence against a rollback**: the old record is
 * a consistent pair (its own `wrapped` beside its own `version`), and copying the two back unwraps without a complaint, which
 * puts a retired signing key set back in force. Whoever can write to Redis can do it; the protection is who can write there
 * (the ACL of `qpanel_<env>`) and the fingerprint that shows whether the services agree, not this AAD. ⚠️ **`kek` is a parameter**, so which
 * key a call used is never hidden. The plaintext is the JSON of the array as given: **order is preserved and load-bearing**,
 * index 0 signs.
 */
export function wrapKeygripKeys(
  keys: readonly KeygripKey[],
  version: number,
  kek: Buffer,
  random: RandomBytes = randomBytes
): string {
  const iv = random(KEYGRIP_IV_BYTES)
  const cipher = createCipheriv('aes-256-gcm', kek, iv)

  cipher.setAAD(Buffer.from(String(version)))

  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(keys)), cipher.final()])

  return Buffer.concat([iv, cipher.getAuthTag(), ciphertext]).toString('base64')
}

/**
 * Unwraps the record back into the key array, or throws. ⚠️ **Every failure is one failure**: a truncated blob, a tag that
 * does not verify, a version that does not match the AAD, a wrong KEK. GCM does not tell "wrong key" from "tampered", and
 * neither should the caller. The parse is deliberately unvalidated: only a holder of the KEK can produce bytes that
 * decrypt, so a successful unwrap says this platform's own seed or rotation wrote the record.
 */
export function unwrapKeygripKeys(wrapped: string, version: number, kek: Buffer): KeygripKey[] {
  const raw = Buffer.from(wrapped, 'base64')
  const iv = raw.subarray(0, KEYGRIP_IV_BYTES)
  const tag = raw.subarray(KEYGRIP_IV_BYTES, KEYGRIP_IV_BYTES + KEYGRIP_TAG_BYTES)
  const ciphertext = raw.subarray(KEYGRIP_IV_BYTES + KEYGRIP_TAG_BYTES)

  // ⚠️ `authTagLength` is passed explicitly so a truncated tag can never authenticate. Since Node 25 (DEP0182 end-of-life) node
  // refuses a short GCM tag without it, so on the `^26.13.1` this package requires the option changes nothing, and the mutant that
  // empties it is equivalent. It stays as the statement of intent and as the guard for a runtime that still accepts a short tag.
  // Stryker disable next-line ObjectLiteral: equivalent on node >=25, where a short GCM tag is refused without authTagLength, see above
  const decipher = createDecipheriv('aes-256-gcm', kek, iv, { authTagLength: KEYGRIP_TAG_BYTES })

  decipher.setAAD(Buffer.from(String(version)))
  decipher.setAuthTag(tag)

  return JSON.parse(Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString()) as KeygripKey[]
}

/** The commands the record is read with. */
export interface KeygripReadStore {
  hGetAll(key: string): Promise<Record<string, string>>
}

/** The command the record is written with: one `HSET` of three fields, which Redis applies atomically. */
export interface KeygripWriteStore {
  hSet(key: string, value: Record<string, string>): Promise<unknown>
}

/** What the record holds, unwrapped. */
export interface KeygripRecord {
  version: number
  fp: string
  keys: KeygripKey[]
}

/**
 * Reads the key set out of Redis and unwraps it, or throws `KeygripError` (`KEYGRIP_RECORD_MISSING`,
 * `KEYGRIP_KEK_MISMATCH`). A service that cannot read it must **refuse to boot**: starting anyway would sign cookies no
 * sibling can verify, and the symptom (some requests authenticate, some do not, depending on which service the edge picked)
 * is the one the blueprint paid for twice.
 *
 * The two failures are two because they need two fixes: a missing record means nobody seeded this namespace (run the seed),
 * a mismatch means a record exists and this process holds a different KEK.
 */
export async function readKeygrip(store: KeygripReadStore, keys: KeygripKeys, kek: Buffer): Promise<KeygripRecord> {
  const record = await store.hGetAll(keys.keygrip())

  if (!record['wrapped'] || !record['version'] || !record['fp']) throw new KeygripError('KEYGRIP_RECORD_MISSING')

  const version = Number(record['version'])
  let unwrapped: KeygripKey[]

  try {
    unwrapped = unwrapKeygripKeys(record['wrapped'], version, kek)
  } catch {
    throw new KeygripError('KEYGRIP_KEK_MISMATCH')
  }

  if (unwrapped.length === 0) throw new KeygripError('KEYGRIP_RECORD_MISSING')

  return { version, fp: record['fp'], keys: unwrapped }
}

/**
 * Refuses to boot when `REDIS_KEY` does not name the namespace this environment was seeded into. `REDIS_KEY` is a prefix,
 * so there is no wrong value Redis itself refuses: a wrong one makes every session lookup miss in a namespace nobody
 * writes, every request answer 401, and the service report itself healthy. The services that read the key set already
 * fail at boot (`readKeygrip`); this is the probe for a service that holds no KEK.
 *
 * ⚠️ **Presence only: it never reads the KEK and never unwraps anything.** It cannot see a fleet-wide wrong prefix (the
 * seed ran under the same wrong `REDIS_KEY`, and every service agrees); it catches one service out of step with the rest.
 */
export async function assertRedisNamespace(store: KeygripReadStore, keys: KeygripKeys): Promise<void> {
  const record = await store.hGetAll(keys.keygrip())

  if (!record['wrapped']) throw new KeygripError('KEYGRIP_RECORD_MISSING')
}

/** The hash fields of a wrapped record. */
function keygripFields(keys: readonly KeygripKey[], version: number, kek: Buffer, random: RandomBytes): Record<string, string> {
  return { version: String(version), wrapped: wrapKeygripKeys(keys, version, kek, random), fp: keygripFingerprint(keys) }
}

/**
 * Writes the record: version, the wrapped array and its fingerprint, in one `HSET`. ⚠️ **No compare-and-set**: the caller is
 * a CLI that an operator runs one at a time. Two concurrent rotations both read version N and write N+1; the last write wins
 * and the first one's new signer is lost, whole (a single `HSET` never leaves a torn record).
 */
export async function writeKeygrip(
  store: KeygripWriteStore,
  keys: KeygripKeys,
  record: { keys: readonly KeygripKey[]; version: number },
  kek: Buffer,
  random: RandomBytes = randomBytes
): Promise<void> {
  await store.hSet(keys.keygrip(), keygripFields(record.keys, record.version, kek, random))
}

/** The id a rotation gives the key it mints: one past the highest `k<number>` in the array. Not `keys.length + 1`: retirement shortens the array and a repeated id makes two different key sets share a fingerprint. */
function nextKeyId(keys: readonly KeygripKey[]): string {
  const highest = keys.reduce((max, key) => Math.max(max, Number(/^k(\d+)$/.exec(key.id)?.[1] ?? 0)), 0)

  return `k${String(highest + 1)}`
}

/** A new signing key: 64 random bytes, base64, the id `id`. */
export function mintKeygripKey(id: string, now: Date, random: RandomBytes = randomBytes): KeygripKey {
  return { id, material: random(KEYGRIP_KEY_BYTES).toString('base64'), createdAt: now.toISOString() }
}

/**
 * Whether the last key is old enough that nothing it signed can still be presented. ⚠️ **The clock starts at demotion, not at
 * minting**, and the difference is a real logout: a key signs for as long as it sits at index 0, so the last cookie it ever
 * signed was signed at the later of those two instants and carries a remembered session for 30 days from there. The
 * demotion instant is the `createdAt` of the key in front of it, because minting one is the only thing that demotes another.
 * Strictly older: the boundary belongs on the side that keeps the key.
 */
function isTailRetirable(keys: readonly KeygripKey[], now: Date): boolean {
  return (
    now.getTime() - new Date((keys[keys.length - 2] as KeygripKey).createdAt).getTime() > SESSION_CAP_DAYS_REMEMBERED * DAY_MS
  )
}

/**
 * The next key array: a freshly minted key at index 0, the survivors behind it. ⚠️ **Rotation prepends; only retirement is
 * age-gated.** A new signer is harmless at any cadence; what logs a remembered session out is dropping a key that still
 * verifies it. Retirement runs from the oldest end and stops at two survivors. ⚠️ **A full array of five keys none of which is
 * retirable is refused** (`KEYGRIP_ROTATE_CAP`): the alternative is logging out whoever is rotating because something is wrong.
 * `now` is a parameter, so the boundary is testable without moving a clock.
 */
export function rotateKeygripKeys(keys: readonly KeygripKey[], now: Date, random: RandomBytes = randomBytes): KeygripKey[] {
  const next = [mintKeygripKey(nextKeyId(keys), now, random), ...keys]

  // The floor is `>` and never `>=`, and the difference is unobservable: at two entries the tail's demoting key is the one this
  // call has just minted (`createdAt === now`), so the age test is false whatever the first one says.
  // Stryker disable next-line EqualityOperator: at two entries the tail's demoting key is the one just minted, so the age test is false either way
  while (next.length > KEYGRIP_MIN_KEYS && isTailRetirable(next, now)) next.pop()

  if (next.length > KEYGRIP_MAX_KEYS) throw new KeygripError('KEYGRIP_ROTATE_CAP')

  return next
}

/**
 * The key array with one named key removed: the operation for a suspected compromise, the only one that drops a key before
 * its age says it may go. ⚠️ **Retiring `keys[0]` is refused**: removing the signer without minting a replacement leaves
 * the platform signing with a key just declared untrustworthy. Rotate first; that mints a signer and moves the suspect down.
 * ⚠️ **An unknown id throws** rather than answering the array unchanged: a retire that silently succeeds leaves an operator
 * believing a compromised key is gone.
 */
export function retireKeygripKey(keys: readonly KeygripKey[], id: string): KeygripKey[] {
  if (keys[0]?.id === id) throw new KeygripError('KEYGRIP_RETIRE_CURRENT')

  const next = keys.filter((key) => key.id !== id)

  if (next.length === keys.length) throw new KeygripError('KEYGRIP_RETIRE_UNKNOWN')

  return next
}

/** The record after a CLI wrote it: what the operator prints (the version and the fingerprint; never the keys). */
async function writeNext(
  store: KeygripWriteStore,
  keys: KeygripKeys,
  next: { keys: KeygripKey[]; version: number },
  kek: Buffer,
  random: RandomBytes
): Promise<KeygripRecord> {
  await writeKeygrip(store, keys, next, kek, random)

  return { ...next, fp: keygripFingerprint(next.keys) }
}

/**
 * Creates the first record: version 1, one key, `k1`. Refuses (`KEYGRIP_RECORD_EXISTS`) when a record is already there:
 * seeding twice would replace the signing keys of every live session.
 */
export async function seedKeygrip(
  store: KeygripReadStore & KeygripWriteStore,
  keys: KeygripKeys,
  kek: Buffer,
  now: Date = new Date(),
  random: RandomBytes = randomBytes
): Promise<KeygripRecord> {
  if ((await store.hGetAll(keys.keygrip()))['wrapped']) throw new KeygripError('KEYGRIP_RECORD_EXISTS')

  return writeNext(store, keys, { keys: rotateKeygripKeys([], now, random), version: 1 }, kek, random)
}

/** Rotates the stored record: reads it, mints a new signer, writes version + 1. Every service picks it up when it next reads the record (at boot). */
export async function rotateKeygrip(
  store: KeygripReadStore & KeygripWriteStore,
  keys: KeygripKeys,
  kek: Buffer,
  now: Date = new Date(),
  random: RandomBytes = randomBytes
): Promise<KeygripRecord> {
  const current = await readKeygrip(store, keys, kek)

  return writeNext(
    store,
    keys,
    { keys: rotateKeygripKeys(current.keys, now, random), version: current.version + 1 },
    kek,
    random
  )
}

/** Retires one key of the stored record (`retireKeygripKey`): reads it, drops the key, writes version + 1. */
export async function retireKeygrip(
  store: KeygripReadStore & KeygripWriteStore,
  keys: KeygripKeys,
  kek: Buffer,
  id: string,
  random: RandomBytes = randomBytes
): Promise<KeygripRecord> {
  const current = await readKeygrip(store, keys, kek)

  return writeNext(store, keys, { keys: retireKeygripKey(current.keys, id), version: current.version + 1 }, kek, random)
}
