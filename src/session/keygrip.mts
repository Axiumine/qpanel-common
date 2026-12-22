import { createCipheriv, createDecipheriv, randomBytes, randomUUID } from 'node:crypto'

import { sha256Hex } from './digest.mjs'
import { KeygripError, SessionInputError } from './errors.mjs'
import type { Keyspace } from './keyspace.mjs'

/** What the Keygrip record needs of a keyspace: the name of its one key. A keyspace made with no session keys is enough. */
export type KeygripKeys = Pick<Keyspace, 'keygrip'>

/** What a command that writes the record needs: its key and the claim of the version it writes. */
export type KeygripWriteKeys = Pick<Keyspace, 'keygrip' | 'keygripClaim'>

/** What a watch needs: the record's key and the hash of who holds which version. */
export type KeygripWatchKeys = Pick<Keyspace, 'keygrip' | 'keygripHolders'>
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
 * | `issued` | the highest `<n>` of the ids `k<n>` ever minted, so that no id names two keys |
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

/** How often a service is to poll the record (`watchKeygrip`'s `intervalMs`). */
export const KEYGRIP_POLL_MS = 10_000

/** How long a new key only verifies (`keygripSigningOrder`): several polls, so that every service holds it first. */
export const KEYGRIP_SIGN_DELAY_MS = 60_000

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
  /**
   * ISO-8601: when it was minted, or last made the signer again (`undoKeygrip`). Drives retirement: a key older than the
   * longest session can no longer be verifying anything, and the signing delay of `keygripSigningOrder`.
   */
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

/** The command the record is written with: one `HSET` of all its fields, which Redis applies atomically. */
export interface KeygripWriteStore {
  hSet(key: string, value: Record<string, string>): Promise<unknown>
}

/** What a command that changes the record takes: `SET NX` for the claim of a version, and `DEL` to give it back. */
export interface KeygripCasStore extends KeygripReadStore, KeygripWriteStore {
  set(key: string, value: string, options: { condition: 'NX'; expiration: { type: 'EX'; value: number } }): Promise<unknown>
  del(key: string): Promise<unknown>
}

/** What the record holds, unwrapped. */
export interface KeygripRecord {
  version: number
  fp: string
  keys: KeygripKey[]
}

/** The record as read: what it holds, and its fields as Redis has them. */
async function readStored(
  store: KeygripReadStore,
  keys: KeygripKeys,
  kek: Buffer
): Promise<{ record: KeygripRecord; fields: Record<string, string> }> {
  const fields = await store.hGetAll(keys.keygrip())

  if (!fields['wrapped'] || !fields['version'] || !fields['fp']) throw new KeygripError('KEYGRIP_RECORD_MISSING')

  const version = Number(fields['version'])
  let unwrapped: KeygripKey[]

  try {
    unwrapped = unwrapKeygripKeys(fields['wrapped'], version, kek)
  } catch {
    throw new KeygripError('KEYGRIP_KEK_MISMATCH')
  }

  if (unwrapped.length === 0) throw new KeygripError('KEYGRIP_RECORD_MISSING')

  return { record: { version, fp: fields['fp'], keys: unwrapped }, fields }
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
  return (await readStored(store, keys, kek)).record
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

/** What `writeKeygrip` writes. */
export interface KeygripRecordToWrite {
  keys: readonly KeygripKey[]
  version: number
  /** The highest number ever given to a key id; absent, the highest in `keys`. */
  issued?: number | undefined
}

// The highest `<n>` of the ids `k<n>`, or `floor` when that is higher.
function highestKeyNumber(keys: readonly KeygripKey[], floor: number): number {
  return keys.reduce((max, key) => Math.max(max, Number(/^k(\d+)$/.exec(key.id)?.[1] ?? 0)), floor)
}

/**
 * Writes the record in one `HSET`, which never leaves a torn one. ⚠️ **No compare-and-set**: it overwrites whatever is there.
 * `seedKeygrip`, `rotateKeygrip`, `retireKeygrip`, `undoKeygrip` and `rewrapKeygrip` are the guarded ways to change it.
 */
export async function writeKeygrip(
  store: KeygripWriteStore,
  keys: KeygripKeys,
  record: KeygripRecordToWrite,
  kek: Buffer,
  random: RandomBytes = randomBytes
): Promise<void> {
  await store.hSet(keys.keygrip(), {
    version: String(record.version),
    wrapped: wrapKeygripKeys(record.keys, record.version, kek, random),
    fp: keygripFingerprint(record.keys),
    issued: String(highestKeyNumber(record.keys, record.issued ?? 0))
  })
}

// The id a rotation gives the key it mints: one past the highest number ever given. Not `keys.length + 1`: retirement
// shortens the array, `undoKeygrip` lets the highest one be retired, and a repeated id makes two different key sets share a
// fingerprint.
function nextKeyId(keys: readonly KeygripKey[], issued: number): string {
  return `k${String(highestKeyNumber(keys, issued) + 1)}`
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
 * `now` is a parameter, so the boundary is testable without moving a clock. `issued` is the highest number a key id ever had,
 * when keys that had it are no longer in the set.
 */
export function rotateKeygripKeys(
  keys: readonly KeygripKey[],
  now: Date,
  random: RandomBytes = randomBytes,
  issued = 0
): KeygripKey[] {
  const next = [mintKeygripKey(nextKeyId(keys, issued), now, random), ...keys]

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

/** How long the claim of a version lives when the command that took it never gives it back. */
const CLAIM_SECONDS = 60

/**
 * Writes version `next.version` if the record is still at the one before it. ⚠️ **A compare-and-set with one command per key and no
 * `MULTI` or Lua**: the version about to be written is claimed with a `SET NX` of its own, and only the holder of the claim
 * writes it. The record is read again under the claim, so a command that read before another one wrote finds the version
 * moved. Either way it answers `KEYGRIP_CONFLICT` and writes nothing. The one gap is a command stopped for more than
 * `CLAIM_SECONDS` between that read and its write.
 */
async function commitKeygrip(
  store: KeygripCasStore,
  keys: KeygripWriteKeys,
  next: KeygripRecordToWrite,
  kek: Buffer,
  random: RandomBytes
): Promise<KeygripRecord> {
  const claim = keys.keygripClaim(next.version)
  const claimed = await store.set(claim, '1', { condition: 'NX', expiration: { type: 'EX', value: CLAIM_SECONDS } })

  if (claimed === null) throw new KeygripError('KEYGRIP_CONFLICT')

  try {
    const current = await store.hGetAll(keys.keygrip())

    // No record is version 0.
    if (Number(current['version'] ?? 0) !== next.version - 1) throw new KeygripError('KEYGRIP_CONFLICT')

    await writeKeygrip(store, keys, next, kek, random)
  } finally {
    // A claim left behind expires: losing it must not turn a write that succeeded into a failure.
    await store.del(claim).catch(() => undefined)
  }

  return { version: next.version, fp: keygripFingerprint(next.keys), keys: [...next.keys] }
}

// Reads the record, asks `change` for the next key set and writes it as the next version under `writeKek`.
async function changeKeygrip(
  store: KeygripCasStore,
  keys: KeygripWriteKeys,
  { kek, writeKek = kek, random }: { kek: Buffer; writeKek?: Buffer; random: RandomBytes },
  change: (current: KeygripKey[], issued: number) => readonly KeygripKey[]
): Promise<KeygripRecord> {
  const { record, fields } = await readStored(store, keys, kek)
  const issued = highestKeyNumber(record.keys, Number(fields['issued'] ?? 0))
  const next = { keys: change(record.keys, issued), version: record.version + 1, issued }

  return commitKeygrip(store, keys, next, writeKek, random)
}

// The signer before the last rotation signs again, and the one that rotation minted stays behind it: a service may have signed
// with it already. The returning signer is dated now, which is when the key it passes stopped signing.
function bringBackSigner(keys: readonly KeygripKey[], now: Date): KeygripKey[] {
  const [current, previous, ...rest] = keys

  if (previous === undefined) throw new KeygripError('KEYGRIP_NOTHING_TO_UNDO')

  return [{ ...previous, createdAt: now.toISOString() }, current as KeygripKey, ...rest]
}

/**
 * Creates the first record: version 1, one key, `k1`. Refuses (`KEYGRIP_RECORD_EXISTS`) when a record is already there:
 * seeding twice would replace the signing keys of every live session.
 */
export async function seedKeygrip(
  store: KeygripCasStore,
  keys: KeygripWriteKeys,
  kek: Buffer,
  now: Date = new Date(),
  random: RandomBytes = randomBytes
): Promise<KeygripRecord> {
  if ((await store.hGetAll(keys.keygrip()))['wrapped']) throw new KeygripError('KEYGRIP_RECORD_EXISTS')

  return commitKeygrip(store, keys, { keys: rotateKeygripKeys([], now, random), version: 1 }, kek, random)
}

/** Rotates the stored record: reads it, mints a new signer, writes version + 1. A service picks it up at boot, or by `watchKeygrip`. */
export async function rotateKeygrip(
  store: KeygripCasStore,
  keys: KeygripWriteKeys,
  kek: Buffer,
  now: Date = new Date(),
  random: RandomBytes = randomBytes
): Promise<KeygripRecord> {
  return changeKeygrip(store, keys, { kek, random }, (current, issued) => rotateKeygripKeys(current, now, random, issued))
}

/** Retires one key of the stored record (`retireKeygripKey`): reads it, drops the key, writes version + 1. */
export async function retireKeygrip(
  store: KeygripCasStore,
  keys: KeygripWriteKeys,
  kek: Buffer,
  id: string,
  random: RandomBytes = randomBytes
): Promise<KeygripRecord> {
  return changeKeygrip(store, keys, { kek, random }, (current) => retireKeygripKey(current, id))
}

/**
 * Undoes a rotation, as version + 1: the second key signs again and the first stays behind it, still verifying, so no cookie
 * stops being accepted whatever order the services reload in. `retireKeygrip` drops it later. A second undo swaps back.
 * Refuses (`KEYGRIP_NOTHING_TO_UNDO`) a set of one key. A key that was retired does not come back.
 */
export async function undoKeygrip(
  store: KeygripCasStore,
  keys: KeygripWriteKeys,
  kek: Buffer,
  now: Date = new Date(),
  random: RandomBytes = randomBytes
): Promise<KeygripRecord> {
  return changeKeygrip(store, keys, { kek, random }, (current) => bringBackSigner(current, now))
}

/**
 * Wraps the same key set under `newKek`, as version + 1. The keys do not change, so no session ends. ⚠️ A service still
 * holding the old `KEYGRIP_KEK` keeps the keys it has and cannot read the record again: give every service the new one and
 * restart it.
 */
export async function rewrapKeygrip(
  store: KeygripCasStore,
  keys: KeygripWriteKeys,
  kek: Buffer,
  newKek: Buffer,
  random: RandomBytes = randomBytes
): Promise<KeygripRecord> {
  return changeKeygrip(store, keys, { kek, writeKek: newKek, random }, (current) => current)
}

/**
 * The array a service hands to `Keygrip`: `keys` as they are, except that the key to sign with is moved to the front. It is the
 * newest one every service has had `delayMs` to read, or the oldest when none is that old: services poll at different moments,
 * so a new key verifies everywhere before any of them signs with it. A key `undoKeygrip` brought back is not new, whatever its
 * date: a key behind it has a higher number, and every service already holds it.
 * Call it on every `onChange` and again once the delay has passed.
 */
export function keygripSigningOrder(
  keys: readonly KeygripKey[],
  now: Date,
  delayMs: number = KEYGRIP_SIGN_DELAY_MS
): KeygripKey[] {
  const settled = keys.findIndex(
    (key, from) =>
      now.getTime() - Date.parse(key.createdAt) >= delayMs ||
      highestKeyNumber(keys.slice(from), 0) !== highestKeyNumber([key], 0)
  )
  const index = settled === -1 ? keys.length - 1 : settled
  const signer = keys[index]

  return signer === undefined ? [] : [signer, ...keys.slice(0, index), ...keys.slice(index + 1)]
}

/** The signing secrets of a running service, kept in the order `keygripSigningOrder` answers. */
export interface KeygripRing {
  /** One array for the life of the ring, changed in place: `new Keygrip(materials, …)` keeps a reference to it. */
  readonly materials: string[]
  /** Takes a new key set, from `watchKeygrip`'s `onChange`. */
  use(keys: readonly KeygripKey[]): void
  /** Ends the wait for the end of a signing delay. */
  stop(): void
}

/**
 * Holds the key set a service signs with: fills `materials` from `keys` in signing order and, while a new key is held back,
 * applies the order again when its delay ends, on a timer that does not keep the process alive.
 */
export function createKeygripRing(
  keys: readonly KeygripKey[],
  { now = () => new Date(), delayMs = KEYGRIP_SIGN_DELAY_MS }: { now?: () => Date; delayMs?: number } = {}
): KeygripRing {
  // Stryker disable next-line ArrayDeclaration: the `use` below replaces the whole content before anybody sees the array
  const materials: string[] = []
  let timer: ReturnType<typeof setTimeout> | undefined

  const use = (next: readonly KeygripKey[]): void => {
    const at = now()
    const ordered = keygripSigningOrder(next, at, delayMs)

    clearTimeout(timer)
    materials.splice(0, materials.length, ...ordered.map((key) => key.material))

    // The keys ahead of the signer are the ones held back, and the last of them is let go first.
    const waiting = next[next.indexOf(ordered[0] as KeygripKey) - 1]

    if (waiting === undefined) return

    const remaining = Date.parse(waiting.createdAt) + delayMs - at.getTime()

    // Capped at one delay: a clock behind the one that minted the key must not put the change off further.
    timer = setTimeout(() => use(next), Math.min(remaining, delayMs))
    timer.unref()
  }

  use(keys)

  return { materials, use, stop: () => clearTimeout(timer) }
}

/** The commands a watch takes: the record is read, and the holder is written, kept alive and removed. */
export interface KeygripWatchStore extends KeygripReadStore {
  hSet(key: string, value: Record<string, string>): Promise<unknown>
  hDel(key: string, field: string): Promise<unknown>
  expire(key: string, seconds: number): Promise<unknown>
}

export interface KeygripWatchOptions {
  client: KeygripWatchStore
  keys: KeygripWatchKeys
  kek: Buffer
  /** The name of the service, as `listKeygripHolders` gives it back. */
  service: string
  intervalMs: number
  /** Gets every key set this watch has not handed over yet. A throw leaves it to the next poll. */
  onChange: (change: { version: number; keys: KeygripKey[] }) => void | Promise<void>
  /** Gets every failure of a poll; the last good keys stay in force. */
  onError: (error: unknown) => void
  /** The version the service read at boot. Absent, the first poll calls `onChange`. */
  version?: number
  /** What tells two processes of one service apart; a random UUID by default. */
  instance?: string
  now?: () => Date
}

export interface KeygripWatcher {
  /** Ends the polling and removes this process from the holders, waiting at most two seconds for Redis. */
  stop(): Promise<void>
}

/** One watching process and the version it signs with. */
export interface KeygripHolder {
  service: string
  instance: string
  version: number
  /** ISO-8601: when it last said so. */
  seenAt: string
}

/** How long `stop` waits for Redis: a client that lost its connection holds commands until it has one again. */
const STOP_WAIT_MS = 2000

/** A holder that stops writing is forgotten after three polls, and never sooner than this. */
const HOLDER_MIN_SECONDS = 60

// The holder a field of the hash names, or `undefined` once it expired or when it is not one.
function liveHolder(text: string, now: Date): KeygripHolder | undefined {
  try {
    const { service, instance, version, seenAt, expiresAt } = JSON.parse(text) as KeygripHolder & { expiresAt: string }

    if (Date.parse(expiresAt) > now.getTime()) return { service, instance, version, seenAt }
  } catch {
    // Text the watch did not write names nobody.
  }

  return undefined
}

/**
 * Polls the record, at once and then every `intervalMs` after the last poll ended: hands a changed record to `onChange` (a
 * new version, or other keys under the version it had, as after the record was lost and seeded again), and records
 * `{ service, version }` in the holders hash, which expires when every watcher has stopped. An error keeps the keys
 * already handed over. The timer does not keep the process alive.
 */
export function watchKeygrip(options: KeygripWatchOptions): KeygripWatcher {
  const { client, keys, kek, service, intervalMs, onChange, onError } = options
  const { instance = randomUUID(), now = () => new Date() } = options

  if (service === '') throw new SessionInputError('A Keygrip watch needs the name of its service')

  if (!Number.isInteger(intervalMs) || intervalMs < 1) {
    throw new SessionInputError('A Keygrip watch polls every whole number of milliseconds, at least 1')
  }

  const holders = keys.keygripHolders()
  const field = JSON.stringify([service, instance])
  const ttlSeconds = Math.max(HOLDER_MIN_SECONDS, Math.ceil((intervalMs * 3) / 1000))
  let version = options.version
  // The `wrapped` of the record the keys came from: a record lost and seeded again has the same version and other keys. It is
  // kept in memory only.
  let sealed: string | undefined
  // A read failed before the first good one: the record may have been seeded again since the boot read.
  let missed = false
  let timer: ReturnType<typeof setTimeout> | undefined
  let stopped = false
  let pruned = false

  const report = (error: unknown): void => {
    try {
      onError(error)
    } catch {
      // The watch goes on: a broken logger must not leave the service on old keys.
    }
  }

  const reload = async (): Promise<void> => {
    const { record, fields } = await readStored(client, keys, kek).catch((error: unknown) => {
      missed = true
      throw error
    })
    // Told a version at boot, the watch takes the first record it reads under it as the one the service booted with, unless
    // a read failed before it.
    const known = sealed === undefined ? !missed : sealed === fields['wrapped']

    if (record.version !== version || !known) {
      await onChange({ version: record.version, keys: record.keys })
      version = record.version
    }

    sealed = fields['wrapped']
  }

  // A process that was killed leaves its field, and the others keep the hash alive: each new watch clears the dead ones, once.
  const prune = async (): Promise<void> => {
    const fields = await client.hGetAll(holders)

    for (const [name, text] of Object.entries(fields)) {
      if (liveHolder(text, now()) === undefined) await client.hDel(holders, name)
    }

    pruned = true
  }

  const hold = async (): Promise<void> => {
    if (!pruned) await prune()

    // Nothing read yet: there is no version to claim.
    if (version === undefined) return

    const seen = now()
    const holder = {
      service,
      instance,
      version,
      seenAt: seen.toISOString(),
      expiresAt: new Date(seen.getTime() + ttlSeconds * 1000).toISOString()
    }

    await client.hSet(holders, { [field]: JSON.stringify(holder) })
    await client.expire(holders, ttlSeconds)
  }

  const poll = async (): Promise<void> => {
    await reload().catch(report)
    await hold().catch(report)

    if (stopped) return

    timer = setTimeout(() => {
      running = poll()
    }, intervalMs)
    timer.unref()
  }

  let running = poll()

  return {
    stop: async () => {
      stopped = true
      clearTimeout(timer)

      let giveUp: ReturnType<typeof setTimeout> | undefined
      const leave = async (): Promise<void> => {
        await running
        await client.hDel(holders, field).catch(report)
      }

      // A holder that could not be removed in time expires by itself.
      await Promise.race([
        leave(),
        new Promise<void>((resolve) => {
          giveUp = setTimeout(resolve, STOP_WAIT_MS)
        })
      ])
      clearTimeout(giveUp)
    }
  }
}

/** The watching processes that spoke lately, by service and then instance. */
export async function listKeygripHolders(
  store: KeygripReadStore,
  keys: Pick<Keyspace, 'keygripHolders'>,
  now: Date = new Date()
): Promise<KeygripHolder[]> {
  const fields = await store.hGetAll(keys.keygripHolders())

  return Object.values(fields)
    .flatMap((text) => liveHolder(text, now) ?? [])
    .sort((a, b) => a.service.localeCompare(b.service) || a.instance.localeCompare(b.instance))
}
