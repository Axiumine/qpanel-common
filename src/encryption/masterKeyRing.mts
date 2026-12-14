import { randomBytes } from 'node:crypto'
import { closeSync, constants, fstatSync, openSync, readFileSync, type Stats } from 'node:fs'
import { userInfo } from 'node:os'

/** Bytes in one master key: AES-256. */
export const MASTER_KEY_LENGTH = 32

/** Permission bits of group and others. A master key file may grant none of them. */
const GROUP_AND_OTHER_BITS = 0o077

/** A canonical key version: a positive decimal integer, no sign, no leading zero, no exponent. */
const KEY_VERSION_PATTERN = /^[1-9][0-9]*$/

/** Source of random bytes. Injected by tests and by nothing else: production code always uses `node:crypto`. */
export type RandomBytes = (size: number) => Buffer

/**
 * A master key file, or a master key ring, is unusable.
 *
 * ⚠️ The message never carries key material, a file's content or a parser's excerpt of it: `JSON.parse` quotes the
 * text around its failure in its own message, and for this file that text is a key. The cause is not chained for
 * the same reason.
 */
export class MasterKeyError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'MasterKeyError'
  }
}

/**
 * Every master key (KEK) that can still unwrap a data key, by version, and the version that wraps new ones.
 * A version stays in the ring until every `secret` row has been re-wrapped away from it (`rewrapSecret`).
 */
export interface MasterKeyRing {
  readonly current: number
  readonly keys: ReadonlyMap<number, Buffer>
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isPositiveInteger(value: unknown): value is number {
  return Number.isSafeInteger(value) && (value as number) >= 1
}

/**
 * Decodes one key. The base64 must be canonical, and that is stricter than `Buffer.from(..., 'base64')`, which skips
 * whitespace and unknown characters, accepts the URL-safe alphabet and ignores missing padding: re-encoding and
 * comparing refuses all of them, and the trailing bits a lenient decoder drops as well.
 */
function decodeMasterKey(version: number, value: unknown): Buffer {
  if (typeof value !== 'string') {
    throw new MasterKeyError(`Master key version ${String(version)} must be a base64 string`)
  }

  const key = Buffer.from(value, 'base64')

  if (key.toString('base64') !== value) {
    throw new MasterKeyError(`Master key version ${String(version)} is not canonical base64`)
  }

  if (key.length !== MASTER_KEY_LENGTH) {
    throw new MasterKeyError(`Master key version ${String(version)} must decode to exactly ${String(MASTER_KEY_LENGTH)} bytes`)
  }

  return key
}

/**
 * Parses the JSON of a master key file: `{ "current": 2, "keys": { "1": "<base64>", "2": "<base64>" } }`, every key
 * exactly 32 bytes, and a key present for `current`. Anything else is a `MasterKeyError`.
 */
export function parseMasterKeyRing(text: string): MasterKeyRing {
  let data: unknown

  try {
    data = JSON.parse(text)
  } catch {
    throw new MasterKeyError('Master key ring is not valid JSON')
  }

  if (!isRecord(data)) {
    throw new MasterKeyError('Master key ring must be a JSON object')
  }

  const { current, keys } = data

  if (!isPositiveInteger(current)) {
    throw new MasterKeyError('Master key ring "current" must be a positive integer')
  }

  if (!isRecord(keys)) {
    throw new MasterKeyError('Master key ring "keys" must be an object')
  }

  const ring = new Map<number, Buffer>()

  for (const [name, value] of Object.entries(keys)) {
    const version = Number(name)

    if (!KEY_VERSION_PATTERN.test(name) || !isPositiveInteger(version)) {
      throw new MasterKeyError('Every master key version must be a positive integer')
    }

    ring.set(version, decodeMasterKey(version, value))
  }

  if (!ring.has(current)) {
    throw new MasterKeyError('Master key ring has no key for its "current" version')
  }

  return { current, keys: ring }
}

/**
 * Reads the master key file at `QPANEL_MASTER_KEY_PATH`.
 *
 * The file is opened once, with `O_NOFOLLOW` (a path that is a symbolic link is refused) and `O_NONBLOCK` (a named pipe is
 * not waited for), and every check is made on that open descriptor with `fstat`, so the file that was checked is the file that
 * is read: there is no second look at the path for a link or a different file to be swapped into. It must be a regular file,
 * owned by the user that runs the process (`os.userInfo()` is the effective user), and grant no permission to its group or to
 * others. Then the content must pass `parseMasterKeyRing`.
 *
 * POSIX only, like the mode bits it reads.
 */
export function readMasterKeyRing(path: string): MasterKeyRing {
  let descriptor: number

  try {
    descriptor = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
  } catch (error) {
    // ELOOP is what `O_NOFOLLOW` answers for a symbolic link, whatever it points to.
    throw new MasterKeyError(
      (error as NodeJS.ErrnoException).code === 'ELOOP'
        ? 'Master key file must not be a symbolic link'
        : 'Master key file cannot be read'
    )
  }

  try {
    return parseMasterKeyRing(readCheckedFile(descriptor))
  } finally {
    closeSync(descriptor)
  }
}

function readCheckedFile(descriptor: number): string {
  const stats: Stats = fstatSync(descriptor)

  if (!stats.isFile()) {
    throw new MasterKeyError('Master key file must be a regular file')
  }

  if (stats.uid !== userInfo().uid) {
    throw new MasterKeyError('Master key file must belong to the user that runs the process')
  }

  if ((stats.mode & GROUP_AND_OTHER_BITS) !== 0) {
    throw new MasterKeyError('Master key file must not grant any permission to group or others (chmod 600)')
  }

  try {
    return readFileSync(descriptor, { encoding: 'utf8' })
  } catch {
    throw new MasterKeyError('Master key file cannot be read')
  }
}

/**
 * A new ring: every key of `ring`, plus a fresh random one one version above the highest, which becomes current.
 * The caller persists it with `serializeMasterKeyRing`; nothing is written here.
 */
export function addMasterKeyVersion(ring: MasterKeyRing, random: RandomBytes = randomBytes): MasterKeyRing {
  const next = Math.max(0, ...ring.keys.keys()) + 1

  if (!Number.isSafeInteger(next)) {
    throw new MasterKeyError('Master key ring has no version left to add')
  }

  const keys = new Map(ring.keys)

  keys.set(next, random(MASTER_KEY_LENGTH))

  return { current: next, keys }
}

/**
 * The text of a master key file for `ring`: JSON, two-space indented, ending in a newline, versions ascending (a
 * JavaScript object lists integer keys in ascending order whatever order they were added in). It is parsed back
 * before it is returned, so a ring `readMasterKeyRing` would refuse is refused here, before it is written anywhere.
 *
 * ⚠️ The result is key material. Write it with mode 0600 and never log it.
 */
export function serializeMasterKeyRing(ring: MasterKeyRing): string {
  const keys = Object.fromEntries([...ring.keys].map(([version, key]) => [String(version), key.toString('base64')]))
  const text = `${JSON.stringify({ current: ring.current, keys }, null, 2)}\n`

  parseMasterKeyRing(text)

  return text
}
