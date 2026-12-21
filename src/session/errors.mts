/**
 * What the session helpers refuse with. Every message is fixed: nothing here names a token, a digest, a key or an
 * address, because what is in an error reaches logs, Sentry and GraphQL responses. The services map the classes to HTTP
 * statuses (the table is in the README, §Sessions).
 */

/** A counter went over its ceiling (`assertUnderRateLimit`). Maps to 429. */
export class RateLimitError extends Error {
  constructor() {
    super('Too many requests')
    this.name = 'RateLimitError'
  }
}

/** The code a client matches on to decide that a `refresh` is worth sending again. Never rename it: the SPA branches on it. */
export const REFRESH_RACE_RETRY_CODE = 'REFRESH_RACE_RETRY'

/**
 * A refresh token that is being (or was just) rotated by another request: the loser of an ordinary multi-tab race, not a
 * replay. Nothing was minted and nothing was revoked; the client sends the request again with the cookie the winner set.
 * Maps to 409.
 */
export class RefreshRaceRetryError extends Error {
  readonly code = REFRESH_RACE_RETRY_CODE

  constructor() {
    super('Refresh in progress')
    this.name = 'RefreshRaceRetryError'
  }
}

/**
 * Why a refresh token was refused. The client gets the same answer for all four (498: log in again), so a replayer
 * learns nothing from the response; the reason is for the service's audit log.
 *
 * - `missing`: expired, revoked, or never existed.
 * - `replayed`: a consumed token was presented again after the grace window. The whole lineage was revoked.
 * - `capReached`: the session is older than its absolute cap. The whole lineage was revoked.
 *
 * "Revoked" means the walk of the lineage ran; `RefreshRefusedError.revoked` says whether it removed anything.
 * - `malformed`: a session hash without the fields every session carries.
 */
export type RefreshRefusal = 'missing' | 'replayed' | 'capReached' | 'malformed'

/**
 * A refresh token no session backs. `familyId` and `adminId` are present when the refusal walked a lineage, so the
 * service can write the `audit_event`; neither is a credential (the family id is a random UUID that grants nothing).
 *
 * `revoked` is `true` only when the walk **removed** a session. A consumed token can be replayed any number of times, and
 * only the first replay finds anything left to remove: a service that audits each one would write a row per request into a
 * table that is append-only, so it audits when `revoked` is `true` and answers the rest exactly the same, without a row.
 */
export class RefreshRefusedError extends Error {
  readonly reason: RefreshRefusal
  readonly familyId: string | undefined
  readonly adminId: string | undefined
  readonly revoked: boolean

  constructor(reason: RefreshRefusal, familyId?: string, adminId?: string, revoked = false) {
    super('Refresh token expired or deleted')
    this.name = 'RefreshRefusedError'
    this.reason = reason
    this.familyId = familyId
    this.adminId = adminId
    this.revoked = revoked
  }
}

/** A value the helpers cannot use safely: an account or lineage id that is not a plain segment, or a `REDIS_KEY` of the wrong shape. */
export class SessionInputError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'SessionInputError'
  }
}

/** What went wrong with the Keygrip key set. The codes are what a boot script or a CLI branches on. */
export const KEYGRIP_ERROR_MESSAGES = {
  KEYGRIP_RECORD_MISSING:
    'No Keygrip key set in Redis: REDIS_KEY names a namespace this environment was never seeded into, or the seed has not run.',
  KEYGRIP_RECORD_EXISTS: 'A Keygrip key set already exists: rotate it instead of seeding it again.',
  KEYGRIP_KEK_MISMATCH: 'KEYGRIP_KEK is not base64 of 32 bytes, or is not the key the Keygrip record was wrapped under.',
  KEYGRIP_ROTATE_CAP:
    'The key set is full and no key stopped signing more than the longest session ago: wait until the oldest one ages out.',
  KEYGRIP_RETIRE_CURRENT: 'The key that signs cannot be retired on its own: rotate first, then retire it.',
  KEYGRIP_RETIRE_UNKNOWN: 'No key in the current set has that id: nothing was retired.',
  KEYGRIP_CONFLICT: 'Another command is changing the Keygrip key set: nothing was written. Look at its status, then run again.',
  KEYGRIP_NOTHING_TO_UNDO: 'The key set holds a single key: there is no earlier signer to bring back.'
} as const

export type KeygripErrorCode = keyof typeof KEYGRIP_ERROR_MESSAGES

/** One class for the eight Keygrip refusals; `code` says which, and the message never names key material. */
export class KeygripError extends Error {
  readonly code: KeygripErrorCode

  constructor(code: KeygripErrorCode) {
    super(KEYGRIP_ERROR_MESSAGES[code])
    this.name = 'KeygripError'
    this.code = code
  }
}
