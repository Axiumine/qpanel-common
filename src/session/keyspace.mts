import { hashSessionToken, sha256Hex } from './digest.mjs'
import { SessionInputError } from './errors.mjs'
import type { SessionSigner, SessionVerifier } from './sessionSignature.mjs'

/**
 * A `REDIS_KEY`: `qpanel_<env>:`, with the trailing colon (the helpers concatenate it as is), and for the integration
 * tests `test:` after it and further `segment:`s of their own. Nothing else: `qpanel_prod:staging:` would put one
 * environment's keys under another's prefix, and the ACL of `qpanel_prod` would then let it read and overwrite them
 * (ADR-015).
 */
const PREFIX_PATTERN = /^qpanel_(?:dev|staging|prod):(?:test:(?:[A-Za-z0-9_-]+:)*)?$/

/** One segment of a key that is not a digest: an account id or a lineage id. No `:`, so no segment can swallow the next. */
const SEGMENT_PATTERN = /^[A-Za-z0-9_-]{1,64}$/

/** Throws `SessionInputError` unless `prefix` is a well-formed `REDIS_KEY`. The message never echoes the value. */
export function assertRedisPrefix(prefix: string): void {
  if (!PREFIX_PATTERN.test(prefix)) {
    throw new SessionInputError(
      'REDIS_KEY must be qpanel_<dev|staging|prod>: with its trailing colon, and only test: segments after it'
    )
  }
}

function segment(value: string): string {
  if (!SEGMENT_PATTERN.test(value)) {
    throw new SessionInputError('An account or lineage id must be 1 to 64 letters, digits, underscores or hyphens')
  }

  return value
}

/**
 * Every Redis key qPanel's services touch, built from one `REDIS_KEY` and from nothing else. The shapes are the contract
 * between the services that write a session (login, refresh) and the ones that read it (resource, logout): a service
 * never builds a key by hand.
 *
 * ⚠️ **Every command that takes one of these keys takes exactly one.** No multi-key command, transaction or script
 * touches two of them, so none of them needs a hash tag and a 3-master cluster never answers `CROSSSLOT`. A key a
 * future multi-key operation touches together with another is written `<prefix>{<group>}:<rest>` (the braces are the
 * hash tag), and it goes here with its sibling.
 *
 * ⚠️ **A token is never part of a key: its digest is.** `session(token)` hashes the prefixed token. The raw-token key
 * shapes (`<prefix>access:<uuid>`) that `@axiumine/koa-utils`' own middleware reads are not produced here; see
 * README §Sessions.
 */
export interface Keyspace {
  /** The `REDIS_KEY` these keys were built from, trailing colon included. */
  readonly prefix: string
  /** Opens the session hashes a service reads, and seals the ones it writes when it holds the private key (S-01): `sessionSignature.mts`. */
  readonly sessions: SessionVerifier
  /** `<prefix><sha256 of the prefixed token>`: a hash holding one session, access or refresh. */
  session(prefixedToken: string): string
  /** `<prefix>used:<sha256>`: the marker a rotation leaves for the refresh token it consumed. */
  tombstone(prefixedRefreshToken: string): string
  /** `<prefix>claim:<sha256>`: the counter that decides which request rotates a refresh token. */
  refreshClaim(prefixedRefreshToken: string): string
  /** `<prefix>family:<familyId>`: the set naming every session key descended from one login. */
  family(familyId: string): string
  /** `<prefix>idx:<adminId>`: the hash naming every live refresh session of one account, field = session digest. */
  sessionIndex(adminId: string): string
  /** The session key an index field names: `<prefix><field>`, verbatim. A field already is a digest. */
  sessionFromIndexField(field: string): string
  /** `<prefix>rl:<bucket>:<sha256 of the identity>`: one fixed-window counter. */
  rateLimit(bucket: string, identity: string): string
  /** `<prefix>setup-token`: the SHA-256 of the first-run setup token (ADR-008). */
  setupToken(): string
  /** `<prefix>email-change:<sha256 of the token>`: a pending email change, `PendingEmailChange` as JSON (ADR-009). */
  emailChange(token: string): string
  /** `<prefix>keygrip`: the wrapped Keygrip key set. The only key that has no TTL. */
  keygrip(): string
  /** `<prefix>keygrip-claim:<version>`: held by the one command that writes that version of the key set. */
  keygripClaim(version: number): string
  /** `<prefix>keygrip-holders`: a hash naming the version each watching process holds (`watchKeygrip`). */
  keygripHolders(): string
  /** `<prefix>pwcheck:<familyId>`: when the password was last typed in a login, field `at` (`passwordCheck.mts`). */
  passwordCheck(familyId: string): string
}

/** What a keyspace names and nothing of the sessions' signature: what a command that touches no session needs (the Keygrip commands). */
export type KeyNames = Omit<Keyspace, 'sessions'>

/** A keyspace whose sessions can also be written: what a service that creates or rotates one holds (`createSession`, `rotateSession`). */
export interface SigningKeyspace extends Keyspace {
  readonly sessions: SessionSigner
}

/**
 * `sessions` is how the service reads (`createSessionVerifier(SESSION_VERIFY_KEY)`) or reads and writes (`deriveSessionSigner(readKek(KEYGRIP_KEK))`) a
 * session. ⚠️ **It is required, not optional**: a keyspace with no key would read sessions nobody can check, and the day that reached
 * production every session would be open to a Redis writer again (S-01). The type of the answer says which half the service holds:
 * only a `SigningKeyspace` creates or rotates a session.
 */
export function createKeyspace(prefix: string): KeyNames
export function createKeyspace(prefix: string, sessions: SessionSigner): SigningKeyspace
export function createKeyspace(prefix: string, sessions: SessionVerifier): Keyspace
export function createKeyspace(prefix: string, sessions?: SessionVerifier): KeyNames | Keyspace {
  assertRedisPrefix(prefix)

  const names: KeyNames = {
    prefix,
    session: (prefixedToken) => `${prefix}${hashSessionToken(prefixedToken)}`,
    tombstone: (prefixedRefreshToken) => `${prefix}used:${hashSessionToken(prefixedRefreshToken)}`,
    refreshClaim: (prefixedRefreshToken) => `${prefix}claim:${hashSessionToken(prefixedRefreshToken)}`,
    family: (familyId) => `${prefix}family:${segment(familyId)}`,
    sessionIndex: (adminId) => `${prefix}idx:${segment(adminId)}`,
    sessionFromIndexField: (field) => `${prefix}${field}`,
    rateLimit: (bucket, identity) => `${prefix}rl:${bucket}:${sha256Hex(identity)}`,
    setupToken: () => `${prefix}setup-token`,
    emailChange: (token) => `${prefix}email-change:${sha256Hex(token)}`,
    keygrip: () => `${prefix}keygrip`,
    keygripClaim: (version) => `${prefix}keygrip-claim:${version}`,
    keygripHolders: () => `${prefix}keygrip-holders`,
    passwordCheck: (familyId) => `${prefix}pwcheck:${segment(familyId)}`
  }

  return sessions === undefined ? names : { ...names, sessions }
}
