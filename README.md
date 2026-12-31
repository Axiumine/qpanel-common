# qpanel-common

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Axiumine/qpanel-common/badge)](https://scorecard.dev/viewer/?uri=github.com/Axiumine/qpanel-common)
[![OpenSSF Best Practices of qPanel](https://www.bestpractices.dev/projects/17444/badge)](https://www.bestpractices.dev/projects/17444)

qPanel shared library: DB types, encryption, session helpers, connection builders.

`@axiumine/qpanel-common` is a **public** npmjs package, consumed by the four services and the admin SPA of qPanel. It
has two runtime dependencies, `kysely` and `pg`, for `src/db/` alone: the encryption is built on `node:crypto` and `node:fs`, and the
session helpers take their Redis client as an argument. `@types/pg` is a dependency too, because the emitted `db/createDatabase`
declarations import `pg`'s types: a consumer needs no `@types/pg` of its own. Nothing here listens on a port, reads an environment
variable or logs.

> **Status (0.7.0):** the envelope encryption of the `secret` table, the Kysely database types and factory, the role
> catalogues, the connection-string and create-script builders, the Redis-backed session, token and rate-limit helpers, the
> email and password rules of the admin account, and the Sentry options and event scrubber of the services.

## Modules

Each module is its own `exports` entry. There is no root entry: import the module you need.

| Import | What |
|---|---|
| `@axiumine/qpanel-common/audit/writeAuditEvent` | `writeAuditEvent(db, event)`: one row of `audit_event`; `AuditEvent<TAction>` takes the service's own list of actions |
| `@axiumine/qpanel-common/http/client` | `describeClient(ip, userAgent)` and `normalizeIp`: the caller as the audit trail and the rate limits want it; `USER_AGENT_MAX_LENGTH` |
| `@axiumine/qpanel-common/catalogues/italian` | `isValidPartitaIva`, `isValidCodiceFiscale`, `isValidSdiCode`: shape, check digit and check character; browser-safe |
| `@axiumine/qpanel-common/catalogues/service` | `isServiceUrl`, `isServiceVersion`, `isRepositoryUrl` and `SERVICE_URL_MAX_LENGTH`, `SERVICE_VERSION_MAX_LENGTH`: what a service record may say about its software; browser-safe |
| `@axiumine/qpanel-common/auth/credentials` | `normalizeEmail`, `checkPassword` and the numbers of the password policy, the one copy the services and the SPA share; browser-safe |
| `@axiumine/qpanel-common/config/infisical` | `loadInfisicalSecrets`: a program's secrets from a self-hosted Infisical, read when it starts |
| `@axiumine/qpanel-common/catalogues/roles` | role catalogues per engine, `checkRoles` (free entries allowed, `unknown` is a warning); browser-safe |
| `@axiumine/qpanel-common/catalogues/ssh` | the SSH login methods, user names and knock ports, their caps and checks (ADR-039); browser-safe |
| `@axiumine/qpanel-common/connection/ssh` | `buildSshOutputs`: knock commands, `ssh` per way to log in and per other address, the `~/.ssh/config` block; `knownHostsLines`; no secret; browser-safe |
| `@axiumine/qpanel-common/connection/defaults` | `defaultNodePort`, `defaultServerAddress`: what a database node with no address listens on; browser-safe |
| `@axiumine/qpanel-common/connection/outputs` | `buildConnectionOutputs`: connection strings, CLI commands, env blocks, driver snippets and create scripts for every engine; browser-safe |
| `@axiumine/qpanel-common/connection/types` | the input types, the output type, `ConnectionInputError` and `MASK`; browser-safe |
| `@axiumine/qpanel-common/db/schema` | the `Database` type (one table type per migrated table), the enums as constants and types, `SERVER_RENEWAL_MONTHS`, `CURRENCIES`, the schema name, `ADMIN_ID` (`'1'`, the singleton admin's id as text) |
| `@axiumine/qpanel-common/db/createDatabase` | `createDatabase`, `createPool`, `createDatabaseFromDialect`, `DatabaseConfigError` |
| `@axiumine/qpanel-common/db/emailChange` | the pending change of the admin's email (ADR-009): [Email change](#email-change) |
| `@axiumine/qpanel-common/encryption/masterKeyRing` | read, validate, extend and serialize the master key file |
| `@axiumine/qpanel-common/encryption/secretCipher` | encrypt, decrypt and re-wrap one stored secret |
| `@axiumine/qpanel-common/observability/sentry` | `buildSentryOptions` (the options of `Sentry.init`), `withholdText` (no error text leaves the process), `withoutSessionIntegrations` and `scrubSentryEvent`: error reporting with the secrets taken out |
| `@axiumine/qpanel-common/session/keyspace` | `createKeyspace(REDIS_KEY, sessions)`: every Redis key the services touch, and the signer or verifier of the session hashes; `assertRedisPrefix` |
| `@axiumine/qpanel-common/session/passwordCheck` | `stampPasswordCheck` and `hasRecentPasswordCheck`: whether the password was typed in the last ten minutes (a `revealSecret` asks for it; Phase 21) |
| `@axiumine/qpanel-common/session/sessionSignature` | `createSessionSigner(signingKey)` (writes and reads sessions: from `SESSION_SIGNING_KEY`), `createSessionVerifier(verifyKey)` (only reads: from the public `SESSION_VERIFY_KEY`), `sessionVerifyKeyOf(signingKey)` |
| `@axiumine/qpanel-common/session/lifecycle` | `createSession` (login), `resolveRefreshSession` and `rotateSession` (refresh), the token prefixes |
| `@axiumine/qpanel-common/session/sessionData` | `readAccessSession` (what the resource and logout services read), the index helpers, the `SessionStore` type |
| `@axiumine/qpanel-common/session/revoke` | `logoutSession`, `logoutAccessSession`, `revokeAllSessions`, `revokeOtherSessions`, `revokeSessionFamily` |
| `@axiumine/qpanel-common/session/rateLimit` | `RATE_LIMITS`, `assertUnderRateLimit` (counts, then refuses), `assertBelowRateLimit` and `recordRateLimitHit` (the pair that counts only what failed), `clearRateLimit`, `pairIdentity` and `networkIdentity` |
| `@axiumine/qpanel-common/session/oneShotTokens` | the first-run setup token (ADR-008) and `generateOneShotToken` |
| `@axiumine/qpanel-common/session/keygrip` | the Keygrip cookie-signing keys, wrapped under `KEYGRIP_KEK`: read, seed, rotate, retire, undo, rewrap, watch and list who holds which; `keygripSigningOrder` and `createKeygripRing`; `KEYGRIP_ALGORITHM` |
| `@axiumine/qpanel-common/session/lifetime`, `.../digest`, `.../errors` | the lifetimes, SHA-256 helpers and the error classes |

## Database

```ts
import { createDatabase } from '@axiumine/qpanel-common/db/createDatabase'

const db = createDatabase({ connectionString: process.env.DATABASE_URL, max: 10, applicationName: 'qpanel-admin-resource' })
// -> Kysely<Database>, over a pg Pool, with WithSchemaPlugin('qpanel') and CamelCasePlugin.

const nodes = await db.selectFrom('dbInstanceNode').select(['idDbInstance', 'host', 'port']).where('position', '=', 0).execute()
// select "id_db_instance", "host", "port" from "qpanel"."db_instance_node" where "position" = $1

await db.destroy() // ends the pool
```

- The keys of `Database` are the camelCase of the tables (`dbInstanceNode`), and so are the columns (`idDbInstance`). Where this
  file and a migration disagree, the migration wins.
- `secret.valueChangedAt` is when the **value** last changed (`timestamptz NOT NULL DEFAULT now()`), and it is not `updatedAt`: a trigger
  bumps `updatedAt` on every update, and the master-key re-wrap updates every row. A service writes `valueChangedAt` when it creates or
  replaces a password, and never on a re-wrap; "secrets older than 12 months" reads this column.
- `timestamptz` is a `Date`, `bytea` a `Buffer`, a `bigint` identity (`auditEvent.id`) a `string`, `jsonb` an object when read and
  JSON text (`JSON.stringify`) when written. ⚠️ A `date` (`domain.expiresOn`) is the string `YYYY-MM-DD`: `createPool` stops `pg`
  from parsing it into a `Date` at local midnight, which moves the day under every time zone but the server's.
- `CamelCasePlugin` renames the columns of a row, never the keys inside a `jsonb` value (`maintainNestedObjectKeys`).
- A `sql` template is sent as written: the schema plugin qualifies the tables the query builder names, not raw SQL.
- `createDatabase` and `createPool` throw `DatabaseConfigError` (a fixed message, never the connection string) for a URL that is not
  `postgres://` or `postgresql://` and for a `max` that is not a positive integer. They open no connection until the first query.
- `onPoolError` receives the error of an idle client the pool dropped. Without it that error is ignored, because `pg` would
  otherwise raise an unhandled `error` event and end the process; the pool already replaces the client.
- Services connect as `qpanel_<env>_app` (`DATABASE_URL`), never as the migrator.
- A unit test that must not reach a database builds `createDatabaseFromDialect(dialect)` over Kysely's `DummyDriver` and
  asserts `query.compile().sql`.

## Email change

A pending change of the admin's email is a row of the `email_change` table (`qpanel-db-setup` 0.13.0), not a Redis record:
whoever can write to Redis has no part in it. The service that asks for the change writes it, the one that confirms it reads and
deletes it.

```ts
import { deleteEmailChangeToken, issueEmailChangeToken, readEmailChangeToken } from '@axiumine/qpanel-common/db/emailChange'

const token = await issueEmailChangeToken(db, { newEmail, oldEmail, passwordChangedAt, adminUpdatedAt }) // for the mailed link

const changed = await db.transaction().execute(async (trx) => {
  const pending = await readEmailChangeToken(trx, token) // null: unknown, used, replaced or expired
  // lock the admin row, compare it with `pending`, write the new address
})

await deleteEmailChangeToken(db, token) // once nothing is left to redo
```

- **The row holds the SHA-256 of the token**, never the token, for 24 hours of the database's clock.
- **There is one pending change at most**: a new request replaces the older one, whose link stops working.
- **It is bound to the admin it was asked against.** `oldEmail`, `passwordChangedAt` and `adminUpdatedAt` are the row's `email`,
  `password_changed_at` and `updated_at` of the moment of the request. ⚠️ **The confirming service refuses the change unless the
  row, read under its lock, holds `passwordChangedAt`, and either `oldEmail` and `adminUpdatedAt`, or already `newEmail`** (compare
  the times by `getTime()`): that is what ends a pending link when the password or the address changes meanwhile, and
  `adminUpdatedAt` is what keeps a link for A to X dead after the address went A, B, A. The `newEmail` case is the second opening of
  a link whose change committed and whose sessions did not all end.
- **Reading does not consume the token.** `readEmailChangeToken` locks the row until the transaction ends. ⚠️ **Lock the pending
  change first, then the `admin` row**: a transaction that holds a lock on `admin` must not then lock, write or delete
  `email_change`.

## Sessions

Opaque tokens in Redis, not JWT. One tier (`admin`), one singleton account: no role, no tier in any key. Every helper takes the
Redis client as its first argument (a structural type: the `@axiumine/koa-utils` cluster client, `createCluster` of `redis` 6,
fits as is, which the integration tests prove) and a `Keyspace` built from `REDIS_KEY`.

```ts
import { createKeyspace } from '@axiumine/qpanel-common/session/keyspace'
import { createSession, resolveRefreshSession, rotateSession } from '@axiumine/qpanel-common/session/lifecycle'
import { createSessionSigner, createSessionVerifier } from '@axiumine/qpanel-common/session/sessionSignature'

// 'qpanel_dev:': throws on anything else, a wrong environment included. The second argument signs or reads every session (S-01, ADR-053):
// a service that creates or rotates a session (public, refresh) is given the signing key; one that only reads (resource, logout) is given
// the public key, which cannot write.
const keys = createKeyspace(process.env.REDIS_KEY, createSessionSigner(process.env.SESSION_SIGNING_KEY))
const readerKeys = createKeyspace(process.env.REDIS_KEY, createSessionVerifier(process.env.SESSION_VERIFY_KEY))

// login: before bcrypt, assertUnderRateLimit(…, RATE_LIMITS.loginIp, networkIdentity(ip)) and assertBelowRateLimit(…, loginFailure,
// pairIdentity(email, networkIdentity(ip))) and (…, loginGlobal, email); after a wrong password, recordRateLimitHit on the last two
// adminId is ADMIN_ID ('1') from db/schema: there is one admin, and admin.id is CHECK (id = 1)
const { accessToken, refreshToken } = await createSession(redis, keys, { adminId, claims: { email }, rememberMe })
// the refresh service: `verifySignedRefreshToken` (koa-utils) returns 'refresh:<uuid>'
const session = await resolveRefreshSession(redis, keys, { refreshToken: 'refresh:<uuid>', readClaims })
const next = await rotateSession(redis, keys, { session, presentedAccessToken })
// the resource service
const user = await readAccessSession(redis, keys, 'access:<uuid>') // { adminId, familyId?, ...claims } or undefined
// a password change made from a live session: the caller's access hash names its family, and every other login ends
const { familyId } = (await readAccessSession(redis, keys, 'access:<uuid>'))! // familyId is absent in a hash minted by 0.1.0
const ended = await revokeOtherSessions(redis, keys, adminId, familyId) // how many it ended; the caller's login is untouched
// the logout service, with the bearer token and no refresh cookie: ends the whole login, not only the access key
const found = await logoutAccessSession(redis, keys, 'access:<uuid>') // false when the token named no session
// every service that signs or verifies the refresh cookie: one algorithm, from here
const grip = new Keygrip(keyMaterials, KEYGRIP_ALGORITHM) // 'sha512'
```

### What it does

- **A session is signed (S-01, ADR-053).** Both hashes (access and refresh) carry a field `sig`: an Ed25519 signature over the Redis key and
  every other field. The private key, `SESSION_SIGNING_KEY` (base64 of 32 random bytes: `openssl rand -base64 32`), is held by the two services that write a
  session (public, refresh) and by no other, and is independent of `KEYGRIP_KEK`; the two that only read one (resource, logout) hold the public key,
  `SESSION_VERIFY_KEY` (`sessionVerifyKeyOf`), and cannot write. Redis never sees either. Every read goes through
  `readSessionHash`, and a hash with no signature, a wrong one, a changed, added or missing field, or one copied to another key is **no
  session**: `readAccessSession` answers `undefined`, `resolveRefreshSession` throws `missing`, `logoutAccessSession` ends nothing. Whoever has
  the Redis password can still delete a session (an outage, nothing else) but cannot write one. A session minted before 0.15.0 has no
  signature and ends at the deploy; so does every session when `SESSION_SIGNING_KEY` changes (and then the readers need the new `SESSION_VERIFY_KEY`).
- **Keys are digests, never tokens.** A session lives at `<REDIS_KEY><sha256 of 'access:<uuid>'>` (the digest of the **prefixed**
  token), so a dump of Redis lists no credential. Rate-limit identities (addresses, emails) and email-change tokens are digested too.
- **Lifetime.** Access token: a random 30 to 90 minutes. Refresh session: an absolute cap of 1 day, or 30 days with `rememberMe`
  (only the boolean `true`), measured from the **original login** and carried through every rotation: refreshing never extends it.
  Every key has a TTL derived from the cap, except the wrapped Keygrip record.
- **Rotation is one-shot.** `resolveRefreshSession` meters the attempt (20 a minute per token), claims the rotation with an `INCR`
  (two simultaneous refreshes of one token: one wins, the other gets `RefreshRaceRetryError`, code `REFRESH_RACE_RETRY`, and
  retries with the cookie the winner set), and refuses a token past its cap by revoking its whole lineage. `rotateSession`
  mints the new pair, leaves a **tombstone** for the consumed refresh token and deletes the old pair. A request that is refused
  or fails before the old token is consumed (the `refreshFamily` limit, a failed `readClaims`, a store error) **gives its claim
  back**, so the next attempt gets the real answer and not a race. Once the old token is consumed nothing throws: the caller
  gets the new pair, and a failure to remove the consumed token's index field is dropped (the field has its own TTL).
- **A session ended while it is being rotated gets no successor.** The deletion of the old refresh key is the consumption, and
  when it answers 0 (sign out everywhere, a password or email change, a logout or a family revocation ran after
  `resolveRefreshSession`) the new pair is deleted and `rotateSession` throws `RefreshRefusedError('missing')`. A **login** in
  flight is not covered here: the service that checks the password rechecks it after `createSession` and ends the session with
  `logoutSession` when it changed.
- **Reuse detection, 10 s grace.** A consumed token presented again within `GRACE_SECONDS` (10) is a lost multi-tab race
  (`RefreshRaceRetryError`, nothing revoked). After that it is theft: the whole lineage (`familyId`) is revoked and the caller gets
  `RefreshRefusedError('replayed', familyId, adminId, revoked)`, the same answer as an expired token, with the ids for the audit log.
  `revoked` is `true` only when the walk removed a session: a replay of the same token again finds nothing, so a service audits
  the refusals whose `revoked` is `true` and writes no row for the others.
- **Revocation.** `logoutSession` ends the login a refresh token belongs to (both halves of the session it names, its index
  field, and every key of its family), `revokeAllSessions(adminId)` ends every session of the account through its index,
  `revokeSessionFamily(familyId)` ends one lineage. An email change, or a password reset from outside any session, is
  `revokeAllSessions`. A token that was **already rotated** still ends its lineage: `logoutSession` reads the family from the
  refresh hash or, when that is gone, from the tombstone, and answers `false` only for a token that has neither. The walks of
  a family and of the index read it again after their deletions (at most `REVOKE_INDEX_REREAD_ATTEMPTS` rounds) to catch what
  a rotation or a login filed meanwhile.
- **Every session but the caller's.** `revokeOtherSessions(store, keys, adminId, keepFamilyId)` is `revokeAllSessions` with one
  login spared, for "change my password, end my other sessions" made from a live session: the caller's `readAccessSession` answer
  carries the `familyId` to keep. Per index field it reads the refresh hash's `familyId` with one single-key `hGet`; a field of the
  kept family is skipped (neither revoked nor removed from the index), every other one is revoked exactly as `revokeAllSessions`
  does (access half first, bounded re-read for logins that landed meanwhile). It answers how many it ended, the kept ones not
  counted. ⚠️ Neither routine ever deletes **the index key**: each revoked field is removed one by one, after its session, so a
  login indexed meanwhile stays listed (Redis drops the hash with its last field) and the index names exactly the live
  sessions. A kept session that rotates meanwhile files its successor under the same family, which the next round spares too.
  It **fails closed**: a field whose refresh hash is gone or has no `familyId` is revoked, and so is every session when
  `keepFamilyId` matches none. A caller whose access hash was minted by 0.1.0 has no `familyId` to pass: it uses
  `revokeAllSessions`.
- **Logout without the refresh cookie.** The access hash carries `familyId` (written by `createSession` and every rotation; a claim
  of that name never wins), so `logoutAccessSession(store, keys, 'access:<uuid>')` can end the whole login from the bearer token
  alone: one `hGetAll` of the access hash, then `revokeSessionFamily` (one single-key `del` per member, the set read again, the family key last), then
  a `del` of the access key (a no-op when the walk took it). It answers `false` when the token names no session (no `adminId`: the
  access key is still deleted), `true` otherwise. An access hash minted by 0.1.0 has no `familyId`: it ends only itself, and
  expires within 90 minutes. The account index is left alone: its field carries its own TTL and `revokeAllSessions` tolerates a
  stale one. Without the cookie `logoutSession` could end the access half only; this is the call for that case.
- **Rate limits** (`RATE_LIMITS`, fixed window): `loginIp` 20 attempts per 15 min per client network, `loginFailure` 10 **failed**
  logins per hour per email and client network together, `loginGlobal` 300 failed logins per hour per email, `refreshToken` 20 per minute,
  `refreshFamily` 20 pairs per hour, `revealSecret` 30 per minute per admin, `setup` 10 per hour, `setupStatus` 60 per minute per client network, `emailChange` 5 per hour, `passwordChange` 10 per admin per hour (counted before the password is looked at), `emailConfirm` 20 per client address per hour, `sshKnock` 10 port knocks per minute, `geoSearch` 1 OpenStreetMap place search per second.
  `loginEmail` (50 a hour for everyone together, which one host could spend to lock the admin out) is deprecated and goes at the next release.
  `assertUnderRateLimit` counts and throws `RateLimitError`. A limit that counts **failures** is read before the work
  (`assertBelowRateLimit`, one `GET`, nothing counted) and written after it failed (`recordRateLimitHit`), and a success may
  `clearRateLimit` its own counter. `networkIdentity(address)` is what a client is counted by: an IPv4 address, or the /64 prefix of an
  IPv6 one (a host is given a whole /64, so one counter per full address would be no limit), and the IPv4 address inside an IPv4-mapped one.
  `pairIdentity(a, b)` joins two values into one identity. The policy is parent ADR-049.
- **The setup token.** `issueSetupToken` mints it, the service prints it once, and Redis holds its SHA-256 for a week.
  `checkSetupToken` does not consume it: the caller deletes it after its database write commits. A pending email change is not in
  Redis: [Email change](#email-change).
- **Keygrip keys** (`session/keygrip`): the array of cookie-signing keys lives wrapped (AES-256-GCM, the version as AAD) under the
  `KEYGRIP_KEK` of each service. `KEYGRIP_ALGORITHM` (`'sha512'`) is the algorithm every service signs and verifies the cookie with
  (`new Keygrip(keys, KEYGRIP_ALGORITHM)`): a name, so this package does not depend on `keygrip`. `readKek(value)`, `readKeygrip`,
  `seedKeygrip`, `rotateKeygrip`, `retireKeygrip`, `undoKeygrip`, `rewrapKeygrip`;
  `assertRedisNamespace` refuses to boot a service whose `REDIS_KEY` names a namespace nobody seeded.

#### Changing the key set

`seedKeygrip`, `rotateKeygrip`, `retireKeygrip`, `undoKeygrip` and `rewrapKeygrip` are each a compare-and-set on `version`: the
version to be written is claimed with `SET NX` on a key of its own (60 s), the record is read again under the claim, then written
in one `HSET`. A command that lost answers `KeygripError('KEYGRIP_CONFLICT')` and writes nothing. `writeKeygrip` has no guard.

- `undoKeygrip`: the signer before the last rotation signs again, and the newer key stays behind it, verifying. Calling it again
  swaps back. A retired key does not come back.
- `rewrapKeygrip(store, keys, kek, newKek)`: the same keys under a new `KEYGRIP_KEK`. Restart every service with the new one.

#### Reloading in a running service

```ts
import { createKeygripRing, KEYGRIP_ALGORITHM, KEYGRIP_POLL_MS, watchKeygrip } from '@axiumine/qpanel-common/session/keygrip'

const ring = createKeygripRing(bootRecord.keys)
app.keys = new Keygrip(ring.materials, KEYGRIP_ALGORITHM)

const watcher = watchKeygrip({
  client: redis, keys, kek, service: 'public', intervalMs: KEYGRIP_POLL_MS, version: bootRecord.version,
  onChange: ({ keys: set }) => ring.use(set),
  onError: report
})
// at shutdown
await watcher.stop()
ring.stop()
```

Services poll at different moments, so a signer hands `Keygrip` the order `keygripSigningOrder` answers: a new key verifies for
`KEYGRIP_SIGN_DELAY_MS` (60 s) before anything is signed with it, while a key `undoKeygrip` brought back signs at once. `createKeygripRing` keeps one array in that order, changes it
in place (which a live `Keygrip` sees) and applies the order again when the delay ends. A failed poll keeps the last good keys. The first read is handed over whatever `version` says, and so is a record lost and
seeded again, which has the version it had and other keys. `stop()` waits at most two seconds for Redis. `listKeygripHolders(store, keys)` names the version each watching
process holds; a process that stops speaking is dropped after three polls, and never sooner than a minute.

### Cluster safety

Every command takes **one key**: no multi-key command, transaction or script, so no hash tag is needed and `CROSSSLOT` cannot
happen. The index is one hash per account with a TTL per field (`HEXPIRE`, Redis 7.4 or later; 8.10.3 here). A key that must ever
move together with another is written `<REDIS_KEY>{<group>}:<rest>` and goes in `session/keyspace`.

### Redis key shapes

`<P>` is `REDIS_KEY` (`qpanel_<env>:`, with the trailing colon). `<d(x)>` is the lower-case hex SHA-256 of `x`.

| Key | Type | Holds | TTL |
|---|---|---|---|
| `<P><d('access:<uuid>')>` | hash | the claims the service passed (`email` today), `adminId` and `familyId` (the login it descends from; absent in a hash minted by 0.1.0) | min(30 to 90 min, what is left of the cap) |
| `<P><d('refresh:<uuid>')>` | hash | `adminId`, `familyId`, `originalLogin` (epoch ms), `sessionCapDays` (`1` or `30`), `accessKey` (the full key of the access hash) | what is left of the cap |
| `<P>used:<d('refresh:<uuid>')>` | hash | `familyId`, `consumedAt` (epoch ms), `adminId`: the tombstone of a rotated token | what is left of the cap |
| `<P>claim:<d('refresh:<uuid>')>` | string | the counter that decides who rotates a token | 10 s |
| `<P>family:<familyId>` | set | the full keys of every session of one login | what is left of the cap |
| `<P>idx:<adminId>` | hash | field `<d('refresh:<uuid>')>` = `originalLogin`, one per live refresh session; **each field has its own TTL** (the cap left) | 30 days, reissued |
| `<P>rl:<bucket>:<d(identity)>` | string | a rate-limit counter | the bucket's window |
| `<P>setup-token` | string | the SHA-256 of the first-run setup token | 7 days |
| `<P>keygrip` | hash | `version`, `wrapped` (base64 of `iv ‖ tag ‖ ciphertext`), `fp` (12 hex of the SHA-256 of the key ids), `issued` (the highest key number) | **none** |
| `<P>keygrip-claim:<version>` | string | held by the command that writes that version | 60 s |
| `<P>keygrip-holders` | hash | field `["<service>","<instance>"]` = JSON: the version it holds, when it said so and until when that stands | 60 s or three polls |

Integration tests add `test:<run id>:` after `<P>` (`qpanel_dev:test:<run id>:`), and the helpers refuse any other shape.

### `@axiumine/koa-utils` and qPanel

koa-utils (^9.3) keeps its sessions at **raw-token keys** (`<REDIS_KEY>access:<uuid>`, `<REDIS_KEY>refresh:<uuid>`) and its
middleware reads a hash field named **`id`**, which it turns into a Mongoose `ObjectId`. qPanel's keys are digests and its account id is
a PostgreSQL id, so the three middleware factories cannot read what this package writes.

| koa-utils | qPanel |
|---|---|
| `verifySignedRefreshToken(ctx, keys)` (cookies `refresh_token` + `refresh_token.sig`, Keygrip `keys.index('refresh_token=<uuid>', sig)`, answers `refresh:<uuid>`) | **use as is**; pass the answer to `resolveRefreshSession` |
| `setLoginCookies(ctx, refreshToken)`, `refreshTokenOptions` (httpOnly, `SameSite=Strict`, `secure` rewritten by nginx), `REFRESH_TOKEN_EXPIRY` (the cookie lives 90 days; the cap is enforced server side) | **use as is** |
| the `throw*` helpers (`throwRefreshTokenExpiredOrDeleted`, `throwAccessTokenExpiredOrDeleted`, `throwTooManyRequestsError`, `throwAlreadyDone`, the precondition and token errors) | **use as is**: map `RateLimitError` to `throwTooManyRequestsError`, `RefreshRefusedError` to `throwRefreshTokenExpiredOrDeleted`, `RefreshRaceRetryError` to a conflict with its `code` |
| `redisClient` (`dataSources/Redis`: a cluster client from `REDIS_IS_CLUSTER`, `REDIS_DB1..3_HOST/PORT`, `REDIS_USERNAME`, `REDIS_PASSWORD`), `isValidUuidV4`, the SocketLabs mailer | **use as is** |
| `authenticatedResourceHandler`: `hGetAll('<REDIS_KEY>access:<uuid>')`, needs `id`, blocks on `disabled` / `deleted`, sets `ctx.state.user = { ...hash, id: ObjectId }` | **replace** with a handler over `readAccessSession` (key `<P><d('access:<uuid>')>`, field `adminId`) |
| `authenticatedAuthorizationHandler`: `hGetAll('<REDIS_KEY>refresh:<uuid>')`, same `id` and `ObjectId`, sets `ctx.state.user.refreshToken` | **replace**: `verifySignedRefreshToken` then `resolveRefreshSession` |
| `authenticatedLogoutHandler`: `hGet('<REDIS_KEY>refresh:<uuid>', 'id')` and, optionally, the same for the access token | **replace**: `verifySignedRefreshToken`, then `logoutSession`; with no usable cookie, `logoutAccessSession` on the bearer token |
| the `login*`, `refresh`, `logout`, `signUp`, `updatePassword`, `resetPwd` and `emailChangeHashVerify` mutations, `UserBase` and the other Mongoose models, the `access/*` flows, `registerNewUser`, `userExist`, the Mongo log models | **replace**: they read Mongo and write raw-token sessions. The qPanel mutations call this package and `qpanel-common/db` |
| `generateAccessToken`, `generateRefreshToken` (a `randomUUID()` each) | use `createSession` / `rotateSession`, which mint both |
| `accessTokenExpiry()` (`Math.random`, banned here) | `accessTokenTtlSeconds()` (`crypto.randomInt`) |
| `isSessionBlocked` (`disabled` / `deleted` fields) | not needed: there is one admin and no block flag |

The `x-introspectioncode` bypass of the koa-utils middleware is not carried over.

## Credentials

```ts
import { checkPassword, normalizeEmail } from '@axiumine/qpanel-common/auth/credentials'

const email = normalizeEmail(raw) // 'owner@example.com', or null: not an address, or longer than EMAIL_MAX_LENGTH (254)
const refusal = checkPassword(password, email) // a sentence for the person choosing it, or null when the password passes
```

The rules of the one admin account, in one place: the services that write the email and the password check them with this module,
and the SPA's forms check the same text before they ask. ⚠️ Byte for byte what the services used locally before 0.3.0: a change to a
rule or a sentence here is a change of behaviour for every consumer.

- `normalizeEmail(raw)`: trimmed, lower-case, no whitespace, one `@`, a dot in the domain, at most `EMAIL_MAX_LENGTH` (254) characters
  after the trim. It is also the identity of the login rate limits and of the database lookup.
- `checkPassword(password, email)` answers the **first** rule broken, in this order: at least `PASSWORD_MIN_LENGTH` (12) characters
  (code points, so an emoji is one); at most `PASSWORD_MAX_BYTES` (72) bytes of UTF-8, because bcrypt reads no further (a lone
  surrogate is the three bytes of U+FFFD, as for `Buffer.byteLength`); at least `PASSWORD_MIN_CLASSES` (3) of lower-case letters,
  upper-case letters, digits and anything else; not containing the name part of `email` (the part before the `@`, when it has four
  characters or more), whatever the case. `email` is the normalized address.
- Browser-safe (ADR-010): no `node:` import, no Node global. The byte length is read with `TextEncoder`.

## Error reporting (Sentry)

The one Sentry configuration of the four services. A service owns the SDK (`@sentry/node`) and reads its own environment; this
module imports nothing from it and reads no variable.

```ts
import * as Sentry from '@sentry/node'
import { buildSentryOptions } from '@axiumine/qpanel-common/observability/sentry'

// instrument.mts, loaded with `node --import`, before any module the SDK wraps.
const options = buildSentryOptions(
  { dsn: process.env['DSN'], environment: process.env['NODE_ENV'] },
  Sentry.httpIntegration
)

if (options !== undefined) Sentry.init(options)
```

- `buildSentryOptions(config, httpIntegration)` answers `undefined` while `dsn` is empty or absent: nothing is initialised.
  Otherwise: every `dataCollection` category off (the GraphQL document and the source context lines included), logs and metrics
  off (they do not pass through `beforeSend`), no incoming request body, no `sendDefaultPii`, no TLS option (a collector behind a
  private CA: `NODE_EXTRA_CA_CERTS`), `environment` `unknown` when none is given.
- `withholdText(event)` runs first on every error event: the message of each exception becomes `[Filtered]` and the message, log entry,
  extra data, breadcrumbs, request and user go (parent ADR-028). The class and the stack frames stay.
- `httpIntegration` is told `trackIncomingRequestsAsSessions: false`. The process's own session is a default integration of the
  SDK: take it out with `integrations: (defaults) => [...withoutSessionIntegrations(defaults), ...options.integrations]`.
- `scrubSentryEvent(event)` is wired as `beforeSend` and `beforeSendTransaction`. It answers a **copy**, never changing its
  argument, or `null`, which makes the SDK drop the event, if anything throws while it reads it.
- **Keys removed, at any depth**, compared lower-case and without `-` and `_`: whole names (`request`, `user`, `headers`,
  `body`, `query`, `variables`, `arguments`, `vars`, `key`, `keys`, `kek`, `dek`, `dsn`, the client address under its field,
  header and attribute names, the query, fragment and GraphQL span attributes), the `http.request.header.`,
  `http.response.header.` and `graphql.variables.` prefixes, and any name containing `password`, `passwd`, `passphrase`,
  `secret`, `plaintext`, `token`, `cookie`, `authorization`, `credential`, `apikey`, `socketlabs`, `masterkey`, `keygrip`,
  `datakey`, `wrappeddek`, `ciphertext`, `databaseurl`, `migratorurl`, `redisurl`, `connectionstring`, `connectionurl`,
  `connectionuri`, `useragent`, `forwardedfor` or `querystring`. So `hasSecret` and `secretId` go too.
- **Every string** loses the credentials of URLs (database and Redis URLs, `neo4j` and `bolt` included, up to the last `@`, so a
  password that is not percent-encoded goes whole), the query strings and fragments of URLs and paths, `access:` / `refresh:` tokens, bearer headers
  the values of `token=`, `password=`, `secret=` and `api_key=` pairs, and the value after `api-key:` or `apiKey:`. `url`, `url.full`, `http.url`, `http.target` and `referer`
  attributes are cut at the first `?` or `#`.
- **Console breadcrumbs** keep their category, level and time and lose their message and data.
- A cycle or an object referenced twice becomes `[Repeated]`; binary data, functions and objects deeper than 32 levels become
  `[Filtered]`. `sdkProcessingMetadata` is passed through unread, since the SDK deletes it before it sends, except its
  `dynamicSamplingContext`, which goes out in the envelope header and is scrubbed.
- ⚠️ **A credential with no name and no shape is not recognised**: a bare one-shot token or password written into the text of an
  error message goes out. Errors carry fixed messages; keep it so.

## Secrets from Infisical

The services and `qpanel-db-setup` can take their secrets from a self-hosted Infisical (parent ADR-040). The module reads no
variable of its own accord and logs nothing: the caller hands it the environment and `fetch`.

```ts
import { describeInfisicalLoad, loadInfisicalSecrets } from '@axiumine/qpanel-common/config/infisical'

const load = await loadInfisicalSecrets(process.env, {
  names: ['DATABASE_URL', 'REDIS_PASSWORD'],
  secretPaths: ['/shared', '/my-service'],
  fetch
})

if (load !== undefined) console.info(describeInfisicalLoad(load))
```

| Variable | What |
|---|---|
| `INFISICAL_URL` | the instance, `https` only; anything after the host is ignored |
| `INFISICAL_CLIENT_ID`, `INFISICAL_CLIENT_SECRET` | a machine identity with Universal Auth |
| `INFISICAL_PROJECT_ID` | the project's id |
| `INFISICAL_ENVIRONMENT` | the environment's slug: `dev`, `staging` or `prod` |
| `INFISICAL_SECRET_PATHS` | optional: the folders to read, comma-separated, instead of the caller's `secretPaths` |

- **All of the first five, or none.** With none the answer is `undefined`, nothing is asked and nothing changes. With some,
  `InfisicalError` names the missing ones.
- Only `names` are put in the environment, and **what is already set and not empty wins** (`kept` lists those names).
- Folders are read in order and a later one wins. A folder's imports are weaker than its own secrets, a later import beats an
  earlier one, references are expanded, and an empty value never shadows anything.
- **It fails closed**: no answer, a refusal, an unreadable answer or a hidden value of a wanted variable throws `InfisicalError`.
  Nothing is retried and nothing is cached. Each request has `timeoutMs` (10 s), and no redirect is followed.
- An `InfisicalError` message names settings, variables, statuses and Node's error codes, never a value, and chains no cause.
- A certificate of a private CA, or a self-signed one, is trusted from outside: `NODE_EXTRA_CA_CERTS=/path/to/ca.pem`, set
  **before Node starts** (an env file the program loads itself is too late).

## Role catalogues

```ts
import { checkRoles } from '@axiumine/qpanel-common/catalogues/roles'

checkRoles('mongodb', ['readWrite@shop', 'myCustomRole']) // { known: ['readWrite@shop'], unknown: ['myCustomRole'] }
```

- A catalogue is advice: a free entry is allowed, and the form shows a warning for each `unknown`. Entries match as written, case
  included.
- MongoDB entries are `role` or `role@db`; the role part is checked against the catalogue, the database part only for shape
  (`parseMongoRole`: no second `@`, none of `/ \ . " $ * < > : | ?`, no space). PostgreSQL entries are attributes (`LOGIN`) or
  predefined roles (`pg_monitor`), MySQL entries are privileges (`ALL PRIVILEGES`). Redis is one ACL rule string: anything that is
  a single non-blank line is `known` (`isRedisAclRule`). Neo4j entries are its built-in roles (`reader`, `PUBLIC`), Qdrant
  entries the access of an API key (`read_only`, `read_write`, `manage`).
- The module, like the connection builders, runs in the browser (ADR-010): no `node:` import and no Node global, enforced by ESLint
  and `test/browserSafe.test.mts`.

## Connection strings and create scripts

```ts
import { buildConnectionOutputs } from '@axiumine/qpanel-common/connection/outputs'

// Before the reveal: every output that holds the password carries the fixed mask `********` in its place.
const masked = buildConnectionOutputs({ instance, nodes, database, user, password: null })
// After `revealSecret`: the same ids, with the password in each place it goes.
const revealed = buildConnectionOutputs({ instance, nodes, database, user, password })
```

The input is a plain description (`ConnectionInput`): the instance (`engine`, `topology`, `replicaSetName`, `tls`, `srvHost`,
`params`), its `nodes` (`host`, `port`, `position`, optionally `nodeRole`), an optional `nodeChoice`, the `database` (`null` for a management account), the `user` (`username`,
`hostPattern`, `roles`, `authDatabase`) and `password`. The output is a list of `{ id, kind, language, label, text, secret }`. The
ids are stable and the same masked or revealed, so the SPA builds once, calls `revealSecret`, and builds again. `secret` is `false`
only for the outputs that never hold the password: `mongodb.mongosh-flags` and `neo4j.cypher-shell-flags`, which ask for it, and
`neo4j.uri`, `neo4j.env-uri` and `qdrant.url`, which are addresses without it.

| Engine | Ids, in order |
|---|---|
| MongoDB | `mongodb.uri`, `mongodb.mongosh`, `mongodb.mongosh-flags`, `mongodb.node`, `mongodb.mongoose`, `mongodb.compass`, `mongodb.env-uri`, `mongodb.env`, `mongodb.create` |
| PostgreSQL | `postgres.uri`, `postgres.dsn`, `postgres.psql`, `postgres.env`, `postgres.env-uri`, `postgres.jdbc`, `postgres.pool`, `postgres.create` |
| MySQL | `mysql.uri`, `mysql.cli`, `mysql.jdbc`, `mysql.mysql2`, `mysql.env`, `mysql.env-uri`, `mysql.create` |
| Redis | `redis.uri`, `redis.cli`, `redis.node`, `redis.ioredis`, `redis.create`; a Sentinel topology gets `redis.sentinel` and `redis.create` only |
| Neo4j | `neo4j.uri`, `neo4j.cypher-shell`, `neo4j.cypher-shell-flags`, `neo4j.node`, `neo4j.env-uri`, `neo4j.env`, `neo4j.create` |
| Qdrant | `qdrant.url`, `qdrant.curl`, `qdrant.node`, `qdrant.env`, `qdrant.create` |

Escaping is the point of the module, and it is done per place the value lands: a URI percent-encodes user and password (also
`! ' ( ) *`, which `encodeURIComponent` leaves bare); a shell command single-quotes (`'\''` for a quote); a JavaScript snippet uses
`JSON.stringify` (plus U+2028 and U+2029); PostgreSQL doubles the quote of a literal (an `E'...'` string when there is a backslash)
and the `"` of an identifier; MySQL doubles quote and backslash (not the backslash when `params.noBackslashEscapes` is `true`), and the backtick of an identifier,
and in the database of a `GRANT` puts a backslash before `_`, `%` and `\`; a libpq DSN single-quotes;
`redis-cli` gets a double-quoted word with `\xHH` for control characters; Cypher backslash-escapes the `\` and `'` of a literal,
and doubles the backtick of a name and writes its backslashes as `\u005C`, since Neo4j replaces `\uXXXX` anywhere in a query. Tests run the shell outputs through `bash`, the JavaScript
ones through a fake driver, the env blocks through `eval`, and the SQL ones through a statement splitter, with quotes, backslashes,
`$`, backticks, spaces, `@:/?#%`, Unicode and line breaks in the user, the password and the database.

- `nodeChoice` says which nodes the outputs name. `first` (the default, parent ADR-034) takes them all in `position` order, whatever
  their roles. `by_role` puts the node that takes writes first (`primary` or `master`), then a `router`, `proxy` or `mongos`, then the
  others as listed (an unknown role keeps its place among them), and leaves out a `witness`, `arbiter`, `arbitrator` or `sentinel`. In a
  `sentinel` topology it keeps the nodes marked `sentinel`, when there are any: those are what a client asks. An instance of which no
  node holds data throws.
- Input it cannot write safely throws `ConnectionInputError` with a fixed message that names the field and never the value: no
  node (a MongoDB DNS seed list apart), a host that is not a host name, an IPv4 or an IPv6 address, a port outside 1 to
  65535, an empty user name or password, text with a control character (C0, DEL or C1: NUL, a tab, a line break and the escape
  character among them, since a generated command is pasted into a terminal) or a lone surrogate, in any field, a text param of the
  instance (`authSource`, `charset`, `collation`) included.
- Neo4j: `tls` makes the scheme `neo4j+s`. The URI names no user and no password, which the drivers take apart from it. The create
  script runs against the `system` database; `CREATE DATABASE` and `GRANT ROLE` need Enterprise Edition. Every role is granted,
  one of your own included, except `PUBLIC`, which every user holds.
- Qdrant has no users: `password` is the API key and `username`, the key's name, is written nowhere. `tls` makes the URL
  `https`. The create script creates the collection with `curl`: `<VECTOR_SIZE>` and `<DISTANCE>` (and `<COLLECTION_NAME>` for a
  key that names no collection) are to be filled in.
- A MongoDB node on port 27017, the default, is written as its host alone wherever the hosts are listed (the URIs and the snippets
  built from them, `mongosh --host`, `MONGODB_HOSTS`); any other port is written. The other engines always write the port.
- A node's IPv6 address is taken bare (`2001:db8::5`, as the services store it) or in brackets: the builders put the brackets on
  where an address is part of a host list or a URI (a MongoDB node on the default port included) and leave them off where it
  stands alone (`-h`, `host:`, `PGHOST`). A zone id is not taken.
- A value an env file cannot carry (a quote or a line break) is not written: the line is a `#` comment that says so. The same goes
  for a Redis `ACL SETUSER` whose user name, password or key prefix has whitespace, and for a MySQL privilege or a Redis rule the
  catalogue does not accept: it is counted in a comment and never put in the SQL.
- `instance.params` keys that are read (a value of another type is ignored): `authSource` (MongoDB), `sslmode` (PostgreSQL;
  `disable` for an instance without TLS and `require` for one with it, when absent), `db` (Redis index), `charset` and
  `collation` (MySQL), and `noBackslashEscapes` and `partialRevokes` (MySQL, boolean, default `false`).
- `params.noBackslashEscapes: true` says the MySQL server runs with `NO_BACKSLASH_ESCAPES` in its `sql_mode`, which makes it read a
  backslash in a string literal literally: the create script then stops doubling backslashes in the user name, the host pattern
  and the password (a quote is still doubled). Only the boolean `true` counts, and no other output changes. Left `false` on such a
  server, a password with a backslash is created with two.
- In a MySQL database-level `GRANT` the database is a pattern, in backticks too, so the create script writes `client_1` as
  `client\_1` there (`CREATE DATABASE` takes the name as it is): unescaped, the grant would reach `client11` as well.
  `params.partialRevokes: true` says the server runs with `partial_revokes` on, which reads the name literally, and the script
  then writes it unescaped. Only the boolean `true` counts.
- `ALL PRIVILEGES` stands alone in a MySQL `GRANT` (in a list it is a syntax error): when the user holds it, the statement of each
  scope that has it names nothing else and ends with `WITH GRANT OPTION` if the user holds `GRANT OPTION`. The server privileges
  keep their own `ON *.*` statement.
- `psql -d` reads a database name with a `=`, or one that starts with `postgresql://` or `postgres://`, as a connection string
  that can name another server: the `psql` command passes such a name as `-d 'dbname=...'`.
- A Redis ACL rule is written word for word, in order, repetitions included (a selector's `(...)` needs each of its words); only
  an `on` that opens the rules is dropped, because the script has just written one.
- ACLs are per node in Redis and are not replicated, so the create script of a `cluster` topology opens with a `#` comment that
  says to run it on every node (replicas included), and those of a `replica_set` (a master with replicas, no Sentinel) and of a
  `sentinel` topology say to run it on the master and on every replica. Other topologies have no such line, and neither has a
  script that refuses the ACL. A Redis replica set gets the outputs of a standalone server, at the first node, the master.
- The MongoDB create script makes the user in its authentication database and makes no collection. When a database is named it ends
  with one fixed comment line, that MongoDB creates the database with the application's first write; a management account (no
  database) has no such line.
- Redis `database` is an index when it is canonical digits (`0` to `99999`), and a key prefix otherwise: the ACL gets
  `~<prefix>:*`. A cluster has no index.

## SSH access

```ts
import { buildSshOutputs, knownHostsLines } from '@axiumine/qpanel-common/connection/ssh'

const outputs = buildSshOutputs({ target, logins: [['publickey', 'password'], ['password']], jumps, addresses })
const lines = knownHostsLines({ hosts: [{ host: 'web1.example.net', port: 2200 }], publicKeys: ['ssh-ed25519 AAAA…'] })
```

`target` and each of `jumps` (the one reached directly first) describe one host: `name`, `host`, `port`, `username`,
`keyLocations` (the private key files on the machine that connects), `knockSequence`, `knockCloseSequence` and
`knockDelayMs`, and optionally `identityLocations` (the shared keys the user holds, tried after the user's own). `addresses`
(optional) are the target's other addresses, each `label`, `host`, `port`. `logins` are the target user's ways to log in, each
its methods in order; any one way is enough.

A `%` in a key path is written `%%`, which `ssh` expands back. Such a path goes on a command line as `-o 'IdentityFile="…"'` and
not as `-i`: `ssh` looks for a `-i` file before it expands its name, so it would drop the key.

| Id | What |
|---|---|
| `ssh.knock.<hop>`, `ssh.knockClose.<hop>` | the `knock` command of a host that has one; a later hop is knocked from the one before |
| `ssh.command.<way>` | `ssh` for one way to log in, through `-J`, with the first host's knock before it; by the config alias when a user name of the route needs it (below) |
| `ssh.address.<n>` | `ssh` to one of the target's other addresses, with the first way to log in |
| `ssh.config` | the `~/.ssh/config` block of the route, and one more block per other address; a knock of the host reached directly runs from a `Match exec` line |

`gssapi-with-mic` and `hostbased` add the option that turns them on. Host-based login also needs `EnableSSHKeysign yes` in
`/etc/ssh/ssh_config`, which no command or user config can set: the label and the block say so. `knownHostsLines` answers one
line per host key with every address, `[host]:port` when the port is not 22.

A user name with `\` or `$` (`DOMAIN\name`, `svc$`), of the target or of a jump, cannot go on a command line: OpenSSH 10.6
refuses both there, and `ssh` runs a `-J` jump through a shell, which reads both. Such a route gets no `-J` and no `user@host`: `ssh.command.<way>` and `ssh.address.<n>` are
`ssh <options> <alias>`, their labels say that they need the `~/.ssh/config` block, and the block's `User` lines carry the names,
which no shell reads. The knock of the first host is the block's `Match exec` line.

⚠️ No output holds a secret: a password, a passphrase and a one-time code are typed at the prompt. Input a command
cannot carry throws `ConnectionInputError` with a fixed message. `catalogues/ssh` holds the rules the resource service
and the SPA share: `checkSshLogins` (1 to 8 ways of 1 to 4 steps, a password and a one-time code once per way, no way
twice), `isSshUsername`, `parseSshLogin` / `formatSshLogin` (the stored `publickey,password` form, as sshd's
`AuthenticationMethods`) and `parseKnockPort` / `formatKnockPort` (`7000/tcp`).

## Encryption (ADR-007)

```ts
import { readMasterKeyRing } from '@axiumine/qpanel-common/encryption/masterKeyRing'
import { decryptSecret, encryptSecret, rewrapSecret } from '@axiumine/qpanel-common/encryption/secretCipher'

const ring = readMasterKeyRing(process.env.QPANEL_MASTER_KEY_PATH) // the service reads the variable, the library takes a path

// Creating a secret: `id` is the new `secret` row's own UUID.
const row = encryptSecret(ring, { id, purpose: 'db_account.password', plaintext })
// -> { ciphertext, iv, authTag, wrappedDek, keyVersion }: exactly the columns of the `secret` row.

// Revealing it (only `revealSecret` does this):
const plaintext = decryptSecret(ring, { id, purpose: 'db_account.password' }, row)

// After `addMasterKeyVersion`, a rotation re-wraps each row's data key. The ciphertext is untouched.
const { wrappedDek, keyVersion } = rewrapSecret(ring, { id, purpose: 'db_account.password' }, row)
```

| Function | Throws |
|---|---|
| `encryptSecret(ring, { id, purpose, plaintext }, random?)` | `SecretInputError` (bad id, purpose or plaintext), `MasterKeyError` (no key for `ring.current`) |
| `decryptSecret(ring, { id, purpose }, row)` | `SecretInputError` (bad id or purpose), `SecretDecryptionError` for everything else, one generic message |
| `rewrapSecret(ring, { id, purpose }, row, random?)` | as `decryptSecret`, and `MasterKeyError` when the ring has no key for its current version |

- `id` is the `secret` row's UUID in canonical lowercase form. `plaintext` is a non-empty well-formed string of at most 65536
  UTF-8 bytes. `purpose` is one of `SECRET_PURPOSES`: `db_account.password`, `app_database_user.password`, `ssh_user.password`,
  `ssh_user.otp`, `ssh_key.private_key`, `ssh_key.passphrase`, `ssh_key.pin`, `service_credential.secret`,
  `ssh_identity.private_key`, `ssh_identity.passphrase`, `ssh_identity.pin`, `datacenter_provider.password`, `system_user.password`.
- AES-256-GCM, a fresh 256-bit data key and a random 96-bit IV per value. The data key is wrapped by the master key named by
  `ring.current` and stored as `iv ‖ ciphertext ‖ tag` (60 bytes). The AAD of both layers binds the row id, the purpose and
  (for the data key) the key version, so a ciphertext copied into another row fails to decrypt. The format is documented in the header
  of `src/encryption/secretCipher.mts` and pinned by a known-answer test.
- The data key and the plaintext bytes are zeroed before each function returns or throws. No error carries data.
- `random` is injectable for tests only; production code never passes it.

### The master key file

The file at `QPANEL_MASTER_KEY_PATH`, read by `readMasterKeyRing(path)`:

```json
{
  "current": 2,
  "keys": {
    "1": "<base64 of exactly 32 bytes>",
    "2": "<base64 of exactly 32 bytes>"
  }
}
```

`readMasterKeyRing` refuses, with a `MasterKeyError` that never carries key material: a path that is a symbolic link or not a
regular file, a file with any group or other permission (`chmod 600` it), JSON that does not parse, a `current` that is not a
positive integer, a version that is not a canonical positive integer, a key that is not canonical base64 of exactly 32 bytes,
and a `current` with no key. `addMasterKeyVersion(ring)` and `serializeMasterKeyRing(ring)` are for the mint and rotate CLIs:
they return a new ring and the text to write, and write nothing.

⚠️ Losing the master key file destroys every secret. Back it up apart from the database (Phase 11).

## Development

Node 26.15.1 (`.nvmrc`), Yarn 4.18.1 through corepack. Arm the git hooks once per clone with `./scripts/bootstrap.sh` from the
parent workspace (a fresh `yarn install` also does it).

| Command | What |
|---|---|
| `yarn lint` / `yarn lint:check` | ESLint + Prettier, fixing / checking |
| `yarn typecheck` | `tsc` over `src/`, `test/` and the vitest configs |
| `yarn test:cov` | unit and Redis integration tests, 100% on statements, branches, functions and lines, then `scripts/coverage-audit.mjs` |
| `yarn test:contract` | builds `dist/` and checks the `exports` map and the public API of the built files |
| `yarn semgrep:ci` | SAST with the vendored rules in `semgrep/` (native `semgrep`) |
| `yarn test:mutation` | Stryker, mutation score 100. **Never by hand**: CI runs it on a `v*` tag |

The hooks run no tests and no scan: `pre-commit` checks secrets and lints the staged files, `pre-push` lint and types. CI adds
SAST and advisories on a pull request, on `main` and on a tag; the exports contract and coverage 100 on a pull request alone
(parent ADR-096); mutation 100 and Qodana on a `v*` tag. Run `yarn test:cov` yourself before a push. Never lower a threshold or remove a gate.
Qodana runs once per release in CI (parent ADR-057); there is no local Qodana gate.
CI runs on `runner4`, the owner's dedicated CI server, a Dependabot pull request included.

A change that only adds or edits Markdown runs no gate and no CodeQL analysis in CI, and lint alone in `pre-push` (workspace
ADR-085, `.githooks/docs-only.sh`). A `*.md` under `src/`, `test/`, `migrations/`, `sql/` or `redis/`, a new root `README*` or
`LICENSE*`, and anything in doubt runs every gate.

**The session integration tests need a Redis cluster** (`test/integration/`), reached as the ACL user `qpanel_dev` through
`REDIS_DB1..3_HOST` / `_PORT`, `REDIS_USERNAME` and `REDIS_PASSWORD` (see `env.example`; the workspace's shared env file carries them). A
guard refuses any other user. Each test file gets its own prefix `qpanel_dev:test:<run id>:` and deletes the keys it wrote, so
nothing outside that prefix is ever touched, and a run killed half-way leaves only garbage nobody reads (every key the helpers
write has a TTL). In CI, `gates.yml` starts a throwaway three-master Redis 8.10.3 cluster and creates the `qpanel_dev` user with the
rules of `qpanel-db-setup/redis/bootstrap-acl.sh`.

## Releasing

A change here reaches a consumer only as a published version: bump `version`, update `CHANGELOG.md`, merge into `main`, push
`main`, then push the tag `v<version>`. `.github/workflows/release.yml` publishes it (parent ADR-027):

1. **gates**: `gates.yml`, called as a workflow, on `runner4`. It runs no test (parent ADR-096): it fails unless
   the tagged tree is the head of a pull request merged into `main` whose `gates` check passed, and Qodana reads the coverage
   report that pull request run kept (90 days). Mutation testing runs here;
2. **build**, on `ubuntu-24.04` (GitHub-hosted, parent ADR-052): refuses a tag that is not `v<version of package.json>` or a commit that is not on `main`, builds the
   tarball, records its SHA-256 and uploads it as an artifact kept for one day;
3. **publish**, on `ubuntu-24.04` too: checks the SHA-256 and runs `npm publish` on the tarball with npm
   trusted publishing (OIDC). It checks out nothing, installs nothing and holds no token.

The package's trusted publisher on npmjs.org names this repository and the file `release.yml` (set once by the owner). Never
publish by hand, with `npm publish` or `npm stage publish`. Then each consumer's range moves. Never `yarn link`, `file:`,
`portal:` or a copied build. Registry and credentials: [`../../docs/packages-and-releases.md`](../../docs/packages-and-releases.md).

## Security

Report a vulnerability in private: see [`SECURITY.md`](./SECURITY.md).

## License

`@axiumine/qpanel-common` is licensed under the **GNU Affero General Public License, version 3 or any later version**
(`AGPL-3.0-or-later`, the same license as `@axiumine/koa-utils`; ADR-018). The full text is in [`LICENSE`](./LICENSE), and the
published tarball carries it. The package is **public** on npmjs.org (`"access": "public"`, parent ADR-045): anyone may download
it, and the license says what they may do with it. Up to 0.10.0 it was the private `@thedoctorweb_agency/qpanel-common`.
