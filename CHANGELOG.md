# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

What "notable" means for a published library: an entry earns a place here if it changes what a consumer sees: an `exports` entry, an exported symbol, a runtime behaviour. Repo plumbing that never reaches the tarball (`files` is `["dist", "CHANGELOG.md"]`; npm adds `package.json`, `README.md` and `LICENSE` on its own) is recorded under the release it landed in, marked as shipping no change to `dist/`.

## [Unreleased]

## [0.39.1] - 2026-12-31

### Fixed

- A test of the Qdrant snippet now tells `getCollection` from `getCollections`. No change to `dist/`: this is `0.39.0`, which
  was never published.

## [0.39.0] - 2026-12-31

**Never published**: the release run of the tag `v0.39.0` failed in the `mutation` job. Use 0.39.1.

Needs `qpanel-db-setup` 0.34.0.

### Added

- Database engines `neo4j` and `qdrant`: `DB_ENGINES` and `DbEngine` in `db/schema`.
- `connection/outputs`: `neo4j.uri`, `neo4j.cypher-shell`, `neo4j.cypher-shell-flags`, `neo4j.node`, `neo4j.env-uri`,
  `neo4j.env`, `neo4j.create`, and `qdrant.url`, `qdrant.curl`, `qdrant.node`, `qdrant.env`, `qdrant.create`.
- `connection/types`: `OutputLanguage` has `cypher`.
- `connection/defaults`: ports 7687 (Neo4j) and 6333 (Qdrant).
- `catalogues/roles`: `NEO4J_ROLES`, `QDRANT_ROLES`, and their entries in `ROLE_CATALOGUES` and `checkRoles`.

### Security

- `observability/sentry`: the credentials of `neo4j` and `bolt` URLs (with `+s` and `+ssc`), and API keys (`api-key:`,
  `apiKey:`, `...API_KEY=`, JSON members) are taken out of error reports.

## [0.38.0] - 2026-12-31

Needs `qpanel-db-setup` 0.33.0.

### Added

- `db/schema`: `CPU_KINDS` and `CpuKind`; `server.model`, `cpuKind`, `cpuModel`, `cpuCores` and `cpuThreads`; `serverDisk.model`,
  `nvmeGen` and `sataSpeedMbps`; the table `serverNetworkCard`.

### Changed

- `engines.node` is `^26.15.1` (was `^26.13.1`): 26.15.0 is a security release of Node, with HTTP/2 and TLS fixes, and 26.15.1 follows it.

### Security

- Development tooling only: `tar` (under `node-gyp`) is held on 8.2.1 or later (CVE-2026-161970) and `minimatch`
  is locked at 11.0.31 (CVE-2026-162207). No change to `dist/`.
- Development tooling only: `js-yaml` 4 is locked at 4.3.3 (CVE-2026-162278). No change to `dist/`.

## [0.37.0] - 2026-12-28

Needs `qpanel-db-setup` 0.32.0.

### Added

- `db/schema`: `DOMAIN_KINDS`, `DomainKind` and `domain.kind` (`public` or `lan`, a LAN website).

### Changed

- `DomainTable`: `idRegistrar`, `idClient`, `expiresOn`, `priceCents`, `invoiceFrequency` and `paymentTermsDays` can be `null`,
  which only a LAN website has.

## [0.36.0] - 2026-12-27

Needs `qpanel-db-setup` 0.31.0.

### Added

- `db/schema`: `serverSystemUser` (`ServerSystemUserTable`), the accounts of a server's operating system.
- `encryption/secretCipher`: the secret purpose `system_user.password`.

### Removed

- `db/schema`: `sshUser.shell`, `sshUser.notes` and `sshUser.idPasswordSecret`, added in 0.35.0.

## [0.35.1] - 2026-12-27

Needs `qpanel-db-setup` 0.30.0.

### Changed

- `connection/*`: a MongoDB connection string of an instance without TLS now says `tls=false`, where it left the option out.
  This holds for every URI, and so for the snippets and environment variables built on it, and for the URI `mongosh` takes
  for a lone IPv6 node. An instance with TLS is unchanged.

## [0.35.0] - 2026-12-27

Needs `qpanel-db-setup` 0.30.0.

### Added

- `db/schema`: `sshUser.shell`, `sshUser.notes` and `sshUser.idPasswordSecret`, the shell an SSH user's account runs, a note
  on it and its own password, each optional.

## [0.34.0] - 2026-12-27

Needs `qpanel-db-setup` 0.28.0.

### Added

- `db/schema`: `appDatabaseUser.authDatabase`, the database an application database user authenticates against. `connection/*`
  already takes it as `user.authDatabase`: a MongoDB application user that has one gets it as `authSource`, and its create
  script makes the user there, with its roles still on the application database.

## [0.33.0] - 2026-12-26

Needs `qpanel-db-setup` 0.26.0.

### Added

- `db/schema`: `RAID_KINDS`, `RAID_LEVELS`, their types, the table `serverRaidGroup` and `serverDisk.idRaidGroup`.

### Changed

- No change to `dist/` from this: the coverage gate counts `scripts/coverage-audit.mjs`, which has tests of its own.

## [0.32.0] - 2026-12-26

Needs `qpanel-db-setup` 0.27.0.

### Added

- `db/schema`: the table `serverReverseDns`, the reverse DNS name of a server's public address.

## [0.31.0] - 2026-12-26

Needs `qpanel-db-setup` 0.25.0.

### Added

- `db/schema`: the tables `gpu` (the GPU models of the settings) and `serverGpu` (the GPUs of a server).

## [0.30.0] - 2026-12-26

Needs `qpanel-db-setup` 0.24.0.

### Added

- `db/schema`: `CURRENCIES` and `Currency`, and `server.monthlyPriceCurrency`, the currency of its monthly price.

## [0.29.0] - 2026-12-26

Needs `qpanel-db-setup` 0.23.0.

### Added

- `db/schema`: `ServerTable.renewalDate`, the day a server renews.

## [0.28.0] - 2026-12-26

Needs `qpanel-db-setup` 0.22.0.

### Changed

- `connection/defaults`: `defaultServerAddress` passes over an address with a prefix length, such as `2001:db8::/64`, which a
  server's public IPv6 may now be.

## [0.27.0] - 2026-12-26

Needs `qpanel-db-setup` 0.21.0.

### Added

- `db/schema`: the table `pageNote`, the note of one page of the panel.

## [0.26.0] - 2026-12-26

Needs `qpanel-db-setup` 0.20.0.

### Added

- `db/schema`: the table `datacenterDetailMapView`, the view the map of one datacenter was left at.

## [0.25.0] - 2026-12-26

Needs `qpanel-db-setup` 0.19.0.

### Added

- `db/schema`: `datacenterProvider` gains `logoMime`, `logoBytes` and `color`, as in the `qpanel-db-setup` migration
  `datacenter-provider-logo-color`.

## [0.24.0] - 2026-12-26

Needs `qpanel-db-setup` 0.18.0.

### Added

- `SECRET_PURPOSES`: `datacenter_provider.password`.
- `db/schema`: the table `datacenterProvider`; `datacenter` gains `idDatacenterProvider`.

### Removed

- **Breaking**: `db/schema`: `datacenter` has no `provider`: a datacenter names a row of `datacenterProvider`, as in the
  `qpanel-db-setup` migration `datacenter-providers`.

## [0.23.0] - 2026-12-24

Needs `qpanel-db-setup` 0.17.0.

### Added

- `connection/defaults`: `defaultNodePort` (the engine's port, 26379 for a Redis Sentinel) and `defaultServerAddress` (the first
  private IPv4, public IPv4, private IPv6, public IPv6 or floating address of a server), what a node with no address listens on.
  Browser-safe.
- `db/schema`: the table `dbInstanceNodeAddress`; `dbInstanceNode` gains `idServer`.

### Removed

- **Breaking**: `db/schema`: `dbInstanceNode` has no `host` and no `port`: they are in `dbInstanceNodeAddress`, as in the
  `qpanel-db-setup` migration `db-instance-node-server`.

## [0.22.0] - 2026-12-23

Released by pushing the tag `v0.22.0`. Needs `qpanel-db-setup` 0.15.0.

### Added

- `db/schema`: the tables `serverDisk` and `isoImage`; `server` gains `cpuCount`, `ramGb`, `monthlyPriceCents`,
  `renewalMonths` and `idIsoImage`; `DISK_TECHNOLOGIES` and `SERVER_RENEWAL_MONTHS`. Needs the `qpanel-db-setup` migration
  `server-hardware-and-iso-images`.

## [0.21.0] - 2026-12-23

Released by pushing the tag `v0.21.0`. Needs `qpanel-db-setup` 0.15.0 for the table `datacenter_map_view` and the new columns.

### Added

- `db/schema`: `datacenter.geoRegion`, `latitude` and `longitude`, and the table `datacenterMapView`.
- `session/rateLimit`: `RATE_LIMITS.geoSearch`, one place search a second for everyone together.

## [0.20.0] - 2026-12-23

Released by pushing the tag `v0.20.0`. Needs `qpanel-db-setup` 0.14.0 for the five columns.

### Added

- `db/schema`: `server.publicIpv4`, `server.publicIpv6`, `server.privateIpv4`, `server.privateIpv6` and `server.floatingIps`,
  lists of addresses, optional on insert.

## [0.19.0] - 2026-12-22

Released by pushing the tag `v0.19.0`. Needs `qpanel-db-setup` 0.13.0 for the table `email_change`.

### Changed

- **Breaking:** a pending change of the admin's email is a row in PostgreSQL, not a Redis record, which whoever could write to
  Redis could invent. `issueEmailChangeToken`, `readEmailChangeToken`, `deleteEmailChangeToken`, `EMAIL_CHANGE_TTL_SECONDS` and
  `PendingEmailChange` move from `session/oneShotTokens` to the new `db/emailChange`, and take a Kysely database in place of the
  Redis client and the keyspace; `readEmailChangeToken` takes a transaction and locks the row. `Keyspace.emailChange` is gone.
  A link that is pending at the upgrade stops working.
- **One pending change at most:** a new request replaces the older one, whose link stops working. It used to stay valid.
- `db/schema`: the table `emailChange`.

### Fixed

- `connection/ssh`: a key path with `%` is written `-o 'IdentityFile="…%%…"'` on a command line. As `-i '…%%…'` `ssh` did not
  find the file and dropped the key.

## [0.18.2] - 2026-12-22

Released by pushing the tag `v0.18.2`.

### Fixed

- `connection/ssh`: a target user name with `\` or `$` goes by the config alias too, as a jump's does: OpenSSH 10.6 refuses both
  characters in any user name of a command line.
- `connection/ssh`: a `User` line of `ssh.config` writes `DOMAIN\name` as it is. It doubled the backslash, which OpenSSH before
  8.7 (the one Windows 10 ships) reads as two.
- Repo plumbing, **ships no change to `dist/`**: the header of the `pre-push` hook says that coverage and mutation run in CI.

## [0.18.1] - 2026-12-22

Released by pushing the tag `v0.18.1`. The first published 0.18: its content is what 0.18.0 below describes.

### Fixed

- A regular expression of `catalogues/service` no longer escapes a `]` that needs no backslash, which Qodana reports. It matches
  the same text.
- `session/keygrip`: `watchKeygrip` compared the version alone. A record lost and seeded again under the version a service had was
  never taken, so that service kept the old keys and said it was current. It now compares the stored record, and hands over the first one it reads, so `onChange` is also
  called once under the version told at boot.
- Repo plumbing, **ships no change to `dist/`** (owner, 2026-12-22): the git hooks run no tests, CI runs mutation on a `v*` tag
  only, Dependabot no longer waits 21 days on a major version, and the findings of a failed scan are printed only when the scan
  failed.

## [0.18.0] - 2026-12-22

**Never published**: the release run of the tag `v0.18.0` failed in the `qodana` job, and a `v*` tag cannot be moved. Use 0.18.1.

### Added

- `catalogues/service`: `isServiceUrl`, `isServiceVersion`, `isRepositoryUrl`, `SERVICE_URL_MAX_LENGTH`,
  `SERVICE_VERSION_MAX_LENGTH`; browser-safe.
- `db/schema`: `service.url`, `service.version` and `service.repositoryUrl` (the migration of `qpanel-db-setup` 0.12.0).
- `connection/types`: `ConnectionInput.nodeChoice` (`first`, the default, or `by_role`), `NodeChoice` and
  `NodeDescription.nodeRole`. The default output is that of 0.17.3 byte for byte.
- `session/rateLimit`: `RATE_LIMITS.sshKnock`, 10 port knocks a minute.

### Fixed

- `connection/ssh`: a jump host user name with `\` or `$` no longer goes into `-J`, where a shell read it (and OpenSSH 10.6
  refuses it). The commands of such a route use the `~/.ssh/config` alias, and their labels say so.
- `catalogues/italian`: `isValidCodiceFiscale` checks the check digit of an 11-digit code. A code it took before may now be
  refused.
- Repo plumbing, **ships no change to `dist/`**: the `qodana` job removes the `.idea` files its scan leaves in the checkout,
  which the runner's own user may not delete. A test no longer repeats the literal of `RATE_LIMITS`.

## [0.17.3] - 2026-12-22

Released by pushing the tag `v0.17.3`. The first published 0.17: its content is what 0.17.0 below describes.

### Fixed

- Two test strings no longer spell a password in a URL after `connect`, which Qodana reports as a hardcoded password.
  **No change to `dist/`.**

## [0.17.2] - 2026-12-22

**Never published**: the release run of the tag `v0.17.2` failed in the `qodana` job. Use 0.17.3.

### Changed

- The CI job makes the passwords of its throwaway Redis cluster at run time instead of spelling them in `gates.yml`.
- A failed `qodana` job names the rule, severity, file and line of each finding, never what it found.
- **No change to `dist/`.**

## [0.17.1] - 2026-12-22

**Never published**: the release run of the tag `v0.17.1` failed in the `qodana` job. Use 0.17.2.

### Fixed

- `release.yml` passes `INFISICAL_URL` and `INFISICAL_CA_CERTS` to `gates.yml`, without which the `qodana` job cannot read its
  token. **Ships no change to `dist/`.**

## [0.17.0] - 2026-12-21

**Never published**: the release run of the tag `v0.17.0` failed in the `qodana` job, and a `v*` tag cannot be moved. Use 0.17.1.

⚠️ **Breaking for callers of the Keygrip commands** (`qpanel-db-setup`): `seedKeygrip`, `rotateKeygrip` and `retireKeygrip` now
need a store with `set` and `del` (`KeygripCasStore`) and keys with `keygripClaim` (`KeygripWriteKeys`).

### Added

- `catalogues/italian`: `isValidPartitaIva`, `isValidCodiceFiscale`, `isValidSdiCode`; browser-safe.
- `db/schema`: `sshAddress`, `sshHostKey`, `sshIdentity`, `sshUserIdentity`, `serviceCredential`, `domainReminder` (the
  migrations of `qpanel-db-setup` 0.11.0), `SERVICE_CREDENTIAL_KINDS` and `ServiceCredentialKind`.
- `encryption/secretCipher`: the purposes `service_credential.secret`, `ssh_identity.private_key`, `ssh_identity.passphrase`,
  `ssh_identity.pin`.
- `catalogues/ssh`: the login methods `gssapi-with-mic` and `hostbased`.
- `connection/ssh`: `identityLocations` on a host, `addresses` on the input (outputs `ssh.address.<n>` and a config block
  each), the options that turn the two new methods on, and `knownHostsLines`.
- `session/keygrip`: `watchKeygrip`, `listKeygripHolders`, `undoKeygrip`, `rewrapKeygrip`, `keygripSigningOrder`, `createKeygripRing`,
  `KEYGRIP_POLL_MS`, `KEYGRIP_SIGN_DELAY_MS`; the `KeygripError` codes `KEYGRIP_CONFLICT` and `KEYGRIP_NOTHING_TO_UNDO`;
  the keys `keygripClaim(version)` and `keygripHolders()`; the record field `issued`.
- `http/client` (`describeClient`, `normalizeIp`, `ClientInfo`, `USER_AGENT_MAX_LENGTH`) and `audit/writeAuditEvent`, which the
  services had copies of.
- `observability/sentry`: `withoutSessionIntegrations`.

### Changed

- A change of the Keygrip record is a compare-and-set on its version; `rotateKeygripKeys` takes the highest id ever issued as
  an optional fourth argument.
- `buildSentryOptions` tells `httpIntegration` not to count requests as sessions.
- A login label lowers its first letter only, so `GSSAPI` stays in capitals.
- Repo plumbing, **ships no change to `dist/`**: the local Qodana gate (`qodana.sh`, the pre-commit and pre-push steps) and the
  gates' Infisical reader (`.githooks/gate-env.mjs`, the `@infisical/sdk` dev dependency) are gone. Qodana runs once per release
  in CI (parent ADR-057). `config/infisical` is unchanged. The secret guard of the pre-commit hook also reads
  `INFISICAL_CLIENT_SECRET`.

### Fixed

- `connection/mongodb`: one IPv6 node outside a replica set gives `mongosh 'mongodb://[…]:port/' …`, because `mongosh` cannot
  read `--host '[…]'`.

## [0.16.0] - 2026-12-14

Released by pushing the tag `v0.16.0`.

### Added

- `createKeyspace(prefix)` with no second argument names the keys and holds no session keys (`KeyNames`: a `Keyspace` without `sessions`), for a command that touches
  no session, such as the Keygrip commands of `qpanel-db-setup`. The Keygrip functions (`readKeygrip`, `seedKeygrip`, `rotateKeygrip`, `retireKeygrip`,
  `assertRedisNamespace`, `writeKeygrip`) take `KeygripKeys`, `Pick<Keyspace, 'keygrip'>`, so they accept it and a full keyspace alike. Session functions
  still take a `Keyspace` or a `SigningKeyspace`: a keyspace with no session keys cannot be passed to them.

## [0.15.0] - 2026-12-14

Released by pushing the tag `v0.15.0`: `release.yml` builds the tarball on a GitHub-hosted VM and publishes it (ADR-027, ADR-052).

0.13.0 and 0.14.0 were tagged and **never published** (the runner of the gates had no `semgrep`); their content is here. The two tags stay on GitHub (the repository rules refuse to delete a tag) and their Release runs failed at the gates: **do not rerun them**, nothing built from them may be published.

⚠️ **Breaking, for the four services and nobody else: `createKeyspace(prefix, sessions)` takes a second argument, and every session hash is signed
(S-01, ADR-053).** Every session minted before this release is refused at the first read: the admin logs in again once. Nothing is deployed yet.

### Added

- `session/sessionSignature`: an Ed25519 signature on each session hash, with a key that is not in Redis. `createSessionSigner(SESSION_SIGNING_KEY)`
  (base64 of 32 random bytes, the Ed25519 seed, independent of `KEYGRIP_KEK`) seals and opens, and is for the services that write a session
  (the public service at login, the refresh service at rotation). `createSessionVerifier(SESSION_VERIFY_KEY)` only opens, and is for the
  services that read one (resource, logout): they hold the public key, base64 of its 32 bytes, which `sessionVerifyKeyOf(signingKey)` prints and
  which is not a secret, and so cannot write a session. The message is JSON of `[context, redis key, sorted [name, value] pairs]`; the signature
  is 128 lower-case hex digits in the field `sig`, and anything else is no signature.
- `Keyspace.sessions`, and `SigningKeyspace` for a keyspace that can also write. `createKeyspace(prefix, sessions)` answers a `SigningKeyspace` for
  a signer and a `Keyspace` for a verifier: `createSession` and `rotateSession` take the first, so a service that cannot sign cannot be wired to
  write.
- `session/passwordCheck`: `stampPasswordCheck(store, keys, familyId, now)` and `hasRecentPasswordCheck(...)`, `PASSWORD_CHECK_SECONDS` (600): whether
  the password was typed within the last ten minutes, in one hash per login (`Keyspace.passwordCheck(familyId)`, `<prefix>pwcheck:<familyId>`,
  field `at`) with a TTL of the window. A value that is not a plain integer, a time in the future and a lost TTL all read as "not lately".
- `RATE_LIMITS.passwordConfirm`: 10 attempts an hour, for the mutation that asks for the password again.

### Changed

- `readSessionHash`, and so `readAccessSession`, `resolveRefreshSession` and `logoutAccessSession`, treat a hash that is not signed for its key and its
  fields as a miss: a hash made with `HSET` by whoever has the Redis password (it crosses the LAN, and it is in the services' environment) no longer logs
  anybody in, and no longer lets a logout end somebody else's login. A hash copied from one key to another is refused as well, because the key is signed
  with the fields. A Redis writer can still delete a session, a tombstone or a counter: an outage, not a forgery (ADR-016, ADR-053).
- `createSession` (a login) stamps the password check of its new login: two more commands after the family set (`hSet` and `expire` on
  `<prefix>pwcheck:<familyId>`), inside the same rollback as the pair. A reveal in the first ten minutes of a session asks for nothing.
- Shipping no change to `dist/`: `release.yml` builds the tarball on a hosted VM (S-04), the secret-guard skip rule of the hooks is anchored (S-37),
  `dependabot.yml` has a cooldown (S-10), and the test fixtures use the documentation address range (S-41).

## [0.12.0] - 2026-12-14

Released by pushing the tag `v0.12.0`: `release.yml` publishes it with npm trusted publishing (ADR-027).

⚠️ Behaviour changes a consumer sees: a control character in any connection text is now refused, a login that counts only failures
is possible (`RATE_LIMITS.loginEmail` is deprecated), `RefreshRefusedError` has a `revoked` field, and `readAccessSession` answers
`undefined` for a token that does not start with `access:`.

### Fixed

- `checkPassword` finds the name of the email when it ends in a Greek capital sigma (`ΝΙΚΟΣ@…` against `ΝΙΚΟΣabcdef12`): `toLowerCase` wrote
  `ς` in one and `σ` in the other. Both sides are folded the same way.
- `normalizeEmail` refuses a control character (NUL, and the rest of C0, DEL and C1): PostgreSQL refuses NUL in a `text`, so an address with
  one made a 500 instead of a 401.
- `constantTimeEquals('\ud800', '\ufffd')` was `true`: UTF-8 writes every lone surrogate as U+FFFD. The strings are digested as UTF-16.
- The connection builders no longer throw `URIError` for a lone surrogate in a MongoDB `authSource` param: `resolveConnection` refuses
  the text params (`authSource`, `charset`, `collation`) that are not text.
- `resolveConnection` refuses a control character (ESC, C0, DEL, C1) in every text field, as the SSH builder always did: a stored value
  could act when the generated command was pasted into a terminal.
- Two SSH hosts of one route that give the same config alias (`Web 1` and `web-1`) get different ones (`-2`, `-3`): `ssh` uses the first
  block of a name it finds, so the second host's block, and any `ProxyJump` that names it, reached the first.
- `readMasterKeyRing` opens the file once with `O_NOFOLLOW` and checks the descriptor (`fstat`): a regular file, owned by the user that runs
  the process, with no group or other permission. It checked the path with `lstat` and opened it again, so a file swapped in between was read
  unchecked; a named pipe no longer blocks it.
- `readAccessSession` answers `undefined`, and reads nothing, for a token that is not an `access:` token: a refresh hash holds an `adminId` too.
- The Sentry scrubber also takes out `Authorization: Basic …`, JSON Web Tokens, a JSON member whose name holds `token`, `password`, `passwd`,
  `secret` or `authorization`, and the values graphql-js quotes in its messages (`got invalid value "…"`, `found "…"`, `Value "…" does not
  exist`, `Unexpected Name "…"`).
- The comment of `wrapKeygripKeys` said the version as AAD stopped a rollback of the key set. It does not: an old record is a consistent pair.

### Added

- **Login limits that count failures** (parent ADR-049): `RATE_LIMITS.loginFailure` (10 failed logins an hour per email and client network)
  and `loginGlobal` (300 an hour per email), with `assertBelowRateLimit`, `recordRateLimitHit`, `clearRateLimit` and `pairIdentity`. One LAN
  host that knows the admin's email could keep the login refused for everyone: `loginEmail` counted every attempt for all callers together.
  `loginEmail` stays one release, deprecated.
- `RATE_LIMITS.setupStatus` (60 a minute per client network): `setupStatus` needs no session and one query of a small pool.
- `networkIdentity(address)`: an IPv4 address as it is, an IPv6 address as its /64 (a host is given a whole /64), an IPv4-mapped one as the
  IPv4 address it wraps. Limits keyed on a full IPv6 address gave a host with a /64 as many counters as it liked.
- `RefreshRefusedError.revoked`: whether the walk of the lineage removed a session. A replay of a consumed token can come any number of times
  and only the first removes anything, so a service audits when `revoked` is `true` (it wrote a row per replay into an append-only table).
- `withholdText` in `observability/sentry`, which the four services had a copy of (parent ADR-028).
- ⚠️ **`PendingEmailChange.adminUpdatedAt`** (`admin.updated_at` of the request), stored in the email-change token and read back. A link
  for A to X applied again once the address went A, B, A, because the row's `email` is `oldEmail` again; the row's `updated_at` has moved
  by then. A token stored by an earlier release has no such field and reads as `null` (the link was good for 24 hours). A consumer that
  issues or applies a change passes and compares it.

### Changed

- `package.json` has no `postinstall`: a public package runs nothing when it is installed. The hooks are armed by the workspace's
  `scripts/bootstrap.sh`, or by `yarn hooks:install`.

## [0.11.0] - 2026-12-03

First release as the **public** package `@axiumine/qpanel-common` (parent ADR-045). Up to 0.10.0 it was the private
`@thedoctorweb_agency/qpanel-common`; the entries below name it as it was then.

### Changed

- ⚠️ **The package is renamed and public.** A consumer replaces `@thedoctorweb_agency/qpanel-common` with
  `@axiumine/qpanel-common` in `package.json` and in every import; it needs no npm token for it any more.
- `exports`, exported symbols and runtime behaviour are those of 0.10.0.

## [0.10.0] - 2026-12-01

Released by pushing the tag `v0.10.0`: `release.yml` publishes it with npm trusted publishing (ADR-027).

### Changed

- ⚠️ **`db/schema`: an SSH user's ways to log in are rows of their own** (parent ADR-043). New table `sshLogin`
  (`SshLoginTable`: `idSshUser`, `position`, `methods`, `idPasswordSecret`, `idOtpSecret`, `notes`); `SshUserTable` loses
  `logins`, `idPasswordSecret`, `idOtpSecret` and `notes`. It matches the migration of `qpanel-db-setup` 0.7.0. The secret
  purposes stay `ssh_user.password` and `ssh_user.otp`.
- The gates take a test setting or `QODANA_TOKEN` that no env file holds from Infisical (parent ADR-041). No change to the package.

## [0.9.0] - 2026-11-30

Released by pushing the tag `v0.9.0`: `release.yml` publishes it with npm trusted publishing (ADR-027).

### Added

- **`config/infisical`: secrets from a self-hosted Infisical** (parent ADR-040). `loadInfisicalSecrets(env, { names, secretPaths, fetch })` logs in with a machine identity (Universal Auth), reads the folders over `GET /api/v4/secrets` and sets in `env` each wanted variable that is not already set. Off unless the `INFISICAL_*` settings are there; with some of them missing, or when a secret cannot be had, it throws `InfisicalError`, whose message never quotes a value. Also `describeInfisicalLoad`, `INFISICAL_SETTINGS`, `INFISICAL_TIMEOUT_MS`.

## [0.8.0] - 2026-11-30

Released by pushing the tag `v0.8.0`: `release.yml` publishes it with npm trusted publishing (ADR-027).

### Added

- **`catalogues/ssh`** (browser-safe): the SSH login methods `publickey`, `password` and `keyboard-interactive` with their labels, `checkSshLogins`, `parseSshLogin` / `formatSshLogin`, `isSshUsername`, `isKnockPort`, `parseKnockPort` / `formatKnockPort`, and the caps.
- **`connection/ssh`** (browser-safe): `buildSshOutputs`, the knock commands, one `ssh` command per way to log in (through jump hosts) and the `~/.ssh/config` block. No output holds a secret.
- **`db/schema`: SSH access.** `SshAccessTable`, `SshUserTable` and `SshKeyTable` as `Database.sshAccess`, `sshUser` and `sshKey`, `SSH_KEY_KINDS` and `SshKeyKind`. They need the migration of `qpanel-db-setup` 0.5.0.
- **`encryption/secretCipher`: five purposes**, `ssh_user.password`, `ssh_user.otp`, `ssh_key.private_key`, `ssh_key.passphrase` and `ssh_key.pin`. ⚠️ Anything that re-wraps or decrypts every secret needs this release before the first SSH secret is stored: an older one refuses the purpose.

## [0.7.0] - 2026-11-30

Released by pushing the tag `v0.7.0`: `release.yml` publishes it with npm trusted publishing (ADR-027).

### Added

- **`db/schema`: servers.** The new `ServerTable` (`idDatacenter`, `name`, `notes`) as `Database.server`, and `ServiceTable.idServer` and `ServiceTable.host` (`localhost`, IPv4 or IPv6, set only with a server), both optional on insert. They need the migration of `qpanel-db-setup` 0.4.0.

### Changed

- **`connection/outputs`: a MongoDB node on port 27017 is written without it.** The connection strings (and so the `mongosh`, Compass, driver and `MONGODB_URI` outputs), `mongosh --host` and `MONGODB_HOSTS` name such a node by its host alone, an IPv6 address still in brackets; any other port is written as before. The output ids and the input are unchanged, and so are the outputs of the other engines.

## [0.6.1] - 2026-11-30

Released by pushing the tag `v0.6.1`: `release.yml` publishes it with npm trusted publishing (ADR-027).

### Fixed

- **`connection/outputs`: the Redis create script of a `replica_set` topology** (a master with replicas, no Sentinel) opens with the comment `# ACLs are per node: run this on the master and on every replica`, as ACLs are not replicated. The other outputs of such an instance are those of a standalone server, at the node with the lowest position, the master.

## [0.6.0] - 2026-11-30

Released by pushing the tag `v0.6.0`: `release.yml` publishes it with npm trusted publishing (ADR-027).

### Changed

- **Breaking: `db/schema`, a database instance serves several environments.** `DbInstanceTable.environment: Environment | null` (`null` meaning every environment) is replaced by `environments: Environment[]`, at least one and none twice, a `text[]` column. It needs the migration of `qpanel-db-setup` 0.3.0.

## [0.5.0] - 2026-11-29

Released by pushing the tag `v0.5.0`: `release.yml` publishes it with npm trusted publishing (ADR-027).

### Added

- **`connection/types`: `params.partialRevokes`** (MySQL, boolean, default `false`), for a server that runs with `partial_revokes` on and so reads the database of a `GRANT` literally.

### Changed

- **Breaking: `session/oneShotTokens`, the email-change token carries the admin state it was issued against.** `issueEmailChangeToken(store, keys, { newEmail, oldEmail, passwordChangedAt }, random?)` takes the new type `PendingEmailChange` instead of the new address, stores it as JSON and throws `RangeError` for an invalid date. `readEmailChangeToken` answers `PendingEmailChange | null` instead of the address. The confirming service refuses the change unless the `admin` row, read under its lock, still holds `oldEmail` and `passwordChangedAt`. A stored value of any other shape, the bare address of 0.4.0 included, reads as `null`: a link mailed before the upgrade no longer works.
- **`session/revoke`: `logoutSession` ends the whole login of a refresh token**, not only the session it names: it also revokes the token's family, found in the refresh hash or, for a token that was already rotated, in its tombstone, and answers `true` for such a token too. Its store is now `Pick<SessionStore, 'hGet' | 'sMembers' | 'del' | 'hDel'>`: **`sMembers` is new**.
- **`session/revoke`: the revocations send other commands.** `revokeAllSessions` and `revokeOtherSessions` never `del` the account index: each revoked field is `hDel`ed after its session, so a login indexed meanwhile stays listed (Redis drops the empty hash). `revokeSessionFamily` reads the set again after its deletions, at most `REVOKE_INDEX_REREAD_ATTEMPTS` rounds, revokes what a rotation filed meanwhile, and keeps the family key if members are still appearing when the rounds run out.
- **`session/lifecycle`: `rotateSession` refuses a session that ended after it was resolved.** When the deletion of the old refresh key finds nothing, the new pair is deleted and `RefreshRefusedError('missing')` is thrown.
- Repo plumbing, **ships no change to `dist/`**: in a linked git worktree without its own env file, the hooks, `qodana.sh` and the tests read the main working tree's (ADR-029); the commit hook's secret guard also refuses a literal password or URL of the backup role (ADR-030).

### Fixed

- **`session/lifecycle`: a refresh that is refused or fails before the old token is consumed gives its claim back** (`resolveRefreshSession` and `rotateSession`: a failed `readClaims`, the `refreshFamily` limit, a store error), so the next attempt gets the real answer instead of `RefreshRaceRetryError` for ten seconds.
- **`session/lifecycle`: a failure after the old token is consumed no longer loses the new pair**: `rotateSession` answers the tokens when removing the consumed token's index field fails.
- **MySQL create script**: `_`, `%` and `\` are escaped in the database of a database-level `GRANT`, which MySQL reads as a pattern (a grant on `client_1` reached `client11`); `ALL PRIVILEGES` is written alone, with `WITH GRANT OPTION` when held, instead of inside a privilege list, which is a syntax error.
- **Node hosts**: a bare IPv6 address, the form the services store, is accepted and bracketed where needed, instead of throwing `ConnectionInputError`.
- **`psql` command**: a database name that libpq would read as a connection string (a `=`, or a `postgresql://` or `postgres://` start) is passed as `-d 'dbname=...'`, so it cannot redirect the connection and the password.
- **Redis create script**: the words of the ACL rules are no longer deduplicated, which broke selectors and dropped repeats that change what a user may do; only an `on` opening the rules is left out.

## [0.4.0] - 2026-11-28

Released by pushing the tag `v0.4.0`: `release.yml` publishes it with npm trusted publishing (ADR-027).

### Added

- **`observability/sentry`, a new `exports` entry: `buildSentryOptions` and `scrubSentryEvent`.** The one Sentry configuration and event scrubber of the four services, replacing the minimal copy of `qpanel-admin-authenticated-authorization`. It imports nothing from `@sentry/*` (the types are structural, so no dependency is added) and reads no environment variable.
  - `buildSentryOptions({ dsn, environment }, Sentry.httpIntegration)` answers `undefined` while the DSN is empty; otherwise the options of `Sentry.init`: every `dataCollection` category off (the GraphQL document and the source context lines included), `enableLogs` and `enableMetrics` off (neither passes through `beforeSend`), no incoming request body, no `sendDefaultPii`, no TLS option, `scrubSentryEvent` as `beforeSend` and `beforeSendTransaction`, and the environment `unknown` when none is given.
  - `scrubSentryEvent(event)` answers a scrubbed **copy**, or `null` (the SDK drops the event) when it cannot scrub it. It removes, at any depth, the keys that carry a password, a token, a cookie, an authorization header, a secret or plaintext, key material, a database or Redis URL, the mail credentials, the client's address or agent, a query string, the request or the user; takes URL credentials, query strings, `access:` / `refresh:` tokens, bearer headers and `token=` values out of every string; and empties console breadcrumbs. Cycles and repeated objects become `[Repeated]`; binary data, functions and anything deeper than 32 levels become `[Filtered]`. The SDK's `sdkProcessingMetadata` is handed back unread except `dynamicSamplingContext`, which is sent in the envelope header (with the transaction name) and is scrubbed.

### Changed

- Repo plumbing, **ships no change to `dist/`**: a pushed tag `v<version>` publishes the package (`.github/workflows/release.yml`: the gates, a self-hosted pack job, one GitHub-hosted publish job with npm trusted publishing), `gates.yml` can be called as a workflow, and the `upload` script is gone.

## [0.3.0] - 2026-11-28

Released as the tag `v0.3.0`, staged and approved by the release bot (ADR-021).

### Added

- **`auth/credentials`, a new `exports` entry: `normalizeEmail`, `checkPassword`, `EMAIL_MAX_LENGTH` (254), `PASSWORD_MIN_LENGTH` (12), `PASSWORD_MAX_BYTES` (72) and `PASSWORD_MIN_CLASSES` (3).** The email and password rules of the admin account, which `qpanel-public-authorization` and `qpanel-admin-authenticated-resource` each carried as a verbatim copy and the SPA as a third one. The rules and the sentences are byte for byte those of the copies: an address is trimmed, lower-cased and has one `@`, a dot in the domain and no whitespace; a password has at least 12 characters (code points), at most 72 bytes of UTF-8 (bcrypt reads no further), at least three of the four classes (lower-case letters, upper-case letters, digits, anything else), and does not contain the name part of the email when that has four characters or more. **Browser-safe (ADR-010)**: no `node:` import and no Node global; the byte length is read with `TextEncoder` instead of `Buffer.byteLength`, which agrees on every string, a lone surrogate included (the three bytes of U+FFFD). `src/auth/` joins `src/catalogues/` and `src/connection/` in the ESLint lock and in `test/browserSafe.test.mts`.
- **`session/rateLimit`: `RATE_LIMITS.passwordChange` and `RATE_LIMITS.emailConfirm`.** `passwordChange` is `{ bucket: 'password-change', limit: 10, windowSeconds: 3600 }`, `changePassword` attempts per admin per hour, counted before the password is looked at; `emailConfirm` is `{ bucket: 'email-confirm', limit: 20, windowSeconds: 3600 }`, `confirmEmailChange` attempts per client address per hour. Both are the values the two services used locally until now, and neither bucket is a prefix of another.
- **`db/schema`: `SecretTable.valueChangedAt`** (`Generated<Date>`: `timestamptz NOT NULL DEFAULT now()` in `qpanel-db-setup` 0.2.0), when the **value** of a secret last changed. `updatedAt` cannot say it: a trigger bumps it on every update and the master-key re-wrap updates every row, so a re-wrap would reset the age of every secret. A service writes `valueChangedAt` when it creates or replaces a password and never on a re-wrap. The column exists only after the `20261128000000-secret-value-changed-at` migration of `qpanel-db-setup` 0.2.0 has run: a service that selects it on an older schema fails.

### Changed

- Repo plumbing, **ships no change to `dist/`**: the contract table pins the new entry, and the dist smoke test runs the built credentials module and checks that the built `dist/auth/` loads nothing from outside the package.

## [0.2.0] - 2026-11-28

Released as the tag `v0.2.0`, staged with `yarn upload` (the release bot of ADR-021 takes over once it is set up).

### Added

- **`session/revoke`: `logoutAccessSession(store, keys, prefixedAccessToken): Promise<boolean>`.** Ends the whole login an access token belongs to, from the bearer token alone: one `hGetAll` of the access hash, then `revokeSessionFamily` (one single-key `del` per member, the family key last), then a `del` of the access key (a no-op when the walk took it). Answers `false` when the token names no session (no `adminId`: the access key is still deleted), `true` otherwise. Before it, a logout without the refresh cookie could delete only the access key and the refresh session lived to its cap (1 or 30 days). The account index is left alone (its fields carry their own TTL, and `revokeAllSessions` tolerates a stale one). Takes `Pick<SessionStore, 'hGetAll' | 'sMembers' | 'del'>`.
- **`session/revoke`: `revokeOtherSessions(store, keys, adminId, keepFamilyId): Promise<number>`.** Ends every session of an account except the login family `keepFamilyId` names, for "change my password, end my other sessions" from the resource service, which holds only the caller's access token (its `familyId` comes from `readAccessSession`). It shares one loop with `revokeAllSessions`, whose behaviour and command sequence are unchanged. Per index field it reads the refresh hash's `familyId` (one single-key `hGet`) and skips the kept family: neither revoked nor removed from the index. The index key is never deleted while a kept field remains (the revoked fields are removed one by one instead), and the bounded re-read for logins that landed meanwhile still applies, a kept session's rotation successor included. Fails closed: a field whose hash is gone or has no `familyId` is revoked, and so is every session when `keepFamilyId` matches none. Answers how many sessions it ended, kept ones not counted. Takes `Pick<SessionStore, 'hKeys' | 'hGet' | 'del' | 'hDel'>`.
- **`session/keygrip`: `KEYGRIP_ALGORITHM`** (`'sha512'`), the algorithm every service signs and verifies the refresh cookie with (`new Keygrip(keys, KEYGRIP_ALGORITHM)`). A name only: this package still does not depend on `keygrip`.
- **`db/schema`: `ADMIN_ID`** (`'1'`), the id of the singleton admin as text, the form session hashes, the account index and audit rows store. It is `'1'` because `admin.id` is `CHECK (id = 1)`; services no longer spell it themselves.

### Changed

- **The access hash carries `familyId`.** `createSession` and `rotateSession` (through the one writer they share) now write `{ ...claims, adminId, familyId }`: `familyId` is reserved like `adminId`, so a claim of that name never wins. `AccessSession` gains `familyId?: string`: optional, because an access hash minted by 0.1.0 lacks it (such hashes expire within 90 minutes, and `logoutAccessSession` ends only the access key of one). `familyId` is an opaque random uuid, not a credential. `readAccessSession` returns it with the rest of the hash, so a consumer that compared the whole hash with `{ adminId, ...claims }` sees one more field.
- **`@types/pg` moves from `devDependencies` to `dependencies`.** The emitted `db/createDatabase.d.mts` imports `pg`'s types (`Pool`), so every consumer needed `@types/pg` of its own to typecheck; the package is now self-sufficient on that. No change to the runtime: `@types/pg` is types only.
- Repo plumbing, **ships no change to `dist/`**: `test/integration/` proves `logoutAccessSession` on the real cluster (login, one rotation, logout from the access token, the refresh token no longer resolves, the family set gone, another login untouched) and `revokeOtherSessions` (three logins, one kept: the other two no longer resolve, the kept one still rotates and stays the only one indexed), and the contract table pins the new exports and the `@types/pg` dependency.

## [0.1.0] - 2026-11-27

The first version of the package. It is released as the tag `v0.1.0`; the owner publishes it with `yarn upload` and approves it with 2FA.

### Added

- **`@thedoctorweb_agency/qpanel-common/encryption/masterKeyRing`**: `readMasterKeyRing(path)`, `parseMasterKeyRing(text)`, `addMasterKeyVersion(ring, random?)`, `serializeMasterKeyRing(ring)`, `MasterKeyError`, `MASTER_KEY_LENGTH`, and the `MasterKeyRing` and `RandomBytes` types. The master key file is JSON `{ "current": <n>, "keys": { "<n>": "<base64 of 32 bytes>" } }`. The reader refuses a symlink, a non-regular file, any group or other permission bit, malformed JSON, a `current` that is not a positive integer, a version that is not a canonical positive integer, a key that is not canonical base64 of exactly 32 bytes, and a `current` with no key. Errors never carry key material.
- **`@thedoctorweb_agency/qpanel-common/encryption/secretCipher`**: `encryptSecret(ring, { id, purpose, plaintext }, random?)`, `decryptSecret(ring, { id, purpose }, row)`, `rewrapSecret(ring, { id, purpose }, row, random?)`, `SecretInputError`, `SecretDecryptionError`, `SECRET_PURPOSES`, `MAX_SECRET_PLAINTEXT_BYTES`, and the `EncryptedSecret`, `SecretBinding`, `SecretToEncrypt` and `SecretPurpose` types (ADR-007). AES-256-GCM envelope encryption: a fresh data key and a random 96-bit IV per value, the data key wrapped under the ring's current master key, the row id and purpose (and, for the data key, the key version) bound into the AAD of both layers. The stored layout is `qpanel-secret-v1`, pinned by a known-answer test computed outside this code. Every decryption failure is one `SecretDecryptionError` with one message.

- **`@thedoctorweb_agency/qpanel-common/db/schema`**: the `Database` interface (one table type per table of `qpanel-db-setup`'s migrations, keys in camelCase; `Generated<>` for defaulted columns, `GeneratedAlways<string>` for the `audit_event` identity, JSON columns read as objects and written as text, `date` as `YYYY-MM-DD` text), the table interfaces (`AdminTable` … `SubdomainAppDatabaseTable`), `DATABASE_SCHEMA`, and the four enums as constants and union types (`ENVIRONMENTS` / `Environment`, `DB_ENGINES` / `DbEngine`, `DB_TOPOLOGIES` / `DbTopology`, `INVOICE_FREQUENCIES` / `InvoiceFrequency`). **Billing** (ADR-019, migration `20261127001800-billing-fields`): `DomainTable` has `priceCents` (the amount of each invoice, in euro cents; EUR is the only currency, so there is no `currency`), `invoiceFrequency` and `paymentTermsDays` (defaults `annual` and 30); `ServiceTable` has the same three, all nullable, all `null` or all set.
- **`@thedoctorweb_agency/qpanel-common/db/createDatabase`**: `createDatabase({ connectionString, max?, applicationName?, onPoolError? })` (a Kysely instance over a `pg` pool, with `WithSchemaPlugin('qpanel')` and `CamelCasePlugin`, nested `jsonb` keys untouched), `createPool(options)`, `createDatabaseFromDialect(dialect)` (the same plugins over any dialect, for tests that compile queries over `DummyDriver`), `DatabaseConfigError`, and the `DatabaseOptions` type. The pool keeps a `date` as the text PostgreSQL sent. An option error carries a fixed message, never the connection string. First **runtime dependencies**: `kysely` and `pg` (`@types/pg` is a dev dependency).

- **`@thedoctorweb_agency/qpanel-common/catalogues/roles`** (browser-safe, no `node:` import): the role catalogues of the four engines as readonly arrays (`MONGODB_ROLES` with its `MONGODB_DATABASE_ROLES` / `MONGODB_ADMIN_ROLES` split, `POSTGRES_ROLES` with `POSTGRES_ATTRIBUTES` / `POSTGRES_MEMBERSHIPS`, `MYSQL_PRIVILEGES` with `MYSQL_GLOBAL_PRIVILEGES` (the ones `GRANT` takes on `*.*` only), `REDIS_ACL_EXAMPLES`, and `ROLE_CATALOGUES` by engine), `checkRoles(engine, roles)` (`{ known, unknown }`: free entries are allowed, the UI warns for `unknown`), `parseMongoRole(entry)` (`role` or `role@db`) and `isRedisAclRule(rule)` (one non-blank line), and the `RoleCheck` and `MongoRole` types. ESLint (`no-restricted-imports`, `no-restricted-globals` on `src/catalogues/` and `src/connection/`) and `test/browserSafe.test.mts` fail the day a Node import or global appears there.
- **`@thedoctorweb_agency/qpanel-common/connection/outputs`** and **`.../connection/types`** (browser-safe, no `node:` import): `buildConnectionOutputs(input)` builds, from a plain description of the instance, its nodes, the database, the user and `password: string | null`, every output of plan section 5 for MongoDB, PostgreSQL, MySQL and Redis: URIs, CLI commands, env blocks, driver snippets, JDBC URLs and create scripts (`ConnectionOutput[]`, ids stable masked or revealed). A `null` password writes the fixed `MASK` (`********`) everywhere, never a part of the secret. Each value is escaped for the place it lands (percent-encoding, POSIX shell, JSON string, PostgreSQL and MySQL literals and identifiers, libpq DSN, `redis-cli` words) and tested with hostile text. Input it cannot write safely throws `ConnectionInputError`, whose message names the field and never the value. Also the `ConnectionInput`, `InstanceDescription`, `NodeDescription`, `UserDescription`, `ConnectionOutput`, `OutputKind` and `OutputLanguage` types. The MySQL create script reads the instance param `noBackslashEscapes` (boolean, default `false`): when `true` it stops doubling backslashes in its string literals, because a server with `NO_BACKSLASH_ESCAPES` in its `sql_mode` reads them literally; every other output is unchanged. The Redis create script of a `cluster` topology starts with a comment that the ACL must be applied on every node (ACLs are per node), and that of a `sentinel` topology with one that says the master and every replica. The MongoDB create script makes the user in its authentication database and makes no collection: when a database is named, its last line is one fixed comment (no value in it) that MongoDB creates the database with the application's first write. The seven modules behind them (`escape`, `resolve`, `output` and one per engine) are internal, not in `exports`.

- **`@thedoctorweb_agency/qpanel-common/session/*`** (ten modules: `keyspace`, `lifecycle`, `sessionData`, `revoke`, `rateLimit`, `oneShotTokens`, `keygrip`, `lifetime`, `digest`, `errors`): the Redis-backed session, token and rate-limit helpers, ported from the blueprint's `marketplace-common` and cut to one tier and one singleton admin. The Redis client is an argument (a structural `SessionStore`), not a dependency. `createKeyspace(REDIS_KEY)` builds every key (digests of prefixed tokens, never raw tokens; `assertRedisPrefix` refuses any shape but `qpanel_<dev|staging|prod>:` and, for tests, `test:` segments). `createSession`, `resolveRefreshSession` and `rotateSession` implement login and the one-shot rotation: a 30 to 90 minute access token, an absolute cap of 1 day or 30 days (`rememberMe === true` only) measured from the original login, a rotation claim (`INCR`) so two simultaneous refreshes cannot both rotate, a tombstone per consumed token, a 10 second grace window, reuse detection that revokes the whole lineage, and a per-account session index with a TTL per field (`HEXPIRE`, Redis 7.4 or later). `logoutSession`, `revokeAllSessions` and `revokeSessionFamily` revoke. `RATE_LIMITS` and `assertUnderRateLimit` (login per IP and per email, refresh per token and per lineage, `revealSecret` 30 a minute, setup, email change). `issueSetupToken` / `checkSetupToken` (ADR-008) and `issueEmailChangeToken` / `readEmailChangeToken` (ADR-009). The Keygrip key set wrapped under `KEYGRIP_KEK` (`readKek`, `readKeygrip`, `seedKeygrip`, `rotateKeygrip`, `retireKeygrip`, `assertRedisNamespace`). Every command takes one key, so a three-master cluster never answers `CROSSSLOT`; every key has a TTL except the wrapped Keygrip record. The README, section "Sessions", has the key shapes and the map of which `@axiumine/koa-utils` modules qPanel can use as is and which it must replace.

### Changed

- **License: `AGPL-3.0-or-later`** (ADR-018, the same as `@axiumine/koa-utils`). `package.json` `license` says it and the full text of the AGPL-3.0 is in `LICENSE`, which npm puts in the tarball. The package stays private (`"access": "restricted"`). The Qodana license rule keys on the new license.

- **`CHANGELOG.md` is in the tarball**: `files` is `["dist", "CHANGELOG.md"]`, so a consumer reads what changed between versions from `node_modules` (npm puts `package.json`, `README.md` and `LICENSE` there on its own, and not the changelog). The tarball holds `dist/`, those four files and nothing else.
- Repo plumbing, **ships no change to `dist/`**: the repo is now a real TypeScript package (it was a placeholder README). `package.json` (`type: module`, `.mts` sources built to `dist/` as `.mjs` + `.d.mts`, per-module `exports`, `engines.node` `^26.13.1`, Yarn 4.18.1, `"license": "AGPL-3.0-or-later"`, see the License entry above), `.yarnrc.yml` (three settings), strict `tsconfig`, ESLint 10 flat config, Prettier, Vitest 5 with 100% coverage on four metrics and `scripts/coverage-audit.mjs`, Stryker 10 with a break threshold of 100, the contract suite (`yarn test:contract`), vendored Semgrep rules plus qPanel's own, and the Qodana configuration. Every gate the existing `.githooks/` and `.github/workflows/gates.yml` run is now armed.
- Repo plumbing, **ships no change to `dist/`**: `redis` 6 as a **dev dependency** (the integration tests), `test/integration/` (the session helpers against a real 3-master Redis cluster as `qpanel_dev` under `qpanel_dev:test:<run id>:`; included in the coverage and mutation configs), `test/support/` (the Redis test helpers and a logging in-memory store), and a throwaway three-master Redis 8.10.3 cluster in `.github/workflows/gates.yml` (the digest pinned in `qpanel-db-setup`).
