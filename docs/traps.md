# qpanel-common: traps

The traps of this repo, by task. `CLAUDE.md` lists the few rules that apply to every change; open the section a task needs before you start it.

- [Layout](#layout)
- [Releases](#releases)
- [Encryption](#encryption)
- [Database types](#database-types)
- [Browser-safe modules](#browser-safe-modules)
- [Connection strings](#connection-strings)
- [Sessions](#sessions)
- [Errors and logs](#errors-and-logs)
- [Running the tests](#running-the-tests)
- [Mutation gate](#mutation-gate)
- [Exports and modules](#exports-and-modules)
- [Tooling](#tooling)

## Layout

The reference project is the blueprint's `BEs/marketplace-common`; when this file is silent, do what it does.

`src/encryption/` (the master key ring and the secret cipher), `src/db/` (the `Database` type and the Kysely factory), `src/auth/` (the email and password rules), `src/catalogues/` (role catalogues), `src/connection/` (connection strings and create scripts), `src/http/` and `src/audit/` (the caller of a request and the audit row, server only), `src/session/` (Redis-backed sessions, tokens, rate limits, the Keygrip key set) and `src/observability/` (the services' Sentry options and event scrubber).

Building blocks only; nothing here listens on a port, reads an environment variable or logs. The one datastore it talks to, Redis, arrives as an argument.

## Releases

⚠️ **The release runs no test (parent ADR-096).** Tag the commit a pull request left on `main`: the gates fail unless the tagged
tree is the head of a merged pull request whose `gates` check passed, with a coverage report a pull request run kept for it,
and GitHub keeps that report for 90 days. A tag that fails this check is burnt: fix through a pull request, bump the version.

⚠️ **A published release is the only way an edit here reaches a consumer.** Bump, changelog, merge, push `main`, then push the
tag `v<version>`: `.github/workflows/release.yml` publishes it with npm trusted publishing (parent ADR-027). Then move each
consumer's range. Never `yarn link`, `file:`, `portal:`, `cp` or `rsync` a build into a consumer. The package is **public**
(`"access": "public"`, parent ADR-045): all it ships is readable by anyone. Publish when a consumer needs the change, by tag only, never `npm publish` or `npm stage publish`
by hand.

## Encryption

⚠️ **The stored format is permanent.** Every `secret` row in every database was written with the layout in
`src/encryption/secretCipher.mts`: the AAD strings (`qpanel-secret-v1`, `value`, `dek`), the `iv ‖ ciphertext ‖ tag` wrapped data
key, the 12-byte IVs, the 16-byte tags. Changing any byte is a data migration with an ADR, never an edit. The known-answer test in
`test/secretCipher.test.mts` was computed outside this code with plain `node:crypto`; it must keep passing, and it is never
regenerated from `encryptSecret`.

⚠️ **One error for every decryption failure.** `SecretDecryptionError` has one message whatever went wrong (wrong key, wrong id,
tampered byte, wrong length, missing key version). Never say which layer failed.

⚠️ **Randomness is injected, never global.** `encryptSecret`, `rewrapSecret` and `addMasterKeyVersion` take an optional `random`
(`node:crypto`'s `randomBytes` by default). Tests pass a scripted one; no test stubs a global. `Math.random` is banned (ESLint and
semgrep). The order of the draws (data key, value IV, wrap IV) is part of the known-answer test.

⚠️ **The master key file is opened once, with `O_NOFOLLOW`, and every check is made on that descriptor (`fstat`).** A symlink (`ELOOP`), a
non-regular file (a named pipe is not waited for: `O_NONBLOCK`), a file owned by another user or any group/other permission bit is
refused, and the descriptor is closed whatever happens. Never check the path first and open it after: that is the swap a link or another
file wins. Tests make their files under `os.tmpdir()` and remove them; none uses a real key.

## Database types

⚠️ **`src/db/schema.mts` mirrors the migrations of `qpanel-db-setup`, which win when they disagree.** A new table or column there
is a change here in the same piece of work. A `date` column is typed `string` on purpose, and `createPool` is what makes that true
(a type parser that keeps `date` as text): never type it `Date` and never build a pool for the `Database` type without it.
`createDatabase` and `createPool` never put the connection string (it holds the password) in an error: the message is fixed and
the cause is not chained.

## Browser-safe modules

⚠️ **`src/auth/`, `src/catalogues/` and `src/connection/` are browser-safe (ADR-010).** They ship to the SPA: no `node:` import, no Node builtin, no
package, no Node global (`Buffer`, `process`). ESLint (`eslint.config.js`) and `test/browserSafe.test.mts` (which also follows the
imports, type-only ones excepted) fail on it. Do not widen either lock; write the function without Node.

## Connection strings

⚠️ **`src/connection/` writes text that a shell, a SQL server, a URI parser or `redis-cli` will read, so every value goes through the
escaper of the place it lands** (`escape.mts`). Never interpolate a user name, a password, a database, a host pattern or a role into
a template by hand. A new output means a new case in the hostile-text tests (`HOSTILE_TEXTS` in `test/support/connection.mts`), which
run the shell outputs through `bash`, the snippets through a fake driver and the SQL through a statement splitter, not a string
comparison. A privilege or ACL rule the catalogue does not accept is counted in a comment, never written. `password: null` writes the
fixed `MASK`, never a part of the secret, and `ConnectionInputError` never quotes a value.

⚠️ **A key path with `%` never goes by `ssh -i`.** `ssh` checks that a `-i` file exists before it expands `%`, so `-i 'a%%b'` is
dropped with a warning, and `-i 'a%b'` stops the run (`unknown key`). Both the command (`-o IdentityFile=`) and the config block
write `%%`, and `test/connectionSsh.test.mts` asks the real `ssh` which file it opens.

⚠️ **A user name with `\` or `$`, the target's or a jump's, is never written on a command line.** OpenSSH 10.6 refuses both
characters there, and `ssh` hands a `-J` jump to a shell, so no escaping is right for every version: the command goes by the config alias (`SHELL_READ` in
`ssh.mts`). The default node order is pinned by the digests of `test/connectionDefaultNodes.test.mts` (parent ADR-034).

## Sessions

⚠️ **`src/session/` never touches a raw token key and never issues a multi-key command.** Every key comes from `createKeyspace` (`keyspace.mts`),
built from the **digest of the prefixed token**; a key built by hand, or a raw `access:<uuid>` key, is a bug (the koa-utils middleware reads raw
keys and the `id` field, which is why the services write their own handlers: README, "Sessions"). One command, one key: no `DEL a b`,
no `MULTI`, no Lua. A key that must move together with another gets a hash tag and goes in `keyspace.mts`. Every key has a TTL except the
wrapped Keygrip record; a new key without one is a bug. Plaintext tokens, digests and keys are never in an error message (`errors.mts`: fixed
messages). `Math.random` is banned: the clock, the uuids and the lifetime are injected (`SessionEnv`), as is the randomness of the one-shot
tokens and of Keygrip.

⚠️ **The Keygrip record changes only by compare-and-set** (`commitKeygrip`): claim the next version with `SET NX`, read again,
write, `DEL` the claim. Without `MULTI` or Lua that order is the whole guarantee: a new command that writes the record goes
through it, never through `writeKeygrip`. `watchKeygrip` and `createKeygripRing` (or `keygripSigningOrder`) go together: a signer that skips the order
signs with a key its siblings have not read yet.

⚠️ **A session hash is signed, and `readSessionHash` is the only door it is read through** (S-01, ADR-053). `createKeyspace(prefix, sessions)` takes the signer (a
service that writes, from `SESSION_SIGNING_KEY`) or the verifier (one that only reads, from `SESSION_VERIFY_KEY`) and carries it; `writePair` signs both hashes with `keys.sessions.seal(key, fields)`, and a read is
`keys.sessions.open(key, hash)`, which answers `{}` for a hash that is unsigned, changed or under another key. Only a `SigningKeyspace` reaches `createSession` and `rotateSession`. A new function that reads a session with `hGetAll` by hand skips the check: do not write one (the
revoke helpers that use `hGet` on a refresh hash only decide what to *delete*, which a Redis writer could do anyway). A claim cannot be named `sig`. The
test helpers `seedSealed` and `unsealed` (`test/support/sessionKeys.mts`) seed and read a session as a service does; `seedHash` writes the hash of a forger.

⚠️ **The session tests have two layers, and both are gates.** `test/session*.test.mts` run over `test/support/fakeRedis.mts` (a logging in-memory
store: they assert the exact command sequence, which is the security content: the order of the tombstone, the deletions and the index
write) and `test/integration/` runs the same helpers against a real 3-master cluster as `qpanel_dev` under `qpanel_dev:test:<run id>:` (the
helper `test/support/redis.mts` refuses any other user and deletes only the keys it saw: the ACL has no `SCAN`). A test never writes outside
that prefix. Without the Redis variables (`env.example`) the integration tests, and so `yarn test:cov`, fail.

## Errors and logs

⚠️ **No data in errors, logs or messages.** Not the plaintext, not a key, not an id, not a parser's excerpt (`JSON.parse` quotes
the text around a failure, and for the master key file that text is a key: the message is fixed and the cause is not chained).
`semgrep/custom.yml` and the tests check it.

## Running the tests

- The integration tests (`test/integration/`) need the Redis variables of `env.example`; without them they, and so `yarn test:cov`, fail (see also [Sessions](#sessions)).
- In a linked worktree with no `.env`, the tests read the main working tree's one through `test/support/borrowedEnv.mts`, and the hooks through `.githooks/env-file.sh` (parent ADR-029). Nothing is copied, and a file in the worktree wins.
- `yarn typecheck` (`tsconfig.test.json`) is the one that reads `test/` and the vitest configs.
- ⚠️ The property tests (`test/property/*.property.test.ts`, fast-check) are `.ts`, not `.mts`, and each imports `fc from 'fast-check'`: OpenSSF Scorecard's Fuzzing check detects nothing else. `yarn test` and `yarn test:cov` run them; the mutation config does not (random inputs must not decide a mutant). A failure prints its seed and counterexample.
- Reproduce a mutation survivor by applying the mutant to the source by hand and running `yarn test`.

## Mutation gate

⚠️ **Equivalent mutants.** A mutant no test can tell apart from the original gets a `// Stryker disable next-line <Mutator>: <why>`
with the argument next to it, as for `authTagLength` in `open()` (Node 25+ refuses a short GCM tag with or without the option).
Never write `ignoreStatic`, never exclude a file in `stryker.config.mjs`, never lower `thresholds.break`. Prefer to restructure the
code so the mutant does not exist: a redundant guard is an equivalent mutant waiting to happen, and an explicit `'utf8'` argument is
one too (Node treats an unknown encoding name as utf8).

## Exports and modules

⚠️ **The `exports` map is exhaustive and has no `.` entry.** A file compiled into `dist/` but missing from `exports` is not
importable by consumers; `yarn test:contract` fails on it, and on any change to the public API of a module (the table in
`test/contract/exports.test.mts`). A module that is internal goes in that file's `INTERNAL_MODULES`.

⚠️ **`.mts` sources import each other with `.mjs` specifiers** (NodeNext), and the tests import the sources with `.mts`.
`tsconfig.json` compiles `src/` only; `yarn typecheck` (`tsconfig.test.json`) is the one that reads `test/` and the vitest configs.

## Tooling

⚠️ **`semgrep` is native here, not the blueprint's Docker image**, and the trivy gate needs a writable cache: if
`~/.cache/trivy/db` is owned by root, run it with `TRIVY_CACHE_DIR` pointing elsewhere.
