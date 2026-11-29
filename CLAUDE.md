# qpanel-common

`@thedoctorweb_agency/qpanel-common`: qPanel's shared library, a **private** npm package. Building blocks only; nothing here
listens on a port, reads an environment variable or logs. The one datastore it talks to, Redis, arrives as an argument.

**Read the parent first**: `../../CLAUDE.md` (workspace rules: stack, git flow, secrets, registry, CI). This file holds only the
traps of this repo. The reference project is the blueprint's `BEs/marketplace-common`; when this file is silent, do what it does.

| Need | File |
|---|---|
| import paths, the encryption API, the master key file, the session helpers and their Redis key shapes, commands | [`README.md`](./README.md) |
| why secrets are encrypted in the application | parent `docs/adr/ADR-007-envelope-encryption-in-the-application.md`, `docs/security.md` |
| what changed in each release | [`CHANGELOG.md`](./CHANGELOG.md) |

Contents: `src/encryption/` (the master key ring and the secret cipher), `src/db/` (the `Database` type and the Kysely factory), `src/auth/` (the email and password rules), `src/catalogues/` (role catalogues), `src/connection/` (connection strings and create scripts) `src/session/` (Redis-backed sessions, tokens, rate limits, the Keygrip key set) and `src/observability/` (the services' Sentry options and event scrubber).

## Hard rules

⚠️ **A published release is the only way an edit here reaches a consumer.** Bump, changelog, merge, push `main`, then push the
tag `v<version>`: `.github/workflows/release.yml` publishes it with npm trusted publishing (parent ADR-027). Then move each
consumer's range. Never `yarn link`, `file:`, `portal:`, `cp` or `rsync` a build into a consumer. The package is private
(`"access": "restricted"`). Publish when a consumer needs the change, by tag only, never `npm publish` or `npm stage publish`
by hand.

⚠️ **Never run `yarn test:mutation` / `stryker` by hand.** `pre-push` and CI are its callers. Reproduce a survivor by applying
the mutant to the source by hand and running `yarn test`.

⚠️ **The stored format is permanent.** Every `secret` row in every database was written with the layout in
`src/encryption/secretCipher.mts`: the AAD strings (`qpanel-secret-v1`, `value`, `dek`), the `iv ‖ ciphertext ‖ tag` wrapped data
key, the 12-byte IVs, the 16-byte tags. Changing any byte is a data migration with an ADR, never an edit. The known-answer test in
`test/secretCipher.test.mts` was computed outside this code with plain `node:crypto`; it must keep passing, and it is never
regenerated from `encryptSecret`.

⚠️ **`src/db/schema.mts` mirrors the migrations of `qpanel-db-setup`, which win when they disagree.** A new table or column there
is a change here in the same piece of work. A `date` column is typed `string` on purpose, and `createPool` is what makes that true
(a type parser that keeps `date` as text): never type it `Date` and never build a pool for the `Database` type without it.
`createDatabase` and `createPool` never put the connection string (it holds the password) in an error: the message is fixed and
the cause is not chained.

⚠️ **`src/auth/`, `src/catalogues/` and `src/connection/` are browser-safe (ADR-010).** They ship to the SPA: no `node:` import, no Node builtin, no
package, no Node global (`Buffer`, `process`). ESLint (`eslint.config.js`) and `test/browserSafe.test.mts` (which also follows the
imports, type-only ones excepted) fail on it. Do not widen either lock; write the function without Node.

⚠️ **`src/connection/` writes text that a shell, a SQL server, a URI parser or `redis-cli` will read, so every value goes through the
escaper of the place it lands** (`escape.mts`). Never interpolate a user name, a password, a database, a host pattern or a role into
a template by hand. A new output means a new case in the hostile-text tests (`HOSTILE_TEXTS` in `test/support/connection.mts`), which
run the shell outputs through `bash`, the snippets through a fake driver and the SQL through a statement splitter, not a string
comparison. A privilege or ACL rule the catalogue does not accept is counted in a comment, never written. `password: null` writes the
fixed `MASK`, never a part of the secret, and `ConnectionInputError` never quotes a value.

⚠️ **`src/session/` never touches a raw token key and never issues a multi-key command.** Every key comes from `createKeyspace` (`keyspace.mts`),
built from the **digest of the prefixed token**; a key built by hand, or a raw `access:<uuid>` key, is a bug (the koa-utils middleware reads raw
keys and the `id` field, which is why the services write their own handlers: README, "Sessions"). One command, one key: no `DEL a b`,
no `MULTI`, no Lua. A key that must move together with another gets a hash tag and goes in `keyspace.mts`. Every key has a TTL except the
wrapped Keygrip record; a new key without one is a bug. Plaintext tokens, digests and keys are never in an error message (`errors.mts`: fixed
messages). `Math.random` is banned: the clock, the uuids and the lifetime are injected (`SessionEnv`), as is the randomness of the one-shot
tokens and of Keygrip.

⚠️ **The session tests have two layers, and both are gates.** `test/session*.test.mts` run over `test/support/fakeRedis.mts` (a logging in-memory
store: they assert the exact command sequence, which is the security content: the order of the tombstone, the deletions and the index
write) and `test/integration/` runs the same helpers against a real 3-master cluster as `qpanel_dev` under `qpanel_dev:test:<run id>:` (the
helper `test/support/redis.mts` refuses any other user and deletes only the keys it saw: the ACL has no `SCAN`). A test never writes outside
that prefix. Without the Redis variables (`env.example`) the integration tests, and so `yarn test:cov`, fail.

⚠️ **No data in errors, logs or messages.** Not the plaintext, not a key, not an id, not a parser's excerpt (`JSON.parse` quotes
the text around a failure, and for the master key file that text is a key: the message is fixed and the cause is not chained).
`semgrep/custom.yml` and the tests check it.

⚠️ **One error for every decryption failure.** `SecretDecryptionError` has one message whatever went wrong (wrong key, wrong id,
tampered byte, wrong length, missing key version). Never say which layer failed.

⚠️ **Randomness is injected, never global.** `encryptSecret`, `rewrapSecret` and `addMasterKeyVersion` take an optional `random`
(`node:crypto`'s `randomBytes` by default). Tests pass a scripted one; no test stubs a global. `Math.random` is banned (ESLint and
semgrep). The order of the draws (data key, value IV, wrap IV) is part of the known-answer test.

⚠️ **Equivalent mutants.** A mutant no test can tell apart from the original gets a `// Stryker disable next-line <Mutator>: <why>`
with the argument next to it, as for `authTagLength` in `open()` (Node 25+ refuses a short GCM tag with or without the option).
Never write `ignoreStatic`, never exclude a file in `stryker.config.mjs`, never lower `thresholds.break`. Prefer to restructure the
code so the mutant does not exist: a redundant guard is an equivalent mutant waiting to happen, and an explicit `'utf8'` argument is
one too (Node treats an unknown encoding name as utf8).

⚠️ **The `exports` map is exhaustive and has no `.` entry.** A file compiled into `dist/` but missing from `exports` is not
importable by consumers; `yarn test:contract` fails on it, and on any change to the public API of a module (the table in
`test/contract/exports.test.mts`). A module that is internal goes in that file's `INTERNAL_MODULES`.

⚠️ **`.mts` sources import each other with `.mjs` specifiers** (NodeNext), and the tests import the sources with `.mts`.
`tsconfig.json` compiles `src/` only; `yarn typecheck` (`tsconfig.test.json`) is the one that reads `test/` and the vitest configs.

⚠️ **The master key file is read with `lstat`, then `O_NOFOLLOW`.** A symlink, a non-regular file or any group/other permission bit is
refused. Tests make their files under `os.tmpdir()` and remove them; none uses a real key.

⚠️ **`semgrep` is native here, not the blueprint's Docker image**, and the trivy gate needs a writable cache: if
`~/.cache/trivy/db` is owned by root, run it with `TRIVY_CACHE_DIR` pointing elsewhere.

⚠️ **The Qodana gate needs `QODANA_TOKEN` in this repo's `.env`** (see `env.example`). Without it `pre-commit` and `pre-push` block;
`SKIP_QODANA=1` skips that gate only, and says so. Never read or print `.env`.

⚠️ **A linked worktree needs no env file of its own** (parent ADR-029): when it has no `.env`, the hooks, `qodana.sh` and the tests
read the one of this repo's main working tree (`.githooks/env-file.sh`, `test/support/borrowedEnv.mts`). Nothing is copied, and a
file in the worktree wins.

## Version control

Parent rules apply: never commit on `main`, branch `git switch -c <type>/<slug>`, commit with `<type>(<scope>): <subject>` (AI commits
start with 🤖, no `Co-Authored-By` trailer), merge `--ff-only`, push `main` over HTTPS with `gh` as the credential helper, delete the
branch. Two spaces, no semicolons, single quotes, `printWidth` 129, `trailingComma` none; shell scripts and hooks stay tab-indented.
Everything is English. Node `^26.13.1`, Yarn 4.18.1.
