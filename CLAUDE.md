# qpanel-common

`@thedoctorweb_agency/qpanel-common`: qPanel's shared library, a **private** npm package, no port. Building blocks only: nothing here
listens, reads an environment variable or logs; Redis arrives as an argument. Reference: the blueprint's `BEs/marketplace-common`.

Workspace rules (git flow, secrets, gates, CI, registry) are in `../../CLAUDE.md`; not repeated here.

## Always

- ⚠️ A release is the only way an edit reaches a consumer: bump, changelog, merge, push `main`, push tag `v<version>`. Never `yarn link`, `file:`, `portal:`, `cp`, `rsync` or `npm publish` (docs/traps.md#releases).
- ⚠️ The stored secret format is permanent: never change a byte of `src/encryption/secretCipher.mts`'s layout; never regenerate its known-answer test (docs/traps.md#encryption).
- ⚠️ `src/auth/`, `src/catalogues/`, `src/connection/` are browser-safe: no `node:` import, no Node global, no package (docs/traps.md#browser-safe-modules).
- ⚠️ `src/connection/`: every value goes through the escaper of the place it lands, never interpolated by hand (docs/traps.md#connection-strings).
- ⚠️ `src/session/`: every key from `createKeyspace`, one command per key (no `MULTI`, no Lua), a TTL on each, no `Math.random` (docs/traps.md#sessions).
- ⚠️ No data in errors, logs or messages: no plaintext, key, id or parser excerpt (docs/traps.md#errors-and-logs).
- `src/db/schema.mts` mirrors `qpanel-db-setup`'s migrations, which win; a `date` column is `string` (docs/traps.md#database-types).

## Read before you

| You are about to | Read |
|---|---|
| use or extend the API (modules, sessions, credentials, commands) | [`README.md`](./README.md) |
| publish a release | [`README.md`](./README.md) "Releasing", `../../docs/packages-and-releases.md`, [traps](./docs/traps.md#releases) |
| touch `src/encryption/` or the master key | [traps](./docs/traps.md#encryption), `../../docs/secrets-and-auth-rules.md`, `../../docs/security.md`, `../../docs/adr/ADR-007-envelope-encryption-in-the-application.md` |
| change `src/db/` or add a table or column | [traps](./docs/traps.md#database-types), `../../docs/data-model.md` |
| change a `src/connection/` output | [traps](./docs/traps.md#connection-strings) |
| touch `src/session/` or its tests | [traps](./docs/traps.md#sessions), `../../docs/architecture.md` |
| write tests or fix a mutation survivor | [traps](./docs/traps.md#running-the-tests), [traps](./docs/traps.md#mutation-gate) |
| add, move or export a module | [traps](./docs/traps.md#exports-and-modules) |
| run gates, semgrep, trivy, hooks or CI | `../../docs/ci-and-hooks.md`, [traps](./docs/traps.md#tooling) |
| see what changed in a release | [`CHANGELOG.md`](./CHANGELOG.md) |
