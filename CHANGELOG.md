# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

What "notable" means for a published library: an entry earns a place here if it changes what a consumer sees: an `exports` entry, an exported symbol, a runtime behaviour. Repo plumbing that never reaches the tarball (`files` is `["dist"]`) is recorded under the release it landed in, marked as shipping no change to `dist/`.

## [0.1.0] - Unreleased

The first version of the package. Not published yet: the release steps (changelog, tag, `yarn upload`, the owner's 2FA approval) are the owner's.

### Added

- **`@thedoctorweb_agency/qpanel-common/encryption/masterKeyRing`**: `readMasterKeyRing(path)`, `parseMasterKeyRing(text)`, `addMasterKeyVersion(ring, random?)`, `serializeMasterKeyRing(ring)`, `MasterKeyError`, `MASTER_KEY_LENGTH`, and the `MasterKeyRing` and `RandomBytes` types. The master key file is JSON `{ "current": <n>, "keys": { "<n>": "<base64 of 32 bytes>" } }`. The reader refuses a symlink, a non-regular file, any group or other permission bit, malformed JSON, a `current` that is not a positive integer, a version that is not a canonical positive integer, a key that is not canonical base64 of exactly 32 bytes, and a `current` with no key. Errors never carry key material.
- **`@thedoctorweb_agency/qpanel-common/encryption/secretCipher`**: `encryptSecret(ring, { id, purpose, plaintext }, random?)`, `decryptSecret(ring, { id, purpose }, row)`, `rewrapSecret(ring, { id, purpose }, row, random?)`, `SecretInputError`, `SecretDecryptionError`, `SECRET_PURPOSES`, `MAX_SECRET_PLAINTEXT_BYTES`, and the `EncryptedSecret`, `SecretBinding`, `SecretToEncrypt` and `SecretPurpose` types (ADR-007). AES-256-GCM envelope encryption: a fresh data key and a random 96-bit IV per value, the data key wrapped under the ring's current master key, the row id and purpose (and, for the data key, the key version) bound into the AAD of both layers. The stored layout is `qpanel-secret-v1`, pinned by a known-answer test computed outside this code. Every decryption failure is one `SecretDecryptionError` with one message.

- **`@thedoctorweb_agency/qpanel-common/db/schema`**: the `Database` interface (one table type per table of `qpanel-db-setup`'s migrations, keys in camelCase; `Generated<>` for defaulted columns, `GeneratedAlways<string>` for the `audit_event` identity, JSON columns read as objects and written as text, `date` as `YYYY-MM-DD` text), the table interfaces (`AdminTable` … `SubdomainAppDatabaseTable`), `DATABASE_SCHEMA`, and the three enums as constants and union types (`ENVIRONMENTS` / `Environment`, `DB_ENGINES` / `DbEngine`, `DB_TOPOLOGIES` / `DbTopology`).
- **`@thedoctorweb_agency/qpanel-common/db/createDatabase`**: `createDatabase({ connectionString, max?, applicationName?, onPoolError? })` (a Kysely instance over a `pg` pool, with `WithSchemaPlugin('qpanel')` and `CamelCasePlugin`, nested `jsonb` keys untouched), `createPool(options)`, `createDatabaseFromDialect(dialect)` (the same plugins over any dialect, for tests that compile queries over `DummyDriver`), `DatabaseConfigError`, and the `DatabaseOptions` type. The pool keeps a `date` as the text PostgreSQL sent. An option error carries a fixed message, never the connection string. First **runtime dependencies**: `kysely` and `pg` (`@types/pg` is a dev dependency).

### Changed

- Repo plumbing, **ships no change to `dist/`**: the repo is now a real TypeScript package (it was a placeholder README). `package.json` (`type: module`, `.mts` sources built to `dist/` as `.mjs` + `.d.mts`, per-module `exports`, `engines.node` `^26.13.1`, Yarn 4.18.1, `"license": "UNLICENSED"` while the license is an open question), `.yarnrc.yml` (three settings), strict `tsconfig`, ESLint 10 flat config, Prettier, Vitest 5 with 100% coverage on four metrics and `scripts/coverage-audit.mjs`, Stryker 10 with a break threshold of 100, the contract suite (`yarn test:contract`), vendored Semgrep rules plus qPanel's own, and the Qodana configuration. Every gate the existing `.githooks/` and `.github/workflows/gates.yml` run is now armed.
