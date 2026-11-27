# qpanel-common

qPanel shared library: DB types, encryption, session helpers, connection builders.

`@thedoctorweb_agency/qpanel-common` is a **private** npmjs package, consumed by the four services and the admin SPA of qPanel. It
has no runtime dependency: everything is built on `node:crypto` and `node:fs`. Nothing here listens on a port, reads an
environment variable or logs.

> **Status (0.1.0, unreleased):** one module so far, the envelope encryption of the `secret` table. DB types, session and
> rate-limit helpers and connection-string builders land here as the phases that need them arrive.

## Modules

Each module is its own `exports` entry. There is no root entry: import the module you need.

| Import | What |
|---|---|
| `@thedoctorweb_agency/qpanel-common/encryption/masterKeyRing` | read, validate, extend and serialize the master key file |
| `@thedoctorweb_agency/qpanel-common/encryption/secretCipher` | encrypt, decrypt and re-wrap one stored secret |

## Encryption (ADR-007)

```ts
import { readMasterKeyRing } from '@thedoctorweb_agency/qpanel-common/encryption/masterKeyRing'
import { decryptSecret, encryptSecret, rewrapSecret } from '@thedoctorweb_agency/qpanel-common/encryption/secretCipher'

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
  UTF-8 bytes. `purpose` is `'db_account.password'` or `'app_database_user.password'`.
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

Node 26.13.1 (`.nvmrc`), Yarn 4.18.1 through corepack. Arm the git hooks once per clone with `./scripts/bootstrap.sh` from the
parent workspace (a fresh `yarn install` also does it).

| Command | What |
|---|---|
| `yarn lint` / `yarn lint:check` | ESLint + Prettier, fixing / checking |
| `yarn typecheck` | `tsc` over `src/`, `test/` and the vitest configs |
| `yarn test:cov` | unit tests, 100% on statements, branches, functions and lines, then `scripts/coverage-audit.mjs` |
| `yarn test:contract` | builds `dist/` and checks the `exports` map and the public API of the built files |
| `yarn semgrep:ci` | SAST with the vendored rules in `semgrep/` (native `semgrep`) |
| `yarn test:mutation` | Stryker, mutation score 100. **Never by hand**: `pre-push` and CI run it |

The gates are the same in `.githooks/` and in `.github/workflows/gates.yml`. Never lower a threshold or remove a gate.

## Releasing

A change here reaches a consumer only as a published version: bump `version`, update `CHANGELOG.md`, merge, tag, `yarn upload`
(= `npm stage publish --registry=https://registry.npmjs.org/`), the owner approves the staged release with 2FA, then each
consumer's range moves. Never `yarn link`, `file:`, `portal:` or a copied build. Registry and credentials: the parent
workspace's `CLAUDE.md`, section "Package registry".
