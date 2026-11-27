# qpanel-common

qPanel shared library: DB types, encryption, session helpers, connection builders.

`@thedoctorweb_agency/qpanel-common` is a **private** npmjs package, consumed by the four services and the admin SPA of qPanel. It
has two runtime dependencies, `kysely` and `pg`, for `src/db/` alone: the encryption is built on `node:crypto` and `node:fs`.
Nothing here listens on a port, reads an environment variable or logs.

> **Status (0.1.0, unreleased):** the envelope encryption of the `secret` table, the Kysely database types and factory, the role
> catalogues, and the connection-string and create-script builders. Session and rate-limit helpers land here as the phases that
> need them arrive.

## Modules

Each module is its own `exports` entry. There is no root entry: import the module you need.

| Import | What |
|---|---|
| `@thedoctorweb_agency/qpanel-common/catalogues/roles` | role catalogues per engine, `checkRoles` (free entries allowed, `unknown` is a warning); browser-safe |
| `@thedoctorweb_agency/qpanel-common/connection/outputs` | `buildConnectionOutputs`: connection strings, CLI commands, env blocks, driver snippets and create scripts for the four engines; browser-safe |
| `@thedoctorweb_agency/qpanel-common/connection/types` | the input types, the output type, `ConnectionInputError` and `MASK`; browser-safe |
| `@thedoctorweb_agency/qpanel-common/db/schema` | the `Database` type (one table type per migrated table), the three enums as constants and types, the schema name |
| `@thedoctorweb_agency/qpanel-common/db/createDatabase` | `createDatabase`, `createPool`, `createDatabaseFromDialect`, `DatabaseConfigError` |
| `@thedoctorweb_agency/qpanel-common/encryption/masterKeyRing` | read, validate, extend and serialize the master key file |
| `@thedoctorweb_agency/qpanel-common/encryption/secretCipher` | encrypt, decrypt and re-wrap one stored secret |

## Database

```ts
import { createDatabase } from '@thedoctorweb_agency/qpanel-common/db/createDatabase'

const db = createDatabase({ connectionString: process.env.DATABASE_URL, max: 10, applicationName: 'qpanel-admin-resource' })
// -> Kysely<Database>, over a pg Pool, with WithSchemaPlugin('qpanel') and CamelCasePlugin.

const nodes = await db.selectFrom('dbInstanceNode').select(['idDbInstance', 'host', 'port']).where('position', '=', 0).execute()
// select "id_db_instance", "host", "port" from "qpanel"."db_instance_node" where "position" = $1

await db.destroy() // ends the pool
```

- The keys of `Database` are the camelCase of the tables (`dbInstanceNode`), and so are the columns (`idDbInstance`). Where this
  file and a migration disagree, the migration wins.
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

## Role catalogues

```ts
import { checkRoles } from '@thedoctorweb_agency/qpanel-common/catalogues/roles'

checkRoles('mongodb', ['readWrite@shop', 'myCustomRole']) // { known: ['readWrite@shop'], unknown: ['myCustomRole'] }
```

- A catalogue is advice: a free entry is allowed, and the form shows a warning for each `unknown`. Entries match as written, case
  included.
- MongoDB entries are `role` or `role@db`; the role part is checked against the catalogue, the database part only for shape
  (`parseMongoRole`: no second `@`, none of `/ \ . " $ * < > : | ?`, no space). PostgreSQL entries are attributes (`LOGIN`) or
  predefined roles (`pg_monitor`), MySQL entries are privileges (`ALL PRIVILEGES`). Redis is one ACL rule string: anything that is
  a single non-blank line is `known` (`isRedisAclRule`).
- The module, like the connection builders, runs in the browser (ADR-010): no `node:` import and no Node global, enforced by ESLint
  and `test/browserSafe.test.mts`.

## Connection strings and create scripts

```ts
import { buildConnectionOutputs } from '@thedoctorweb_agency/qpanel-common/connection/outputs'

// Before the reveal: every output that holds the password carries the fixed mask `********` in its place.
const masked = buildConnectionOutputs({ instance, nodes, database, user, password: null })
// After `revealSecret`: the same ids, with the password in each place it goes.
const revealed = buildConnectionOutputs({ instance, nodes, database, user, password })
```

The input is a plain description (`ConnectionInput`): the instance (`engine`, `topology`, `replicaSetName`, `tls`, `srvHost`,
`params`), its `nodes` (`host`, `port`, `position`), the `database` (`null` for a management account), the `user` (`username`,
`hostPattern`, `roles`, `authDatabase`) and `password`. The output is a list of `{ id, kind, language, label, text, secret }`. The
ids are stable and the same masked or revealed, so the SPA builds once, calls `revealSecret`, and builds again. `secret` is `false`
only for the output that never holds the password (`mongodb.mongosh-flags`, which asks for it).

| Engine | Ids, in order |
|---|---|
| MongoDB | `mongodb.uri`, `mongodb.mongosh`, `mongodb.mongosh-flags`, `mongodb.node`, `mongodb.mongoose`, `mongodb.compass`, `mongodb.env-uri`, `mongodb.env`, `mongodb.create` |
| PostgreSQL | `postgres.uri`, `postgres.dsn`, `postgres.psql`, `postgres.env`, `postgres.env-uri`, `postgres.jdbc`, `postgres.pool`, `postgres.create` |
| MySQL | `mysql.uri`, `mysql.cli`, `mysql.jdbc`, `mysql.mysql2`, `mysql.env`, `mysql.env-uri`, `mysql.create` |
| Redis | `redis.uri`, `redis.cli`, `redis.node`, `redis.ioredis`, `redis.create`; a Sentinel topology gets `redis.sentinel` and `redis.create` only |

Escaping is the point of the module, and it is done per place the value lands: a URI percent-encodes user and password (also
`! ' ( ) *`, which `encodeURIComponent` leaves bare); a shell command single-quotes (`'\''` for a quote); a JavaScript snippet uses
`JSON.stringify` (plus U+2028 and U+2029); PostgreSQL doubles the quote of a literal (an `E'...'` string when there is a backslash)
and the `"` of an identifier; MySQL doubles quote and backslash, and the backtick of an identifier; a libpq DSN single-quotes;
`redis-cli` gets a double-quoted word with `\xHH` for control characters. Tests run the shell outputs through `bash`, the JavaScript
ones through a fake driver, the env blocks through `eval`, and the SQL ones through a statement splitter, with quotes, backslashes,
`$`, backticks, spaces, `@:/?#%`, Unicode and line breaks in the user, the password and the database.

- Input it cannot write safely throws `ConnectionInputError` with a fixed message that names the field and never the value: no
  node (a MongoDB DNS seed list apart), a host that is not a host name, an IPv4 or a bracketed IPv6 address, a port outside 1 to
  65535, an empty user name or password, text with a NUL or a lone surrogate.
- A value an env file cannot carry (a quote or a line break) is not written: the line is a `#` comment that says so. The same goes
  for a Redis `ACL SETUSER` whose user name, password or key prefix has whitespace, and for a MySQL privilege or a Redis rule the
  catalogue does not accept: it is counted in a comment and never put in the SQL.
- `instance.params` keys that are read (a value of another type is ignored): `authSource` (MongoDB), `sslmode` (PostgreSQL;
  `disable` for an instance without TLS and `require` for one with it, when absent), `db` (Redis index) and `charset` and
  `collation` (MySQL).
- Redis `database` is an index when it is canonical digits (`0` to `99999`), and a key prefix otherwise: the ACL gets
  `~<prefix>:*`. A cluster has no index.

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
