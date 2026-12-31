import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

import { DummyDriver, PostgresAdapter, PostgresIntrospector, PostgresQueryCompiler } from 'kysely'
import { describe, expect, it } from 'vitest'

import { fakeEnv, FakeRedis } from '../support/fakeRedis.mts'
import { TEST_SIGNER } from '../support/sessionKeys.mts'

// Repo root, resolved relative to this test file (not process.cwd()).
const root = fileURLToPath(new URL('../../', import.meta.url))

type Credentials = typeof import('../../src/auth/credentials.mts')
type Roles = typeof import('../../src/catalogues/roles.mts')
type Outputs = typeof import('../../src/connection/outputs.mts')
type ConnectionTypes = typeof import('../../src/connection/types.mts')
type Factory = typeof import('../../src/db/createDatabase.mts')
type Schema = typeof import('../../src/db/schema.mts')
type Cipher = typeof import('../../src/encryption/secretCipher.mts')
type Ring = typeof import('../../src/encryption/masterKeyRing.mts')
type Lifecycle = typeof import('../../src/session/lifecycle.mts')
type Keyspace = typeof import('../../src/session/keyspace.mts')
type Keygrip = typeof import('../../src/session/keygrip.mts')
type Revoke = typeof import('../../src/session/revoke.mts')
type Errors = typeof import('../../src/session/errors.mts')
type Sentry = typeof import('../../src/observability/sentry.mts')

const loadCredentials = async (): Promise<Credentials> =>
  (await import(pathToFileURL(join(root, 'dist/auth/credentials.mjs')).href)) as Credentials
const loadRoles = async (): Promise<Roles> =>
  (await import(pathToFileURL(join(root, 'dist/catalogues/roles.mjs')).href)) as Roles
const loadOutputs = async (): Promise<Outputs> =>
  (await import(pathToFileURL(join(root, 'dist/connection/outputs.mjs')).href)) as Outputs
const loadConnectionTypes = async (): Promise<ConnectionTypes> =>
  (await import(pathToFileURL(join(root, 'dist/connection/types.mjs')).href)) as ConnectionTypes
const loadFactory = async (): Promise<Factory> =>
  (await import(pathToFileURL(join(root, 'dist/db/createDatabase.mjs')).href)) as Factory
const loadSchema = async (): Promise<Schema> => (await import(pathToFileURL(join(root, 'dist/db/schema.mjs')).href)) as Schema
const loadCipher = async (): Promise<Cipher> =>
  (await import(pathToFileURL(join(root, 'dist/encryption/secretCipher.mjs')).href)) as Cipher
const loadRing = async (): Promise<Ring> =>
  (await import(pathToFileURL(join(root, 'dist/encryption/masterKeyRing.mjs')).href)) as Ring

const loadLifecycle = async (): Promise<Lifecycle> =>
  (await import(pathToFileURL(join(root, 'dist/session/lifecycle.mjs')).href)) as Lifecycle
const loadKeyspace = async (): Promise<Keyspace> =>
  (await import(pathToFileURL(join(root, 'dist/session/keyspace.mjs')).href)) as Keyspace
const loadKeygrip = async (): Promise<Keygrip> =>
  (await import(pathToFileURL(join(root, 'dist/session/keygrip.mjs')).href)) as Keygrip
const loadRevoke = async (): Promise<Revoke> =>
  (await import(pathToFileURL(join(root, 'dist/session/revoke.mjs')).href)) as Revoke
const loadErrors = async (): Promise<Errors> =>
  (await import(pathToFileURL(join(root, 'dist/session/errors.mjs')).href)) as Errors

const loadSentry = async (): Promise<Sentry> =>
  (await import(pathToFileURL(join(root, 'dist/observability/sentry.mjs')).href)) as Sentry

describe('dist smoke: observability', () => {
  it('builds options whose hooks scrub an event, through the built file only', async () => {
    const { buildSentryOptions } = await loadSentry()
    const options = buildSentryOptions({ dsn: 'https://public@collector.example/1' }, (http) => http)
    const event = { message: 'at postgres://app:fake-pw@db.test/x', extra: { password: 'fake' } }

    expect(options?.beforeSend(event)).toStrictEqual({ message: 'at postgres://[Filtered]@db.test/x', extra: {} })
  })
})

describe('dist smoke: encryption', () => {
  it('encrypts, rotates and decrypts through the built files only', async () => {
    const { decryptSecret, encryptSecret, rewrapSecret, SecretDecryptionError } = await loadCipher()
    const { addMasterKeyVersion, parseMasterKeyRing, serializeMasterKeyRing } = await loadRing()
    const id = '0b8f2f3e-6f1d-4c1e-9a53-2d4f6a7b8c9d'
    const binding = { id, purpose: 'db_account.password' } as const

    const ring1 = addMasterKeyVersion({ current: 0, keys: new Map() })
    const row = encryptSecret(ring1, { ...binding, plaintext: 'built and shipped' })
    const ring2 = parseMasterKeyRing(serializeMasterKeyRing(addMasterKeyVersion(ring1)))
    const rotated = { ...row, ...rewrapSecret(ring2, binding, row) }

    expect(decryptSecret(ring1, binding, row)).toBe('built and shipped')
    expect(decryptSecret(ring2, binding, rotated)).toBe('built and shipped')
    expect(() => decryptSecret(ring2, { ...binding, id: '7c9e6679-7425-40de-944b-e07fc1f90ae7' }, rotated)).toThrow(
      SecretDecryptionError
    )
  })
})

describe('dist smoke: db', () => {
  it('compiles a query through the built factory: snake_case columns in the qpanel schema', async () => {
    const { createDatabaseFromDialect } = await loadFactory()
    const { DATABASE_SCHEMA, DB_ENGINES } = await loadSchema()
    const db = createDatabaseFromDialect({
      createAdapter: () => new PostgresAdapter(),
      createDriver: () => new DummyDriver(),
      createIntrospector: (kysely) => new PostgresIntrospector(kysely),
      createQueryCompiler: () => new PostgresQueryCompiler()
    })

    expect(DATABASE_SCHEMA).toBe('qpanel')
    expect(DB_ENGINES).toContain('postgres')
    expect(db.selectFrom('dbInstanceNode').select(['idDbInstance', 'idServer']).compile().sql).toBe(
      'select "id_db_instance", "id_server" from "qpanel"."db_instance_node"'
    )
  })

  it('builds a pool from the built factory without connecting, and refuses a URL that is not PostgreSQL', async () => {
    const { createPool, DatabaseConfigError } = await loadFactory()
    const pool = createPool({ connectionString: 'postgres://u@localhost/qpanel_test', max: 2 })

    expect(pool.options.max).toBe(2)
    await pool.end()
    expect(() => createPool({ connectionString: 'mysql://u@localhost/d' })).toThrow(DatabaseConfigError)
  })
})

describe('dist smoke: credentials', () => {
  it('normalizes an email address and checks a password through the built module', async () => {
    const { checkPassword, normalizeEmail } = await loadCredentials()

    expect(normalizeEmail('  Owner@Example.COM ')).toBe('owner@example.com')
    expect(normalizeEmail('owner@localhost')).toBeNull()
    expect(checkPassword('Tr0ub4dor&3xyz', 'owner@example.com')).toBeNull()
    expect(checkPassword('Abcdefgh1!x', 'owner@example.com')).toBe('The password must be at least 12 characters long.')
    expect(checkPassword(`Abc1!${'é'.repeat(34)}`, 'owner@example.com')).toBe(
      'The password must be at most 72 bytes long (about 72 letters and digits).'
    )
  })
})

describe('dist smoke: catalogues', () => {
  it('checks roles through the built module', async () => {
    const { checkRoles } = await loadRoles()

    expect(checkRoles('mongodb', ['readWrite@shop', 'custom'])).toEqual({ known: ['readWrite@shop'], unknown: ['custom'] })
    expect(checkRoles('postgres', ['LOGIN', 'app_owner'])).toEqual({ known: ['LOGIN'], unknown: ['app_owner'] })
  })

  it('loads nothing from outside the package: the built catalogue has only relative imports', () => {
    const compiled = readFileSync(join(root, 'dist/catalogues/roles.mjs'), 'utf8')

    expect(compiled).not.toMatch(/^\s*(import|export)\b[^\n]*\bfrom\s*['"][^./]/m)
    expect(compiled).not.toMatch(/\bimport\s*\(|\brequire\s*\(/)
  })
})

describe('dist smoke: connection', () => {
  const input = (
    engine: 'mongodb' | 'postgres' | 'mysql' | 'redis' | 'neo4j' | 'qdrant',
    port: number,
    password: string | null
  ): Parameters<Outputs['buildConnectionOutputs']>[0] => ({
    instance: { engine, topology: 'standalone', replicaSetName: null, tls: false, srvHost: null, params: {} },
    nodes: [{ host: 'db1.example.test', port, position: 0 }],
    database: 'shop',
    user: { username: 'app', hostPattern: null, roles: [], authDatabase: null },
    password
  })

  it('builds the outputs of every engine through the built files only', async () => {
    const { buildConnectionOutputs } = await loadOutputs()
    const { MASK } = await loadConnectionTypes()

    expect(buildConnectionOutputs(input('postgres', 5432, 'xS3cret')).find((output) => output.id === 'postgres.uri')?.text).toBe(
      'postgresql://app:xS3cret@db1.example.test:5432/shop?sslmode=disable'
    )
    expect(buildConnectionOutputs(input('mysql', 3306, 'xS3cret')).find((output) => output.id === 'mysql.uri')?.text).toBe(
      'mysql://app:xS3cret@db1.example.test:3306/shop'
    )
    expect(buildConnectionOutputs(input('redis', 6379, null)).find((output) => output.id === 'redis.uri')?.text).toBe(
      `redis://app:${MASK}@db1.example.test:6379/0`
    )
    expect(buildConnectionOutputs(input('mongodb', 27017, 'xS3cret')).find((output) => output.id === 'mongodb.uri')?.text).toBe(
      'mongodb://app:xS3cret@db1.example.test/shop?authSource=shop&tls=false'
    )
    expect(buildConnectionOutputs(input('neo4j', 7687, 'xS3cret')).find((output) => output.id === 'neo4j.uri')?.text).toBe(
      'neo4j://db1.example.test:7687'
    )
    expect(buildConnectionOutputs(input('qdrant', 6333, 'xS3cret')).find((output) => output.id === 'qdrant.url')?.text).toBe(
      'http://db1.example.test:6333'
    )
  })

  it('refuses a host that is not a host name with the exported error class, which names no value', async () => {
    const { buildConnectionOutputs } = await loadOutputs()
    const { ConnectionInputError } = await loadConnectionTypes()
    const bad = { ...input('postgres', 5432, 'xS3cret'), nodes: [{ host: "db1' --", port: 5432, position: 0 }] }

    expect(() => buildConnectionOutputs(bad)).toThrow(ConnectionInputError)
    expect(() => buildConnectionOutputs(bad)).toThrow('Node host is not a valid host name or address')
  })

  it('loads nothing from outside the package: the built builders have only relative imports and no Node global', () => {
    for (const directory of ['dist/auth', 'dist/connection', 'dist/catalogues', 'dist/db/schema.mjs']) {
      const files = directory.endsWith('.mjs')
        ? [directory]
        : readdirSync(join(root, directory))
            .filter((name) => name.endsWith('.mjs'))
            .map((name) => `${directory}/${name}`)

      expect(files.length).toBeGreaterThan(0)

      for (const file of files) {
        // Comments are left out: a doc comment may name `Buffer`. The AST test (test/browserSafe.test.mts) reads the sources.
        const compiled = readFileSync(join(root, file), 'utf8')
          .replaceAll(/\/\*[\s\S]*?\*\//g, '')
          .replaceAll(/^\s*\/\/.*$/gm, '')

        expect(compiled, file).not.toMatch(/^\s*(import|export)\b[^\n]*\bfrom\s*['"][^./]/m)
        expect(compiled, file).not.toMatch(/\bimport\s*\(|\brequire\s*\(|\bprocess\.|\bBuffer\b/)
      }
    }
  })
})

describe('dist smoke: session', () => {
  it('logs in, rotates, detects a replay and revokes, through the built files only, over an in-memory store', async () => {
    const { createSession, resolveRefreshSession, rotateSession } = await loadLifecycle()
    const { createKeyspace } = await loadKeyspace()
    const { revokeAllSessions } = await loadRevoke()
    const { RefreshRefusedError } = await loadErrors()
    const fake = new FakeRedis()
    const env = fakeEnv(fake)
    const keys = createKeyspace('qpanel_dev:test:smoke:', TEST_SIGNER)
    const readClaims = () => Promise.resolve({ email: 'admin@example.com' })

    const login = await createSession(
      fake,
      keys,
      { adminId: '7', claims: { email: 'admin@example.com' }, rememberMe: false },
      env
    )
    const refreshToken = `refresh:${login.refreshToken}`
    const session = await resolveRefreshSession(fake, keys, { refreshToken, readClaims }, env)
    const rotated = await rotateSession(fake, keys, { session }, env)

    expect(rotated.refreshToken).not.toBe(login.refreshToken)
    expect(fake.keys().every((key) => key.startsWith('qpanel_dev:test:smoke:'))).toBe(true)
    expect(fake.keys().join()).not.toContain(login.refreshToken)

    fake.advance(20_000)

    const replay = await resolveRefreshSession(fake, keys, { refreshToken, readClaims }, env).catch((e: unknown) => e)

    expect(replay).toBeInstanceOf(RefreshRefusedError)
    await revokeAllSessions(fake, keys, '7')

    expect(fake.keys().some((key) => key.includes(':idx:'))).toBe(false)
  })

  it('wraps and unwraps a Keygrip key set with a KEK, and refuses a different one', async () => {
    const { readKek, rotateKeygripKeys, unwrapKeygripKeys, wrapKeygripKeys } = await loadKeygrip()
    const kek = readKek(Buffer.alloc(32, 7).toString('base64'))
    const set = rotateKeygripKeys([], new Date('2026-06-15T00:00:00Z'))

    expect(unwrapKeygripKeys(wrapKeygripKeys(set, 1, kek), 1, kek)).toEqual(set)
    expect(() => unwrapKeygripKeys(wrapKeygripKeys(set, 1, kek), 1, Buffer.alloc(32, 8))).toThrow()
  })
})
