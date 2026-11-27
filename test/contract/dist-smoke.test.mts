import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

import { DummyDriver, PostgresAdapter, PostgresIntrospector, PostgresQueryCompiler } from 'kysely'
import { describe, expect, it } from 'vitest'

// Repo root, resolved relative to this test file (not process.cwd()).
const root = fileURLToPath(new URL('../../', import.meta.url))

type Roles = typeof import('../../src/catalogues/roles.mts')
type Factory = typeof import('../../src/db/createDatabase.mts')
type Schema = typeof import('../../src/db/schema.mts')
type Cipher = typeof import('../../src/encryption/secretCipher.mts')
type Ring = typeof import('../../src/encryption/masterKeyRing.mts')

const loadRoles = async (): Promise<Roles> =>
  (await import(pathToFileURL(join(root, 'dist/catalogues/roles.mjs')).href)) as Roles
const loadFactory = async (): Promise<Factory> =>
  (await import(pathToFileURL(join(root, 'dist/db/createDatabase.mjs')).href)) as Factory
const loadSchema = async (): Promise<Schema> => (await import(pathToFileURL(join(root, 'dist/db/schema.mjs')).href)) as Schema
const loadCipher = async (): Promise<Cipher> =>
  (await import(pathToFileURL(join(root, 'dist/encryption/secretCipher.mjs')).href)) as Cipher
const loadRing = async (): Promise<Ring> =>
  (await import(pathToFileURL(join(root, 'dist/encryption/masterKeyRing.mjs')).href)) as Ring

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
    expect(db.selectFrom('dbInstanceNode').select(['idDbInstance', 'host']).compile().sql).toBe(
      'select "id_db_instance", "host" from "qpanel"."db_instance_node"'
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
