import { execFileSync } from 'node:child_process'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

import { describe, expect, it } from 'vitest'

// Repo root, resolved relative to this test file (not process.cwd()).
const root = fileURLToPath(new URL('../../', import.meta.url))

const packageJson = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as {
  name: string
  version: string
  license: string
  files: string[]
  engines: { node: string }
  publishConfig: Record<string, string>
  exports: Record<string, { types?: string; import?: string }>
} & Record<string, unknown>

const entries = Object.entries(packageJson.exports)

/**
 * The public API of each module, name by name. Adding an export is a feature (a minor release) and removing or
 * renaming one is a breaking change: both have to be a decision made in this table, not a side effect of an edit.
 */
const PUBLIC_API: Record<string, string[]> = {
  './audit/writeAuditEvent': ['writeAuditEvent'],
  './catalogues/italian': ['isValidCodiceFiscale', 'isValidPartitaIva', 'isValidSdiCode'],
  './http/client': ['USER_AGENT_MAX_LENGTH', 'describeClient', 'normalizeIp'],
  './auth/credentials': [
    'EMAIL_MAX_LENGTH',
    'PASSWORD_MAX_BYTES',
    'PASSWORD_MIN_CLASSES',
    'PASSWORD_MIN_LENGTH',
    'checkPassword',
    'normalizeEmail'
  ],
  './catalogues/roles': [
    'MONGODB_ADMIN_ROLES',
    'MONGODB_DATABASE_ROLES',
    'MONGODB_ROLES',
    'MYSQL_GLOBAL_PRIVILEGES',
    'MYSQL_PRIVILEGES',
    'NEO4J_ROLES',
    'POSTGRES_ATTRIBUTES',
    'POSTGRES_MEMBERSHIPS',
    'POSTGRES_ROLES',
    'QDRANT_ROLES',
    'REDIS_ACL_EXAMPLES',
    'ROLE_CATALOGUES',
    'checkRoles',
    'isRedisAclRule',
    'parseMongoRole'
  ],
  './catalogues/service': [
    'SERVICE_URL_MAX_LENGTH',
    'SERVICE_VERSION_MAX_LENGTH',
    'isRepositoryUrl',
    'isServiceUrl',
    'isServiceVersion'
  ],
  './catalogues/ssh': [
    'KNOCK_MAX_DELAY_MS',
    'KNOCK_MAX_OPEN_SECONDS',
    'KNOCK_MAX_PORTS',
    'KNOCK_PROTOCOLS',
    'SSH_AUTH_METHODS',
    'SSH_AUTH_METHOD_LABELS',
    'SSH_LOGIN_MAX_ALTERNATIVES',
    'SSH_LOGIN_MAX_STEPS',
    'SSH_USERNAME_MAX',
    'checkSshLogins',
    'formatKnockPort',
    'formatSshLogin',
    'isKnockPort',
    'isSshUsername',
    'parseKnockPort',
    'parseSshLogin'
  ],
  './connection/defaults': ['defaultNodePort', 'defaultServerAddress'],
  './connection/outputs': ['buildConnectionOutputs'],
  './connection/ssh': ['buildSshOutputs', 'knownHostsLines'],
  './connection/types': ['ConnectionInputError', 'MASK'],
  './db/createDatabase': ['DatabaseConfigError', 'createDatabase', 'createDatabaseFromDialect', 'createPool'],
  './db/emailChange': ['EMAIL_CHANGE_TTL_SECONDS', 'deleteEmailChangeToken', 'issueEmailChangeToken', 'readEmailChangeToken'],
  './db/schema': [
    'ADMIN_ID',
    'CPU_KINDS',
    'CURRENCIES',
    'DATABASE_SCHEMA',
    'DB_ENGINES',
    'DB_TOPOLOGIES',
    'DISK_TECHNOLOGIES',
    'DOMAIN_KINDS',
    'ENVIRONMENTS',
    'INVOICE_FREQUENCIES',
    'RAID_KINDS',
    'RAID_LEVELS',
    'SERVER_RENEWAL_MONTHS',
    'SERVICE_CREDENTIAL_KINDS',
    'SSH_KEY_KINDS'
  ],
  './encryption/masterKeyRing': [
    'MASTER_KEY_LENGTH',
    'MasterKeyError',
    'addMasterKeyVersion',
    'parseMasterKeyRing',
    'readMasterKeyRing',
    'serializeMasterKeyRing'
  ],
  './encryption/secretCipher': [
    'MAX_SECRET_PLAINTEXT_BYTES',
    'SECRET_PURPOSES',
    'SecretDecryptionError',
    'SecretInputError',
    'decryptSecret',
    'encryptSecret',
    'rewrapSecret'
  ],
  './config/infisical': [
    'INFISICAL_SETTINGS',
    'INFISICAL_TIMEOUT_MS',
    'InfisicalError',
    'describeInfisicalLoad',
    'loadInfisicalSecrets'
  ],
  './observability/sentry': ['buildSentryOptions', 'scrubSentryEvent', 'withholdText', 'withoutSessionIntegrations'],
  './session/digest': ['constantTimeEquals', 'hashSessionToken', 'sha256Hex'],
  './session/errors': [
    'KEYGRIP_ERROR_MESSAGES',
    'KeygripError',
    'REFRESH_RACE_RETRY_CODE',
    'RateLimitError',
    'RefreshRaceRetryError',
    'RefreshRefusedError',
    'SessionInputError'
  ],
  './session/keygrip': [
    'KEYGRIP_ALGORITHM',
    'KEYGRIP_IV_BYTES',
    'KEYGRIP_KEK_BYTES',
    'KEYGRIP_KEY_BYTES',
    'KEYGRIP_MAX_KEYS',
    'KEYGRIP_POLL_MS',
    'KEYGRIP_SIGN_DELAY_MS',
    'KEYGRIP_TAG_BYTES',
    'assertRedisNamespace',
    'createKeygripRing',
    'keygripFingerprint',
    'keygripSigningOrder',
    'listKeygripHolders',
    'mintKeygripKey',
    'readKek',
    'readKeygrip',
    'retireKeygrip',
    'retireKeygripKey',
    'rewrapKeygrip',
    'rotateKeygrip',
    'rotateKeygripKeys',
    'seedKeygrip',
    'undoKeygrip',
    'unwrapKeygripKeys',
    'watchKeygrip',
    'wrapKeygripKeys',
    'writeKeygrip'
  ],
  './session/keyspace': ['assertRedisPrefix', 'createKeyspace'],
  './session/passwordCheck': ['PASSWORD_CHECK_SECONDS', 'hasRecentPasswordCheck', 'stampPasswordCheck'],
  './session/sessionSignature': [
    'SESSION_KEY_BYTES',
    'SESSION_SIGNATURE_FIELD',
    'createSessionSigner',
    'createSessionVerifier',
    'sessionVerifyKeyOf'
  ],
  './session/lifecycle': [
    'ACCESS_TOKEN_PREFIX',
    'REFRESH_TOKEN_PREFIX',
    'createSession',
    'resolveRefreshSession',
    'rotateSession'
  ],
  './session/lifetime': [
    'ACCESS_TOKEN_MAX_SECONDS',
    'ACCESS_TOKEN_MIN_SECONDS',
    'GRACE_SECONDS',
    'MILLISECONDS_PER_DAY',
    'SESSION_CAP_DAYS_DEFAULT',
    'SESSION_CAP_DAYS_REMEMBERED',
    'SESSION_INDEX_TTL_SECONDS',
    'accessTokenTtlSeconds',
    'resolveSessionCapDays',
    'sessionCapDeadline',
    'sessionCapRemainingSeconds'
  ],
  './session/oneShotTokens': [
    'ONE_SHOT_TOKEN_BYTES',
    'SETUP_TOKEN_TTL_SECONDS',
    'checkSetupToken',
    'deleteSetupToken',
    'generateOneShotToken',
    'issueSetupToken'
  ],
  './session/rateLimit': [
    'RATE_LIMITS',
    'assertBelowRateLimit',
    'assertUnderRateLimit',
    'clearRateLimit',
    'networkIdentity',
    'pairIdentity',
    'recordRateLimitHit'
  ],
  './session/revoke': [
    'REVOKE_INDEX_REREAD_ATTEMPTS',
    'logoutAccessSession',
    'logoutSession',
    'revokeAllSessions',
    'revokeOtherSessions',
    'revokeSessionFamily'
  ],
  './session/sessionData': ['indexSession', 'readAccessSession', 'readSessionHash', 'retireAccessSession', 'unindexSession']
}

/**
 * The compiled files that are deliberately absent from the exports map: modules only other modules of this package
 * import. Everything else under dist/ is consumer-facing by default, so a new file without an entry fails here instead
 * of throwing `ERR_PACKAGE_PATH_NOT_EXPORTED` at the consumer's import.
 *
 * ⚠️ Checked in both directions: an entry naming a file that no longer exists is a finding, and so is an entry naming
 * a file somebody has since exported.
 */
const INTERNAL_MODULES = new Set<string>([
  './connection/escape',
  './connection/mongodb',
  './connection/mysql',
  './connection/neo4j',
  './connection/output',
  './connection/postgres',
  './connection/qdrant',
  './connection/redis',
  './connection/resolve',
  './session/tokenPrefixes'
])

function walkMjsFiles(directory: string): string[] {
  const found: string[] = []

  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const full = join(directory, entry.name)

    if (entry.isDirectory()) {
      found.push(...walkMjsFiles(full))
    } else if (entry.name.endsWith('.mjs')) {
      found.push(full)
    }
  }

  return found
}

describe('package.json exports map', () => {
  it('has an entry for each public module and no root entry', () => {
    expect(Object.keys(packageJson.exports).sort()).toEqual(Object.keys(PUBLIC_API).sort())
    expect(packageJson.exports['.']).toBeUndefined()
  })

  it('has no root main, module, types or browser field to fall back on', () => {
    for (const field of ['main', 'module', 'types', 'typings', 'browser']) {
      expect(packageJson[field], field).toBeUndefined()
    }
  })

  it('points every entry at built files that exist, with the extensions the NodeNext build emits', () => {
    for (const [key, target] of entries) {
      expect(target.import, key).toBe(`./dist/${key.slice(2)}.mjs`)
      expect(target.types, key).toBe(`./dist/${key.slice(2)}.d.mts`)
      expect(existsSync(join(root, target.import as string)), `${key} import target`).toBe(true)
      expect(existsSync(join(root, target.types as string)), `${key} types target`).toBe(true)
    }
  })

  it('lists "types" before "import", the order TypeScript reads conditions in', () => {
    for (const [key, target] of entries) {
      expect(Object.keys(target), key).toEqual(['types', 'import'])
    }
  })

  it('has a source file behind every entry', () => {
    for (const [key] of entries) {
      expect(existsSync(join(root, 'src', `${key.slice(2)}.mts`)), key).toBe(true)
    }
  })

  it('exports every compiled module except the internal ones, and every internal one exists', () => {
    const compiled = walkMjsFiles(join(root, 'dist')).map(
      (file) => `./${relative(join(root, 'dist'), file).slice(0, -'.mjs'.length)}`
    )
    const exported = new Set(Object.keys(packageJson.exports))

    expect(compiled.filter((module) => !exported.has(module) && !INTERNAL_MODULES.has(module))).toEqual([])
    expect([...INTERNAL_MODULES].filter((module) => !compiled.includes(module) || exported.has(module))).toEqual([])
  })

  // A public package must not run anything when it is installed: a consumer who allows build scripts, or an npm that runs them, would
  // run it, and a scanner counts every one. The hooks are armed by the workspace's bootstrap script, or by `yarn hooks:install`.
  it('declares no script that runs when it is installed', () => {
    const scripts = Object.keys(packageJson['scripts'] as Record<string, string>)

    expect(scripts.filter((name) => ['preinstall', 'install', 'postinstall', 'prepublish', 'prepare'].includes(name))).toEqual(
      []
    )
  })

  it('ships dist/ and the changelog and nothing else, publicly, with the pinned registry', () => {
    expect(packageJson.name).toBe('@axiumine/qpanel-common')
    expect(packageJson.files).toEqual(['dist', 'CHANGELOG.md'])
    expect(packageJson.license).toBe('AGPL-3.0-or-later')
    expect(packageJson.publishConfig).toEqual({ access: 'public', registry: 'https://registry.npmjs.org/' })
    expect(packageJson.engines.node).toBe('^26.15.1')
    expect(packageJson['type']).toBe('module')
  })

  it('carries the full text of the AGPL-3.0 in LICENSE, which npm puts in the tarball whatever `files` says', () => {
    const text = readFileSync(join(root, 'LICENSE'), 'utf8')

    expect(text).toContain('GNU AFFERO GENERAL PUBLIC LICENSE')
    expect(text).toContain('Version 3, 19 November 2007')
    expect(text).toContain('13. Remote Network Interaction; Use with the GNU General Public License.')
    expect(text).toContain('END OF TERMS AND CONDITIONS')
    expect(text).toContain('<https://www.gnu.org/licenses/>.')
  })

  it('declares exactly the runtime dependencies a consumer needs: kysely and pg, for src/db/, and @types/pg, because the emitted declarations import pg (the session helpers take their Redis client as an argument)', () => {
    expect(Object.keys(packageJson['dependencies'] as Record<string, string>).sort()).toEqual(['@types/pg', 'kysely', 'pg'])
    expect(Object.keys((packageJson['devDependencies'] ?? {}) as Record<string, string>)).not.toContain('@types/pg')
    expect(packageJson['peerDependencies']).toBeUndefined()
  })
})

describe('the built package', () => {
  it.each(entries.map(([key]) => [key]))('%s exports exactly its documented public API', async (key) => {
    const target = packageJson.exports[key]?.import as string
    const mod = (await import(pathToFileURL(join(root, target)).href)) as Record<string, unknown>

    expect(Object.keys(mod).sort()).toEqual(PUBLIC_API[key])
  })

  it.each(entries.map(([key]) => [key]))('%s ships a declaration file that declares exports', (key) => {
    const declaration = readFileSync(join(root, packageJson.exports[key]?.types as string), 'utf8')

    expect(declaration).toMatch(/\bexport\b/)
  })

  it('resolves through the exports map the way a consumer imports it, and refuses a deep path outside it', () => {
    const run = (specifier: string): string =>
      execFileSync(
        process.execPath,
        [
          '--input-type=module',
          '-e',
          `import(${JSON.stringify(specifier)}).then((m) => console.log(Object.keys(m).sort().join()), (e) => console.log(e.code))`
        ],
        { cwd: root, encoding: 'utf8' }
      ).trim()

    expect(run('@axiumine/qpanel-common/auth/credentials')).toBe(PUBLIC_API['./auth/credentials']?.join())
    expect(run('@axiumine/qpanel-common/catalogues/roles')).toBe(PUBLIC_API['./catalogues/roles']?.join())
    expect(run('@axiumine/qpanel-common/connection/outputs')).toBe(PUBLIC_API['./connection/outputs']?.join())
    expect(run('@axiumine/qpanel-common/connection/types')).toBe(PUBLIC_API['./connection/types']?.join())
    expect(run('@axiumine/qpanel-common/connection/escape')).toBe('ERR_PACKAGE_PATH_NOT_EXPORTED')
    expect(run('@axiumine/qpanel-common/observability/sentry')).toBe(PUBLIC_API['./observability/sentry']?.join())
    expect(run('@axiumine/qpanel-common/db/createDatabase')).toBe(PUBLIC_API['./db/createDatabase']?.join())
    expect(run('@axiumine/qpanel-common/db/schema')).toBe(PUBLIC_API['./db/schema']?.join())
    expect(run('@axiumine/qpanel-common/encryption/secretCipher')).toBe(PUBLIC_API['./encryption/secretCipher']?.join())
    expect(run('@axiumine/qpanel-common/encryption/masterKeyRing')).toBe(PUBLIC_API['./encryption/masterKeyRing']?.join())
    expect(run('@axiumine/qpanel-common/session/lifecycle')).toBe(PUBLIC_API['./session/lifecycle']?.join())
    expect(run('@axiumine/qpanel-common/session/keygrip')).toBe(PUBLIC_API['./session/keygrip']?.join())
    expect(run('@axiumine/qpanel-common/dist/encryption/secretCipher.mjs')).toBe('ERR_PACKAGE_PATH_NOT_EXPORTED')
    expect(run('@axiumine/qpanel-common')).toBe('ERR_PACKAGE_PATH_NOT_EXPORTED')
  })
})
