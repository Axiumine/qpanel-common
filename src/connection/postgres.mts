import { POSTGRES_ATTRIBUTES } from '../catalogues/roles.mjs'
import {
  bareHost,
  dsnValue,
  envAssignment,
  joinLines,
  jsObject,
  jsString,
  pgIdentifier,
  pgLiteral,
  shellQuote,
  uriComponent,
  uriSecret
} from './escape.mjs'
import { output } from './output.mjs'
import { primaryNode, type ResolvedConnection } from './resolve.mjs'
import { type ConnectionOutput, MASK } from './types.mjs'

const SSL_MODES: readonly string[] = ['disable', 'allow', 'prefer', 'require', 'verify-ca', 'verify-full']

/** The modes after which `pg` is told to use TLS: `ssl: true`. `allow` and `prefer` are opportunistic, which `pg` cannot be. */
const SSL_MODES_WITH_TLS: readonly string[] = ['require', 'verify-ca', 'verify-full']

/** The database a management account (one that names no database) connects to. */
const MAINTENANCE_DATABASE = 'postgres'

/** `params.sslmode` when it is a libpq mode; otherwise `require` for an instance with TLS and `disable` for one without. */
function sslMode(r: ResolvedConnection): string {
  return SSL_MODES.find((mode) => mode === r.params['sslmode']) ?? (r.tls ? 'require' : 'disable')
}

/**
 * The value of `psql -d`. ⚠️ libpq reads a database name that holds a `=`, or starts with its URI scheme, as a whole
 * connection string, whose keys override `-h`, `-p` and `PGSSLMODE`, with the password still offered. Such a name is passed
 * as the value of `dbname`, which is not expanded again.
 */
function psqlDatabase(name: string): string {
  const expanded = name.includes('=') || name.startsWith('postgresql://') || name.startsWith('postgres://')

  return expanded ? `dbname=${dsnValue(name)}` : name
}

function createScript(r: ResolvedConnection): string {
  const user = pgIdentifier(r.username)
  const attributes = [
    ...new Set(r.roles.filter((role) => (POSTGRES_ATTRIBUTES as readonly string[]).includes(role) && role !== 'LOGIN'))
  ]
  // Every entry that is not an attribute is a role to join, a predefined one (`pg_monitor`) or one of the instance's own.
  const memberships = [...new Set(r.roles.filter((role) => !(POSTGRES_ATTRIBUTES as readonly string[]).includes(role)))]

  return joinLines([
    `CREATE ROLE ${user} LOGIN${attributes.map((attribute) => ` ${attribute}`).join('')} PASSWORD ${pgLiteral(r.password ?? MASK)};`,
    r.database === null ? null : `CREATE DATABASE ${pgIdentifier(r.database)} OWNER ${user};`,
    r.database === null ? null : `GRANT ALL PRIVILEGES ON DATABASE ${pgIdentifier(r.database)} TO ${user};`,
    ...memberships.map((role) => `GRANT ${pgIdentifier(role)} TO ${user};`)
  ])
}

/**
 * The outputs for a PostgreSQL user: URIs, `psql`, the driver snippets, env blocks and the create script. They name the
 * node with the lowest position, and the database `postgres` for an account that names none.
 */
export function postgresOutputs(r: ResolvedConnection): ConnectionOutput[] {
  const { host, port } = primaryNode(r)
  const mode = sslMode(r)
  const database = r.database ?? MAINTENANCE_DATABASE
  const password = r.password ?? MASK
  const address = `${host}:${String(port)}`
  const uri = `postgresql://${uriComponent(r.username)}:${uriSecret(r.password)}@${address}/${uriComponent(database)}?sslmode=${mode}`
  const dsn = [
    `host=${dsnValue(bareHost(host))}`,
    `port=${String(port)}`,
    `dbname=${dsnValue(database)}`,
    `user=${dsnValue(r.username)}`,
    `password=${dsnValue(password)}`,
    `sslmode=${mode}`
  ].join(' ')
  const psql = `PGPASSWORD=${shellQuote(password)} PGSSLMODE=${mode} psql -h ${shellQuote(bareHost(host))} -p ${String(port)} -U ${shellQuote(r.username)} -d ${shellQuote(psqlDatabase(database))}`
  const env = joinLines([
    envAssignment('PGHOST', bareHost(host)),
    envAssignment('PGPORT', String(port)),
    envAssignment('PGDATABASE', database),
    envAssignment('PGUSER', r.username),
    envAssignment('PGPASSWORD', password),
    envAssignment('PGSSLMODE', mode)
  ])
  const jdbc = `jdbc:postgresql://${address}/${uriComponent(database)}?user=${uriComponent(r.username)}&password=${uriSecret(r.password)}&sslmode=${mode}`
  const pool = joinLines([
    "import pg from 'pg'",
    '',
    `const pool = new pg.Pool(${jsObject([
      `host: ${jsString(bareHost(host))}`,
      `port: ${String(port)}`,
      `database: ${jsString(database)}`,
      `user: ${jsString(r.username)}`,
      `password: ${jsString(password)}`,
      ...(SSL_MODES_WITH_TLS.includes(mode) ? ['ssl: true'] : [])
    ])})`
  ])

  return [
    output('postgres.uri', 'uri', 'text', 'Connection string', uri, true),
    output('postgres.dsn', 'uri', 'text', 'Keyword/value connection string', dsn, true),
    output('postgres.psql', 'command', 'shell', 'psql', psql, true),
    output('postgres.env', 'env', 'dotenv', 'Environment variables (libpq)', env, true),
    output('postgres.env-uri', 'env', 'dotenv', 'Environment variable', envAssignment('DATABASE_URL', uri), true),
    output('postgres.jdbc', 'uri', 'text', 'JDBC URL', jdbc, true),
    output('postgres.pool', 'snippet', 'javascript', 'node-postgres Pool', pool, true),
    output('postgres.create', 'script', 'sql', 'Create script', createScript(r), true)
  ]
}
