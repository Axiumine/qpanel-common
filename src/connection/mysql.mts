import { MYSQL_GLOBAL_PRIVILEGES, MYSQL_PRIVILEGES } from '../catalogues/roles.mjs'
import {
  bareHost,
  consistsOf,
  envAssignment,
  joinLines,
  jsObject,
  jsString,
  LETTERS_AND_DIGITS,
  mysqlGrantDatabase,
  mysqlIdentifier,
  mysqlLiteral,
  shellQuote,
  uriComponent,
  uriSecret
} from './escape.mjs'
import { output } from './output.mjs'
import { flagParam, primaryNode, type ResolvedConnection, textParam } from './resolve.mjs'
import { type ConnectionOutput, MASK } from './types.mjs'

const DEFAULT_CHARSET = 'utf8mb4'
const DEFAULT_UTF8MB4_COLLATION = 'utf8mb4_0900_ai_ci'
const DEFAULT_HOST_PATTERN = '%'

/** `params[key]` when it is a character set or collation name, which is written bare in SQL: letters, digits and `_`. */
function nameParam(r: ResolvedConnection, key: string): string | null {
  const value = textParam(r.params, key)

  return value !== null && consistsOf(value, `${LETTERS_AND_DIGITS}_`) ? value : null
}

/**
 * The `GRANT` of one scope, or `null` when it has no privilege. ⚠️ `ALL PRIVILEGES` is a form of its own in MySQL's
 * grammar, never a member of a list (error 1064): it stands alone for the whole scope, and `GRANT OPTION`, which it does
 * not include, follows as `WITH GRANT OPTION`.
 */
function grant(privileges: readonly string[], scope: string, account: string): string | null {
  if (privileges.length === 0) {
    return null
  }

  if (!privileges.includes('ALL PRIVILEGES')) {
    return `GRANT ${privileges.join(', ')} ON ${scope} TO ${account};`
  }

  return `GRANT ALL PRIVILEGES ON ${scope} TO ${account}${privileges.includes('GRANT OPTION') ? ' WITH GRANT OPTION' : ''};`
}

function createScript(r: ResolvedConnection): string {
  const charset = nameParam(r, 'charset') ?? DEFAULT_CHARSET
  const collation = nameParam(r, 'collation') ?? (charset === DEFAULT_CHARSET ? DEFAULT_UTF8MB4_COLLATION : null)
  // The server reads a backslash in a string literal literally under `NO_BACKSLASH_ESCAPES`, as an escape otherwise.
  const noBackslashEscapes = flagParam(r.params, 'noBackslashEscapes')
  const literal = (value: string): string => mysqlLiteral(value, noBackslashEscapes)
  const account = `${literal(r.username)}@${literal(r.hostPattern ?? DEFAULT_HOST_PATTERN)}`
  const known = [...new Set(r.roles.filter((role) => (MYSQL_PRIVILEGES as readonly string[]).includes(role)))]
  const globalOnly = known.filter((privilege) => (MYSQL_GLOBAL_PRIVILEGES as readonly string[]).includes(privilege))
  const scoped = known.filter((privilege) => !globalOnly.includes(privilege))
  // An account that names no database is a management account: its privileges are the server's, not one database's.
  const server = r.database === null ? known : globalOnly
  // A privilege the catalogue does not know is not written: it goes into the SQL as a keyword, which no quoting can make safe.
  const unknown = r.roles.filter((role) => !(MYSQL_PRIVILEGES as readonly string[]).includes(role)).length

  return joinLines([
    r.database === null
      ? null
      : `CREATE DATABASE ${mysqlIdentifier(r.database)} CHARACTER SET ${charset}${collation === null ? '' : ` COLLATE ${collation}`};`,
    `CREATE USER ${account} IDENTIFIED BY ${literal(r.password ?? MASK)};`,
    r.database === null
      ? null
      : grant(scoped, `${mysqlGrantDatabase(r.database, flagParam(r.params, 'partialRevokes'))}.*`, account),
    grant(server, '*.*', account),
    unknown === 0 ? null : `-- not written, not a known MySQL privilege (entries: ${String(unknown)})`
  ])
}

/**
 * The outputs for a MySQL user: URIs, the `mysql` command, the JDBC URL, the `mysql2` snippet, env blocks and the create
 * script. They name the node with the lowest position.
 */
export function mysqlOutputs(r: ResolvedConnection): ConnectionOutput[] {
  const { host, port } = primaryNode(r)
  const password = r.password ?? MASK
  const address = `${host}:${String(port)}`
  const database = r.database === null ? null : uriComponent(r.database)
  const uri = `mysql://${uriComponent(r.username)}:${uriSecret(r.password)}@${address}${database === null ? '' : `/${database}`}${r.tls ? '?ssl-mode=REQUIRED' : ''}`
  const command = `mysql -h ${shellQuote(bareHost(host))} -P ${String(port)} -u ${shellQuote(r.username)} --password=${shellQuote(password)}${r.tls ? ' --ssl-mode=REQUIRED' : ''}${r.database === null ? '' : ` -D ${shellQuote(r.database)}`}`
  const jdbc = `jdbc:mysql://${address}/${database ?? ''}?user=${uriComponent(r.username)}&password=${uriSecret(r.password)}${r.tls ? '&sslMode=REQUIRED' : ''}`
  const snippet = joinLines([
    "import mysql from 'mysql2/promise'",
    '',
    `const pool = mysql.createPool(${jsObject([
      `host: ${jsString(bareHost(host))}`,
      `port: ${String(port)}`,
      `user: ${jsString(r.username)}`,
      `password: ${jsString(password)}`,
      ...(r.database === null ? [] : [`database: ${jsString(r.database)}`]),
      `charset: ${jsString(nameParam(r, 'charset') ?? DEFAULT_CHARSET)}`,
      ...(r.tls ? ['ssl: {}'] : [])
    ])})`
  ])
  const env = joinLines([
    envAssignment('MYSQL_HOST', bareHost(host)),
    envAssignment('MYSQL_PORT', String(port)),
    r.database === null ? null : envAssignment('MYSQL_DATABASE', r.database),
    envAssignment('MYSQL_USER', r.username),
    envAssignment('MYSQL_PASSWORD', password)
  ])

  return [
    output('mysql.uri', 'uri', 'text', 'Connection string', uri, true),
    output('mysql.cli', 'command', 'shell', 'mysql', command, true),
    output('mysql.jdbc', 'uri', 'text', 'JDBC URL', jdbc, true),
    output('mysql.mysql2', 'snippet', 'javascript', 'mysql2', snippet, true),
    output('mysql.env', 'env', 'dotenv', 'Environment variables', env, true),
    output('mysql.env-uri', 'env', 'dotenv', 'Environment variable', envAssignment('DATABASE_URL', uri), true),
    output('mysql.create', 'script', 'sql', 'Create script', createScript(r), true)
  ]
}
