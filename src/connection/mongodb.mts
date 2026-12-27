import { MONGODB_ADMIN_ROLES, parseMongoRole } from '../catalogues/roles.mjs'
import {
  consistsOf,
  envAssignment,
  IDENTIFIER_CHARACTERS,
  joinLines,
  jsString,
  shellQuote,
  uriComponent,
  uriSecret
} from './escape.mjs'
import { output } from './output.mjs'
import { type ResolvedConnection, textParam } from './resolve.mjs'
import { type ConnectionOutput, MASK } from './types.mjs'

/**
 * The last line of the create script when a database is named. The script makes no collection: MongoDB creates a database with the
 * application's first write, and an empty `init` collection would be a stray one. The text is fixed, with no value in it.
 */
const DATABASE_NOTE = "// MongoDB creates the database with the application's first write."

/** The port every MongoDB driver and `mongosh` assume when a host names none, so no output writes it. */
const DEFAULT_PORT = 27017

/**
 * The database the user authenticates against. In order: the user's own (`auth_database`), the instance's
 * default (`params.authSource`), the application database (a user is created in the database it is for), `admin`.
 */
function authSource(r: ResolvedConnection): string {
  return r.authDatabase ?? textParam(r.params, 'authSource') ?? r.database ?? 'admin'
}

/** The replica set name, when the topology is a replica set: a `replicaSet` option on a mongos or a standalone is refused by the driver. */
function replicaSet(r: ResolvedConnection): string | null {
  return r.topology === 'replica_set' ? r.replicaSetName : null
}

/** The hosts in node order, as `host` for a node on the default port and `host:port` for any other. */
function hostList(r: ResolvedConnection): string {
  return r.nodes.map(({ host, port }) => (port === DEFAULT_PORT ? host : `${host}:${String(port)}`)).join(',')
}

function connectionUri(r: ResolvedConnection, source: string): string {
  const name = replicaSet(r)
  const options = [
    name === null ? null : `replicaSet=${uriComponent(name)}`,
    `authSource=${uriComponent(source)}`,
    `tls=${String(r.tls)}`
  ]
  const scheme = r.srvHost === null ? 'mongodb' : 'mongodb+srv'
  const hosts = r.srvHost ?? hostList(r)
  const path = r.database === null ? '/' : `/${uriComponent(r.database)}`

  return `${scheme}://${uriComponent(r.username)}:${uriSecret(r.password)}@${hosts}${path}?${options.filter((option) => option !== null).join('&')}`
}

/** `use name` for a plain name, which is what mongosh reads; `getSiblingDB` for any other, which `use` would split or misread. */
function useDatabase(name: string): string {
  return consistsOf(name, IDENTIFIER_CHARACTERS) ? `use ${name}` : `db = db.getSiblingDB(${jsString(name)})`
}

/**
 * A role entry as the `roles` document `createUser` takes, or `null` for an entry that is not `role` or `role@db`.
 * Without a database a cluster, backup, all-database or superuser role is on `admin`, and any other role on `fallback`.
 */
function roleDocument(entry: string, fallback: string): string | null {
  const parsed = parseMongoRole(entry)

  if (parsed === null) {
    return null
  }

  const db = parsed.db ?? ((MONGODB_ADMIN_ROLES as readonly string[]).includes(parsed.role) ? 'admin' : fallback)

  return `{ role: ${jsString(parsed.role)}, db: ${jsString(db)} }`
}

function createScript(r: ResolvedConnection, source: string): string {
  const fallback = r.database ?? source
  const documents: string[] = []
  const skipped: string[] = []

  for (const entry of r.roles) {
    const document = roleDocument(entry, fallback)

    if (document === null) {
      skipped.push(`// skipped, not role or role@db: ${jsString(entry)}`)
    } else {
      documents.push(document)
    }
  }

  const roles = documents.length === 0 ? '[]' : `[\n${documents.map((document) => `    ${document}`).join(',\n')}\n  ]`

  return joinLines([
    useDatabase(source),
    'db.createUser({',
    `  user: ${jsString(r.username)},`,
    `  pwd: ${jsString(r.password ?? MASK)},`,
    `  roles: ${roles}`,
    '})',
    ...skipped,
    r.database === null ? null : DATABASE_NOTE
  ])
}

/** The outputs for a MongoDB user: URIs, the `mongosh` commands, driver snippets, env blocks and the create script. */
export function mongodbOutputs(r: ResolvedConnection): ConnectionOutput[] {
  const source = authSource(r)
  const uri = connectionUri(r, source)
  const name = replicaSet(r)
  const hostArgument = name === null ? hostList(r) : `${name}/${hostList(r)}`
  // mongosh reads a lone `--host` up to its first colon, so one IPv6 node and no replica set goes as a connection string
  // with no user in it. A list of hosts and `set/host` are read as they are.
  const lone = name === null && r.nodes.length === 1 ? r.nodes[0] : undefined
  const where = lone?.host.startsWith('[')
    ? shellQuote(`mongodb://${lone.host}:${String(lone.port)}/${r.tls ? '' : '?tls=false'}`)
    : `--host ${shellQuote(hostArgument)}`
  const flags = `mongosh ${where}${r.tls ? ' --tls' : ''} -u ${shellQuote(r.username)} --authenticationDatabase ${shellQuote(source)} -p`
  const nodeSnippet = joinLines([
    "import { MongoClient } from 'mongodb'",
    '',
    `const client = new MongoClient(${jsString(uri)})`,
    'await client.connect()',
    r.database === null ? null : `const db = client.db(${jsString(r.database)})`
  ])
  const mongooseOptions = r.database === null ? '' : `, { dbName: ${jsString(r.database)} }`
  const mongooseSnippet = joinLines([
    "import mongoose from 'mongoose'",
    '',
    `await mongoose.connect(${jsString(uri)}${mongooseOptions})`
  ])
  const split = joinLines([
    r.srvHost === null ? envAssignment('MONGODB_HOSTS', hostList(r)) : envAssignment('MONGODB_SRV_HOST', r.srvHost),
    r.database === null ? null : envAssignment('MONGODB_DATABASE', r.database),
    envAssignment('MONGODB_USER', r.username),
    envAssignment('MONGODB_PASSWORD', r.password ?? MASK),
    envAssignment('MONGODB_AUTH_SOURCE', source),
    name === null ? null : envAssignment('MONGODB_REPLICA_SET', name),
    r.tls ? envAssignment('MONGODB_TLS', 'true') : null
  ])

  return [
    output('mongodb.uri', 'uri', 'text', 'Connection string', uri, true),
    output('mongodb.mongosh', 'command', 'shell', 'mongosh, with the connection string', `mongosh ${shellQuote(uri)}`, true),
    // `mongosh --host` takes no DNS seed list: with one, the connection string is the only way in.
    ...(r.srvHost === null
      ? [output('mongodb.mongosh-flags', 'command', 'shell', 'mongosh, asking for the password', flags, false)]
      : []),
    output('mongodb.node', 'snippet', 'javascript', 'Node.js driver', nodeSnippet, true),
    output('mongodb.mongoose', 'snippet', 'javascript', 'Mongoose', mongooseSnippet, true),
    output('mongodb.compass', 'uri', 'text', 'MongoDB Compass connection string', uri, true),
    output('mongodb.env-uri', 'env', 'dotenv', 'Environment variable', envAssignment('MONGODB_URI', uri), true),
    output('mongodb.env', 'env', 'dotenv', 'Environment variables, split', split, true),
    output('mongodb.create', 'script', 'javascript', 'Create script (mongosh)', createScript(r, source), true)
  ]
}
