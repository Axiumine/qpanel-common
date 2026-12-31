import { cypherIdentifier, cypherString, envAssignment, joinLines, jsString, shellQuote } from './escape.mjs'
import { output } from './output.mjs'
import { primaryNode, type ResolvedConnection } from './resolve.mjs'
import { type ConnectionOutput, MASK } from './types.mjs'

/** The role every Neo4j user holds: there is nothing to grant. */
const PUBLIC_ROLE = 'PUBLIC'

/**
 * Users and roles are kept in the `system` database. A role the catalogue does not know is written too: it is a name, quoted
 * as one, and a server may have roles of its own.
 */
function createScript(r: ResolvedConnection): string {
  const user = cypherIdentifier(r.username)
  const roles = [...new Set(r.roles)].filter((role) => role !== PUBLIC_ROLE)

  return joinLines([
    '// Run against the system database: cypher-shell -d system',
    '// CREATE DATABASE and GRANT ROLE need Neo4j Enterprise Edition.',
    r.database === null ? null : `CREATE DATABASE ${cypherIdentifier(r.database)} IF NOT EXISTS;`,
    `CREATE USER ${user} SET PASSWORD ${cypherString(r.password ?? MASK)} CHANGE NOT REQUIRED;`,
    ...roles.map((role) => `GRANT ROLE ${cypherIdentifier(role)} TO ${user};`)
  ])
}

/**
 * The outputs for a Neo4j user: the Bolt URI, `cypher-shell`, the driver snippet, env blocks and the create script. They name
 * the first node (`nodeChoice`): a `neo4j://` URI makes the driver ask it for the rest of a cluster. The URI never holds the
 * user or the password, which the drivers take apart from it.
 */
export function neo4jOutputs(r: ResolvedConnection): ConnectionOutput[] {
  const { host, port } = primaryNode(r)
  const password = r.password ?? MASK
  const uri = `neo4j${r.tls ? '+s' : ''}://${host}:${String(port)}`
  // The long forms with `=`: a value that starts with `-` is then not read as an option.
  const flags = `cypher-shell -a ${shellQuote(uri)} --username=${shellQuote(r.username)}`
  const database = r.database === null ? '' : ` --database=${shellQuote(r.database)}`
  const command = `${flags} --password=${shellQuote(password)}${database}`
  const snippet = joinLines([
    "import neo4j from 'neo4j-driver'",
    '',
    `const driver = neo4j.driver(${jsString(uri)}, neo4j.auth.basic(${jsString(r.username)}, ${jsString(password)}))`,
    'await driver.verifyConnectivity()',
    `const session = driver.session(${r.database === null ? '' : `{ database: ${jsString(r.database)} }`})`
  ])
  const uriVariable = envAssignment('NEO4J_URI', uri)
  const env = joinLines([
    uriVariable,
    envAssignment('NEO4J_USERNAME', r.username),
    envAssignment('NEO4J_PASSWORD', password),
    r.database === null ? null : envAssignment('NEO4J_DATABASE', r.database)
  ])

  return [
    output('neo4j.uri', 'uri', 'text', 'Connection string', uri, false),
    output('neo4j.cypher-shell', 'command', 'shell', 'cypher-shell', command, true),
    output(
      'neo4j.cypher-shell-flags',
      'command',
      'shell',
      'cypher-shell, asking for the password',
      `${flags}${database}`,
      false
    ),
    output('neo4j.node', 'snippet', 'javascript', 'Node.js driver', snippet, true),
    output('neo4j.env-uri', 'env', 'dotenv', 'Environment variable', uriVariable, false),
    output('neo4j.env', 'env', 'dotenv', 'Environment variables', env, true),
    output('neo4j.create', 'script', 'cypher', 'Create script', createScript(r), true)
  ]
}
