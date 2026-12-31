import { envAssignment, joinLines, jsObject, jsString, shellQuote, uriComponent } from './escape.mjs'
import { output } from './output.mjs'
import { primaryNode, type ResolvedConnection } from './resolve.mjs'
import { type ConnectionOutput, MASK } from './types.mjs'

/** The vector size and the distance are the data's, not the instance's: they are left to be filled in. */
const COLLECTION_BODY = '{"vectors": {"size": <VECTOR_SIZE>, "distance": "<DISTANCE>"}}'

/** The collection of a key that names none. */
const COLLECTION_PLACEHOLDER = '<COLLECTION_NAME>'

function createScript(url: string, database: string | null, header: string): string {
  const collection = database === null ? COLLECTION_PLACEHOLDER : uriComponent(database)

  return joinLines([
    '# Replace <VECTOR_SIZE> with the length of your vectors, and <DISTANCE> with Cosine, Euclid, Dot or Manhattan.',
    `curl -X PUT ${shellQuote(`${url}/collections/${collection}`)} -H ${header} -H 'Content-Type: application/json' -d ${shellQuote(COLLECTION_BODY)}`
  ])
}

/**
 * The outputs for a Qdrant API key: the REST URL, `curl`, the JavaScript client, an env block and the script that creates the
 * collection. Qdrant has no users, so the user name (the key's name) is written nowhere and the password is the key. They name
 * the first node (`nodeChoice`): any node of a distributed cluster answers for it.
 */
export function qdrantOutputs(r: ResolvedConnection): ConnectionOutput[] {
  const { host, port } = primaryNode(r)
  const password = r.password ?? MASK
  const url = `${r.tls ? 'https' : 'http'}://${host}:${String(port)}`
  const header = shellQuote(`api-key: ${password}`)
  const path = r.database === null ? '/collections' : `/collections/${uriComponent(r.database)}`
  const curl = `curl ${shellQuote(`${url}${path}`)} -H ${header}`
  const snippet = joinLines([
    "import { QdrantClient } from '@qdrant/js-client-rest'",
    '',
    // ⚠️ `port` stands beside the URL: the client reads a URL on the default port of its scheme (80, 443) as port 6333.
    `const client = new QdrantClient(${jsObject([
      `url: ${jsString(url)}`,
      `port: ${String(port)}`,
      `apiKey: ${jsString(password)}`
    ])})`,
    r.database === null ? 'await client.getCollections()' : `await client.getCollection(${jsString(r.database)})`
  ])
  const env = joinLines([
    envAssignment('QDRANT_URL', url),
    envAssignment('QDRANT_API_KEY', password),
    r.database === null ? null : envAssignment('QDRANT_COLLECTION', r.database)
  ])

  return [
    output('qdrant.url', 'uri', 'text', 'REST URL', url, false),
    output('qdrant.curl', 'command', 'shell', 'curl', curl, true),
    output('qdrant.node', 'snippet', 'javascript', 'JavaScript client', snippet, true),
    output('qdrant.env', 'env', 'dotenv', 'Environment variables', env, true),
    output('qdrant.create', 'script', 'shell', 'Create script (curl)', createScript(url, r.database, header), true)
  ]
}
