import { describe, expect, it } from 'vitest'

import { buildConnectionOutputs } from '../src/connection/outputs.mts'
import { MASK } from '../src/connection/types.mts'
import { connectionInput, envVariables, HOSTILE_TEXTS, outputById, rows, runSnippet, shellCall } from './support/connection.mts'

const URL_TLS = 'https://db1.example.test:6333'

const BODY = '{"vectors": {"size": <VECTOR_SIZE>, "distance": "<DISTANCE>"}}'

const NOTE = '# Replace <VECTOR_SIZE> with the length of your vectors, and <DISTANCE> with Cosine, Euclid, Dot or Manhattan.'

/** Runs the client snippet and returns what it built the client with, then the call it made on it. */
async function clientCalls(snippet: string): Promise<unknown[]> {
  const calls: unknown[] = []

  await runSnippet(snippet, {
    QdrantClient: function (options: unknown) {
      calls.push(options)

      return {
        getCollection: (name: string) => calls.push(['getCollection', name]),
        getCollections: () => calls.push(['getCollections'])
      }
    }
  })

  return calls
}

describe('Qdrant outputs', () => {
  it('writes every output for a key of a collection, over TLS, and never the name of the key', () => {
    const outputs = buildConnectionOutputs(connectionInput('qdrant', { instance: { tls: true }, user: { username: 'ci-key' } }))

    expect(rows(outputs)).toEqual([
      ['qdrant.url', 'uri', 'text', 'REST URL', URL_TLS, false],
      ['qdrant.curl', 'command', 'shell', 'curl', `curl '${URL_TLS}/collections/shop' -H 'api-key: xS3cret-Pw'`, true],
      [
        'qdrant.node',
        'snippet',
        'javascript',
        'JavaScript client',
        [
          "import { QdrantClient } from '@qdrant/js-client-rest'",
          '',
          'const client = new QdrantClient({',
          `  url: "${URL_TLS}",`,
          '  port: 6333,',
          '  apiKey: "xS3cret-Pw"',
          '})',
          'await client.getCollection("shop")'
        ].join('\n'),
        true
      ],
      [
        'qdrant.env',
        'env',
        'dotenv',
        'Environment variables',
        [`QDRANT_URL='${URL_TLS}'`, "QDRANT_API_KEY='xS3cret-Pw'", "QDRANT_COLLECTION='shop'"].join('\n'),
        true
      ],
      [
        'qdrant.create',
        'script',
        'shell',
        'Create script (curl)',
        [
          NOTE,
          `curl -X PUT '${URL_TLS}/collections/shop' -H 'api-key: xS3cret-Pw' -H 'Content-Type: application/json' -d '${BODY}'`
        ].join('\n'),
        true
      ]
    ])
  })

  it('lists the collections for a key that names none, and leaves the name of the new one to be filled in', async () => {
    const outputs = buildConnectionOutputs(connectionInput('qdrant', { database: null, password: null }))
    const text = (id: string): string => outputById(outputs, id).text
    const url = 'http://db1.example.test:6333'

    expect(text('qdrant.url')).toBe(url)
    expect(text('qdrant.curl')).toBe(`curl '${url}/collections' -H 'api-key: ${MASK}'`)
    expect(await clientCalls(text('qdrant.node'))).toEqual([{ url, port: 6333, apiKey: MASK }, ['getCollections']])
    expect(text('qdrant.env')).toBe([`QDRANT_URL='${url}'`, `QDRANT_API_KEY='${MASK}'`].join('\n'))
    expect(shellCall(text('qdrant.create'), 'curl').args[2]).toBe(`${url}/collections/<COLLECTION_NAME>`)
  })

  it('gives the client the port of a URL on the default port of its scheme, an IPv6 node in brackets', async () => {
    const outputs = buildConnectionOutputs(
      connectionInput('qdrant', { instance: { tls: true }, nodes: [{ host: '2001:db8::1', port: 443, position: 0 }] })
    )

    expect(await clientCalls(outputById(outputs, 'qdrant.node').text)).toEqual([
      { url: 'https://[2001:db8::1]:443', port: 443, apiKey: 'xS3cret-Pw' },
      ['getCollection', 'shop']
    ])
  })

  it.each(HOSTILE_TEXTS.map((text) => [JSON.stringify(text), text] as const))(
    'carries a hostile key and collection exactly, in every place: %s',
    async (_label, text) => {
      const outputs = buildConnectionOutputs(connectionInput('qdrant', { database: text, password: text }))
      const url = 'http://db1.example.test:6333'
      const [target = '', ...header] = shellCall(outputById(outputs, 'qdrant.curl').text, 'curl').args
      const create = shellCall(outputById(outputs, 'qdrant.create').text, 'curl').args

      expect(target.startsWith(`${url}/collections/`)).toBe(true)
      expect(decodeURIComponent(target.slice(`${url}/collections/`.length))).toBe(text)
      expect(header).toEqual(['-H', `api-key: ${text}`])
      expect(create).toEqual(['-X', 'PUT', target, '-H', `api-key: ${text}`, '-H', 'Content-Type: application/json', '-d', BODY])
      expect(await clientCalls(outputById(outputs, 'qdrant.node').text)).toEqual([
        { url, port: 6333, apiKey: text },
        ['getCollection', text]
      ])
      expect(envVariables(outputById(outputs, 'qdrant.env').text, ['QDRANT_API_KEY', 'QDRANT_COLLECTION'])).toEqual(
        text.includes("'") ? {} : { QDRANT_API_KEY: text, QDRANT_COLLECTION: text }
      )
    }
  )
})
