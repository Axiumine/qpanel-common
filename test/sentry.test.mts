import { describe, expect, it, vi } from 'vitest'

import { buildSentryOptions, scrubSentryEvent, withholdText, withoutSessionIntegrations } from '../src/observability/sentry.mts'

// Every credential below is made up for this file, and none has the shape of a vendor's key. The expected lists are written
// out here and never imported: a test that reads the list it pins would pin nothing.

const DSN = 'https://public@collector.example/1'
const UUID = '11111111-2222-4333-8444-555555555555'
const FAKE = 'obviously-fake-value'

/** Scrubs a copy of `{ probe: value }` and answers what became of the value. */
function scrubbed(value: unknown): unknown {
  return (scrubSentryEvent({ probe: value }) as { probe?: unknown }).probe
}

/** `levels` objects, one inside the other, around a string. */
function nestedObjects(levels: number): unknown {
  let value: unknown = 'bottom'
  for (let level = 0; level < levels; level += 1) value = { next: value }

  return value
}

/** `levels` arrays, one inside the other, around a string. */
function nestedArrays(levels: number): unknown {
  let value: unknown = 'bottom'
  for (let level = 0; level < levels; level += 1) value = [value]

  return value
}

/** `levels` objects that each serialise to the next one, and then a plain object. */
function nestedSerialisers(levels: number): unknown {
  let value: unknown = { end: 'kept' }
  for (let level = 0; level < levels; level += 1) {
    const next = value
    value = { toJSON: () => next }
  }

  return value
}

describe('buildSentryOptions', () => {
  it.each([
    ['absent', {}],
    ['undefined', { dsn: undefined, environment: 'production' }],
    ['empty', { dsn: '', environment: 'production' }]
  ])('answers undefined when the DSN is %s: nothing is initialised, nothing is sent', (_label, config) => {
    const httpIntegration = vi.fn()

    expect(buildSentryOptions(config, httpIntegration)).toBeUndefined()
    expect(httpIntegration).not.toHaveBeenCalled()
  })

  it('answers exactly these options: every category of data off, no request body, no log, no metric, no TLS, no PII', () => {
    const integration = { name: 'Http' }
    const httpIntegration = vi.fn(() => integration)
    const options = buildSentryOptions({ dsn: DSN, environment: 'production' }, httpIntegration)

    expect(options).toStrictEqual({
      dsn: DSN,
      environment: 'production',
      integrations: [integration],
      dataCollection: {
        userInfo: false,
        cookies: false,
        httpHeaders: { request: false, response: false },
        httpBodies: [],
        urlQueryParams: false,
        graphQL: { document: false, variables: false },
        genAI: { inputs: false, outputs: false },
        databaseQueryData: false,
        stackFrameVariables: false,
        frameContextLines: 0
      },
      enableLogs: false,
      enableMetrics: false,
      beforeSend: scrubSentryEvent,
      beforeSendTransaction: scrubSentryEvent
    })
    expect(httpIntegration).toHaveBeenCalledTimes(1)
    expect(httpIntegration).toHaveBeenCalledWith({ maxIncomingRequestBodySize: 'none', trackIncomingRequestsAsSessions: false })
  })

  it.each([
    ['absent', {}],
    ['undefined', { environment: undefined }],
    ['empty', { environment: '' }]
  ])('labels an environment that is %s unknown, never development', (_label, config) => {
    expect(buildSentryOptions({ dsn: DSN, ...config }, vi.fn())?.environment).toBe('unknown')
  })
})

describe('withoutSessionIntegrations', () => {
  it('takes out the process session, keeps the rest in order and leaves its input as it was', () => {
    const defaults = [{ name: 'Http' }, { name: 'ProcessSession' }, { name: 'Console' }]

    expect(withoutSessionIntegrations(defaults)).toEqual([{ name: 'Http' }, { name: 'Console' }])
    expect(defaults).toHaveLength(3)
  })
})

describe('scrubSentryEvent: the keys it removes', () => {
  it.each([
    'request',
    'user',
    'headers',
    'body',
    'query',
    'variables',
    'arguments',
    'vars',
    'key',
    'keys',
    'kek',
    'dek',
    'dsn',
    'ip',
    'ip_address',
    'REMOTE_ADDR',
    'remoteAddress',
    'client_ip',
    'clientAddress',
    'X-Real-IP',
    'Forwarded',
    'http.client_ip',
    'client.address',
    'client.port',
    'net.peer.ip',
    'net.host.ip',
    'net.sock.peer.addr',
    'net.sock.host.addr',
    'network.peer.address',
    'network.local.address',
    'http.query',
    'url.query',
    'http.fragment',
    'url.fragment',
    'graphql.source',
    'graphql.document',
    'graphql.variables'
  ])('removes the name %s', (key) => {
    expect(scrubbed({ [key]: FAKE, keep: 'kept' })).toStrictEqual({ keep: 'kept' })
  })

  it.each([
    'http.request.header.x-custom',
    'HTTP.Response.Header.Content-Type',
    'http.request.header.x_added_later',
    'graphql.variables.input'
  ])('removes %s by its prefix', (key) => {
    expect(scrubbed({ [key]: FAKE, keep: 'kept' })).toStrictEqual({ keep: 'kept' })
  })

  it.each([
    'newPassword',
    'DB_PASSWD',
    'ssh_passphrase',
    'secretValue',
    'plain_text',
    'setupToken',
    'access_token',
    'refreshToken',
    'emailChangeToken',
    'Set-Cookie',
    'Proxy-Authorization',
    'credentials',
    'x-api-key',
    'SOCKETLABS_SERVER_ID',
    'QPANEL_MASTER_KEY_PATH',
    'KEYGRIP_KEK',
    'dataKey',
    'wrapped_dek',
    'cipherText',
    'DATABASE_URL_TEST',
    'DATABASE_MIGRATOR_URL',
    'redis_url',
    'connectionString',
    'connection_url',
    'connectionUri',
    'http.user_agent',
    'X-Forwarded-For',
    'query_string'
  ])('removes %s for what its name contains', (key) => {
    expect(scrubbed({ [key]: FAKE, keep: 'kept' })).toStrictEqual({ keep: 'kept' })
  })

  it.each([
    'http.method',
    'http.request.method',
    'http.response.status_code',
    'url.path',
    'server.address',
    'net.peer.port',
    'infer_ip',
    'requestId',
    'userCount',
    'keyspace',
    'description',
    'data',
    'trace_id',
    'message'
  ])('keeps %s', (key) => {
    expect(scrubbed({ [key]: 'kept' })).toStrictEqual({ [key]: 'kept' })
  })

  it('removes a key wherever it sits, whatever it holds', () => {
    expect(
      scrubSentryEvent({ extra: { list: [{ deeper: { password: { nested: FAKE }, count: 1 } }] }, cookies: [FAKE] })
    ).toStrictEqual({ extra: { list: [{ deeper: { count: 1 } }] } })
  })

  it.each([
    ['a session token', `access:${UUID}`],
    ['a query string', '/confirm?code=abc'],
    ['a token value', 'token=abc']
  ])('removes a key that is itself %s', (_label, key) => {
    expect(scrubbed({ [key]: 1, keep: 'kept' })).toStrictEqual({ keep: 'kept' })
  })

  it('does not read the value of a key it removes', () => {
    const source = {
      get password(): string {
        throw new Error('read')
      },
      keep: 'kept'
    }

    expect(scrubbed(source)).toStrictEqual({ keep: 'kept' })
  })
})

describe('scrubSentryEvent: console breadcrumbs', () => {
  it('takes the message and the data of what the process printed, the setup token among it, and keeps that it printed', () => {
    const event = {
      breadcrumbs: [
        { category: 'console', level: 'log', timestamp: 1, message: `Setup token: ${FAKE}`, data: { logger: 'console' } },
        { category: 'http', level: 'info', timestamp: 2, message: 'sent', data: { status_code: 200 } }
      ]
    }

    expect(scrubSentryEvent(event)).toStrictEqual({
      breadcrumbs: [
        { category: 'console', level: 'log', timestamp: 1 },
        { category: 'http', level: 'info', timestamp: 2, message: 'sent', data: { status_code: 200 } }
      ]
    })
  })
})

describe('scrubSentryEvent: free text', () => {
  it.each([
    [
      'postgres',
      `connect postgres://app:${FAKE}@db.test:5432/qpanel failed`,
      'connect postgres://[Filtered]@db.test:5432/qpanel failed'
    ],
    ['postgresql, / and @ in the password', 'postgresql://app:pa/s@s@db.test/x', 'postgresql://[Filtered]@db.test/x'],
    ['postgres, ? and # in the password', 'postgres://app:p?a#s@db.test/x', 'postgres://[Filtered]@db.test/x'],
    ['redis, / in the password', 'redis://app:a/b@cache.test:6379', 'redis://[Filtered]@cache.test:6379'],
    ['rediss, / in the password', 'rediss://app:a/b@cache.test:6379', 'rediss://[Filtered]@cache.test:6379'],
    ['mysql, / in the password', 'mysql://app:a/b@db.test/x', 'mysql://[Filtered]@db.test/x'],
    ['mariadb, / in the password', 'jdbc:mariadb://app:a/b@db.test/x', 'jdbc:mariadb://[Filtered]@db.test/x'],
    ['mongodb, / in the password', 'mongodb://app:a/b@db.test/x', 'mongodb://[Filtered]@db.test/x'],
    ['mongodb+srv, / in the password', 'mongodb+srv://app:a/b@db.test/x', 'mongodb+srv://[Filtered]@db.test/x'],
    ['an upper case scheme', 'REDIS://app:a/b@cache.test', 'REDIS://[Filtered]@cache.test'],
    ['neo4j, / in the password', 'neo4j://app:a/b@graph.test:7687', 'neo4j://[Filtered]@graph.test:7687'],
    ['neo4j+s, / in the password', 'neo4j+s://app:a/b@graph.test', 'neo4j+s://[Filtered]@graph.test'],
    ['neo4j+ssc, / in the password', 'neo4j+ssc://app:a/b@graph.test', 'neo4j+ssc://[Filtered]@graph.test'],
    ['bolt, / in the password', 'bolt://app:a/b@graph.test', 'bolt://[Filtered]@graph.test'],
    ['bolt+s, / in the password', 'bolt+s://app:a/b@graph.test', 'bolt+s://[Filtered]@graph.test'],
    ['an api-key header', "curl -H 'api-key: fake-key' https://q.test", "curl -H 'api-key: [Filtered]' https://q.test"],
    ['the apiKey of a client', 'apiKey: "fake-key" }', 'apiKey: "[Filtered]" }'],
    ['an apiKey in single quotes', "apiKey:'fake-key', port", "apiKey:'[Filtered]', port"],
    ['an api-key before a semicolon', 'api-key:  fake-key; next', 'api-key:  [Filtered]; next'],
    ['an apiKey before a brace', 'apiKey: fake-key}', 'apiKey: [Filtered]}'],
    ['an API key variable', "QDRANT_API_KEY='fake key' curl", 'QDRANT_API_KEY=[Filtered] curl'],
    ['an api-key value', 'sent api-key=abc123&next=1', 'sent api-key=[Filtered]&next=1'],
    ['an apikey value', 'sent apikey=abc123', 'sent apikey=[Filtered]'],
    ['a JSON API key', '{"apiKey":"fake-key","n":1}', '{"apiKey":"[Filtered]","n":1}'],
    ['a JSON api-key', '{"api-key": "fake-key"}', '{"api-key": "[Filtered]"}'],
    ['a JSON api_key', '{"api_key":"fake-key"}', '{"api_key":"[Filtered]"}'],
    [
      'two database URLs',
      'redis://a:b/c@one.test then redis://d:e/f@two.test',
      'redis://[Filtered]@one.test then redis://[Filtered]@two.test'
    ],
    ['an https URL', 'GET https://user:fake-pw@host.test/x', 'GET https://[Filtered]@host.test/x'],
    [
      'two other URLs',
      'amqp://a:b@one.test and https://c@two.test',
      'amqp://[Filtered]@one.test and https://[Filtered]@two.test'
    ],
    ['a query string', 'POST https://host.test/confirm?email=a%40b.test&x=1 failed', 'POST https://host.test/confirm failed'],
    ['a fragment', 'at https://host.test/page#part done', 'at https://host.test/page done'],
    ['a path after a space', 'GET /confirm?code=abc done', 'GET /confirm done'],
    ['a path at the start', '/confirm#code', '/confirm'],
    ['two queries', '/a?b=1 /c?d=2', '/a /c'],
    ['a quoted path', 'no route for "/confirm?code=abc"', 'no route for "/confirm'],
    ['a token value', 'sent token=abc123&next=1', 'sent token=[Filtered]&next=1'],
    [
      'two cookies',
      'refresh_token=abc; refresh_token.sig=def; theme=dark',
      'refresh_token=[Filtered]; refresh_token.sig=[Filtered]; theme=dark'
    ],
    ['a token before a comma', 'TOKEN=abc,def', 'TOKEN=[Filtered],def'],
    ['a token before a hash', 'token=abc#def', 'token=[Filtered]#def'],
    ['a token before a double quote', 'token=abc"', 'token=[Filtered]"'],
    ['a token before a single quote', "token=abc'", "token=[Filtered]'"],
    ['a token before a space', 'token=abc def', 'token=[Filtered] def'],
    ['a double-quoted token', 'token="fake value" rest', 'token=[Filtered] rest'],
    ['a single-quoted password', "PGPASSWORD='fake pw; more' psql", 'PGPASSWORD=[Filtered] psql'],
    ['a quoted value cut short', 'token="fake value', 'token=[Filtered]'],
    ['a single-quoted value cut short', "token='fake value", 'token=[Filtered]'],
    ['a client secret', 'client_secret=abc', 'client_secret=[Filtered]'],
    ['a bearer header', 'Authorization: Bearer abcd.ef~g+h/i=j:k-l_m end', 'Authorization: Bearer [Filtered] end'],
    ['a bearer of eight characters', 'bearer abcdefgh', 'bearer [Filtered]'],
    ['spaces after bearer', 'Bearer   abcdefgh', 'Bearer   [Filtered]'],
    ['two bearers', 'Bearer abcdefgh Bearer ijklmnop', 'Bearer [Filtered] Bearer [Filtered]'],
    ['a bearer access token', `Bearer access:${UUID}`, 'Bearer [Filtered]'],
    ['a basic header', 'Authorization: Basic dXNlcjpwYXNzd29yZA== end', 'Authorization: Basic [Filtered] end'],
    ['a basic of eight characters', 'basic abcdefgh', 'basic [Filtered]'],
    ['spaces after basic', 'Basic    abcdefgh', 'Basic    [Filtered]'],
    ['every character a base64 value has', 'Basic ab+c/d=e-f_g9 end', 'Basic [Filtered] end'],
    ['a basic of nine characters, all taken', 'basic abcdefghi', 'basic [Filtered]'],
    ['a JSON Web Token', 'got eyJhbGciOiJIUzI1NiJ9.eyJhZG1pbiI6MX0.c2ln-_x back', 'got [Filtered] back'],
    ['a JSON Web Token without a signature', 'eyJhbGciOiJub25lIn0.eyJhZG1pbiI6MX0.', '[Filtered]'],
    ['a JSON Web Token with the least in each part', 'eyJabcd.efgh.', '[Filtered]'],
    ['a JSON Web Token after a word boundary', 'token:eyJhbGciOiJIUzI1NiJ9.eyJhZG1pbiI6MX0.c2ln done', 'token:[Filtered] done'],
    ['a JSON Web Token with every character base64url has', 'eyJa-b_cD.e-f_gH1.i-j_kL9', '[Filtered]'],
    [
      'a JSON password',
      'body {"email":"a@b.test","password":"fake pw \\" more"} sent',
      'body {"email":"a@b.test","password":"[Filtered]"} sent'
    ],
    ['a JSON password with spaces around the colon', '{"Password" : "fake"}', '{"Password" : "[Filtered]"}'],
    ['a JSON passwd', '{"passwd":"fake"}', '{"passwd":"[Filtered]"}'],
    ['a JSON token', '{"token":"fake"}', '{"token":"[Filtered]"}'],
    ['a JSON secret', '{"secret":"fake"}', '{"secret":"[Filtered]"}'],
    [
      'a JSON name that holds the word between dots and hyphens',
      '{"a.b-c.password.d-e":"fake"}',
      '{"a.b-c.password.d-e":"[Filtered]"}'
    ],
    ['a JSON value that ends at a bracket', '["secret":1]', '["secret":"[Filtered]"]'],
    ['a JSON value that ends at a space', '{"secret": 12 }', '{"secret": "[Filtered]" }'],
    ['a JSON token that is a number', '{"refresh_token":12345,"ok":true}', '{"refresh_token":"[Filtered]","ok":true}'],
    ['a JSON secret that is cut short', '{"client-secret":"fake pw', '{"client-secret":"[Filtered]"'],
    ['a JSON authorization header', '{"authorization":"Basic YWJjZGVmZ2g="}', '{"authorization":"[Filtered]"}'],
    [
      'a variable of the wrong type, quoted by graphql-js',
      'Variable "$password" got invalid value "hunter2"; String cannot represent a non string value: 12345',
      'Variable "$password" got invalid value [Filtered]; String cannot represent a non string value: [Filtered]'
    ],
    [
      'a literal of the wrong type',
      'Expected value of type "Int!", found "hunter2"; Int cannot represent non-integer value: "hunter2"',
      'Expected value of type "Int!", found [Filtered]; Int cannot represent non-integer value: [Filtered]'
    ],
    [
      'a value cut short',
      'Variable "$password" got invalid value "hunter2',
      'Variable "$password" got invalid value [Filtered]'
    ],
    // Cut short with words after it: the whole rest is the value, as the quote that never closes has no end.
    ['a value cut short, with more words after it', 'got invalid value "hunter2 and more words', 'got invalid value [Filtered]'],
    ['a quoted value with an escaped quote', 'got invalid value "ab\\"cd" rest', 'got invalid value [Filtered] rest'],
    [
      'an enum value cut short',
      'Value "hunter2 does not exist in "Role" enum.',
      'Value [Filtered] does not exist in "Role" enum.'
    ],
    [
      'a token the parser did not expect, cut short',
      'Syntax Error: Unexpected Name "hunter2',
      'Syntax Error: Unexpected Name [Filtered]'
    ],
    [
      'an enum value that does not exist',
      'Value "hunter2" does not exist in "Role" enum.',
      'Value [Filtered] does not exist in "Role" enum.'
    ],
    [
      'a token the parser did not expect',
      'Syntax Error: Unexpected Name "hunter2".',
      'Syntax Error: Unexpected Name [Filtered].'
    ],
    [
      'a string the parser did not expect',
      'Syntax Error: Unexpected String "a \\" b" here',
      'Syntax Error: Unexpected String [Filtered] here'
    ],
    ['an access token', `no session for access:${UUID}.`, 'no session for access:[Filtered].'],
    ['a refresh token in a key', `qpanel_dev:refresh:${UUID}`, 'qpanel_dev:refresh:[Filtered]'],
    ['an upper case token', 'REFRESH:ABCDEF12-3456', 'REFRESH:[Filtered]'],
    ['a token of eight characters', 'access:1111aaaa', 'access:[Filtered]'],
    ['two session tokens', `access:${UUID} refresh:${UUID}`, 'access:[Filtered] refresh:[Filtered]']
  ])('takes the credential out of %s', (_label, text, expected) => {
    expect(scrubbed(text)).toBe(expected)
  })

  it.each([
    ['an at sign in a path', 'https://host.test/a@b'],
    ['a scoped package in a stack frame', 'file:///srv/app/node_modules/@sentry/node/build/index.js'],
    ['a question', 'is it done?'],
    ['a question mark in a relative name', 'a/b?c'],
    ['a question mark after a dotted name', './b?c'],
    ['a question mark after a hyphenated name', 'a-/b?c'],
    ['a private method', 'Session.#rotate'],
    ['the words bearer token', 'bearer token missing'],
    ['a bearer of seven characters', 'Bearer abcdefg'],
    ['a basic of seven characters', 'basic abcdefg'],
    ['the word basic', 'the basic idea'],
    ['a JSON Web Token header alone', 'eyJhbGciOiJIUzI1NiJ9'],
    ['a JSON member that is not a credential', '{"email":"a@b.test","count":3}'],
    ['the word password in a message', 'The password must be at least 12 characters long.'],
    ['a quote on another line than the unexpected word', 'Unexpected thing\nthen "kept"'],
    ['a lower-case value', 'value "kept" does not exist'],
    ['a lower-case unexpected', 'unexpected name "kept"'],
    ['a JWT with parts that are too short', 'eyJabc.defg.hij'],
    ['an error that quotes no value', 'Field "email" of required type "String!" was not provided.'],
    ['an access that was denied', 'access:denied'],
    ['seven characters after access', 'access:1111aaa'],
    ['the word token', 'the token expired'],
    ['an email address', 'sent to admin@example.test']
  ])('leaves %s as it is', (_label, text) => {
    expect(scrubbed(text)).toBe(text)
  })

  it('scrubs every string of an event, wherever it is', () => {
    const text = `access:${UUID}`
    const clean = 'access:[Filtered]'
    const make = (value: string) => ({
      message: value,
      transaction: value,
      tags: { operation: value },
      exception: { values: [{ type: 'Error', value }] },
      breadcrumbs: [{ category: 'http', message: value }],
      spans: [{ description: value, data: { 'sentry.op': value } }],
      extra: { list: [value, [value]] }
    })

    expect(scrubSentryEvent(make(text))).toStrictEqual(make(clean))
  })
})

describe('scrubSentryEvent: URL attributes', () => {
  it.each(['url', 'url.full', 'http.url', 'http.target', 'referer', 'Referrer'])(
    'keeps %s up to its query, spaces, lines and all',
    (key) => {
      expect(scrubbed({ [key]: 'confirm?email=a b\nmore#fragment' })).toStrictEqual({ [key]: 'confirm' })
    }
  )

  it('cuts at a fragment too', () => {
    expect(scrubbed({ url: 'confirm#a b' })).toStrictEqual({ url: 'confirm' })
  })

  it('takes the credentials out before it cuts, so that a ? in a password leaves nothing behind', () => {
    expect(scrubbed({ url: 'redis://app:pa?ss#w@cache.test:6379/0?x=1' })).toStrictEqual({
      url: 'redis://[Filtered]@cache.test:6379/0'
    })
  })

  it('scrubs what remains of the address', () => {
    expect(scrubbed({ url: 'confirm/token=abc' })).toStrictEqual({ url: 'confirm/token=[Filtered]' })
  })

  it('walks a URL attribute that is not text', () => {
    expect(scrubbed({ url: { token: FAKE, path: '/a?b' } })).toStrictEqual({ url: { path: '/a' } })
  })

  it('does not cut text under another key', () => {
    expect(scrubbed({ note: 'confirm?x' })).toStrictEqual({ note: 'confirm?x' })
  })
})

describe('scrubSentryEvent: a whole event', () => {
  const frame = {
    filename: 'file:///srv/app/node_modules/@axiumine/qpanel-common/dist/session/revoke.mjs',
    function: 'async revokeSessionFamily',
    module: 'revoke',
    lineno: 12,
    colno: 3,
    in_app: true
  }
  const structure = {
    event_id: '0123456789abcdef0123456789abcdef',
    timestamp: 1_790_000_000.5,
    platform: 'node',
    level: 'error',
    environment: 'staging',
    server_name: 'app-host',
    sdk: { name: 'sentry.javascript.node', version: '10.0.0', integrations: ['Http'], settings: { infer_ip: 'never' } },
    modules: { koa: '3.0.0', '@sentry/node': '10.0.0' },
    contexts: {
      trace: {
        trace_id: '0123456789abcdef0123456789abcdef',
        span_id: '0123456789abcdef',
        op: 'http.server',
        data: { 'http.method': 'POST', 'url.path': '/resource', 'url.full': 'https://host.test/resource' }
      },
      runtime: { name: 'node', version: 'v26.15.1' }
    },
    exception: { values: [{ type: 'TypeError', value: 'x is not a function', stacktrace: { frames: [frame] } }] }
  }

  it('keeps everything that says what failed and where', () => {
    expect(scrubSentryEvent(structure)).toStrictEqual(structure)
  })

  it('leaves no credential, address or agent anywhere in a serialised event', () => {
    const sentinel = 'SENTINEL'
    const event = {
      ...structure,
      request: { url: `https://host.test/?token=${sentinel}`, data: sentinel, cookies: { refresh_token: sentinel } },
      user: { ip_address: sentinel },
      contexts: {
        trace: {
          data: {
            'http.client_ip': sentinel,
            'http.user_agent': sentinel,
            'http.request.header.authorization': sentinel,
            'url.full': `https://host.test/resource?token=${sentinel}`
          }
        },
        response: { headers: { 'set-cookie': sentinel } }
      },
      exception: {
        values: [
          {
            value: `postgres://app:${sentinel}@db.test/x Bearer ${sentinel}`,
            stacktrace: { frames: [{ ...frame, vars: { dsnText: sentinel } }] }
          }
        ]
      },
      breadcrumbs: [{ category: 'console', message: sentinel, data: { arguments: [sentinel] } }],
      extra: {
        password: sentinel,
        setupToken: sentinel,
        masterKey: sentinel,
        KEYGRIP_KEK: sentinel,
        keygripKeys: [sentinel],
        secret: sentinel,
        plaintext: sentinel,
        DATABASE_URL: sentinel,
        REDIS_PASSWORD: sentinel,
        SOCKETLABS_SERVER_APIKEY: sentinel
      }
    }

    expect(JSON.stringify(scrubSentryEvent(event))).not.toContain(sentinel)
  })

  it('answers a copy and leaves the event it was given untouched', () => {
    const event = { message: `access:${UUID}`, extra: { password: FAKE, list: [`access:${UUID}`] } }
    const before = structuredClone(event)

    expect(scrubSentryEvent(event)).not.toBe(event)
    expect(event).toStrictEqual(before)
  })

  it('hands the processing metadata of the SDK back unread: its live objects are not walked or copied', () => {
    const scope: Record<string, unknown> = { request: { cookies: FAKE } }
    scope['self'] = scope
    const metadata = { capturedSpanScope: scope, spanCountBeforeProcessing: 2 }
    const result = scrubSentryEvent({ message: 'x', sdkProcessingMetadata: metadata })

    expect(result).toStrictEqual({
      message: 'x',
      sdkProcessingMetadata: { ...metadata, dynamicSamplingContext: undefined }
    })
    expect(result?.sdkProcessingMetadata.capturedSpanScope).toBe(scope)
    expect(scope['request']).toStrictEqual({ cookies: FAKE })
  })

  it('scrubs the dynamic sampling context, which the SDK sends in the envelope header', () => {
    const dynamicSamplingContext = { public_key: 'public', transaction: 'GET /confirm?code=abc', user: FAKE }
    const result = scrubSentryEvent({ sdkProcessingMetadata: { dynamicSamplingContext } })

    expect(result?.sdkProcessingMetadata).toStrictEqual({
      dynamicSamplingContext: { public_key: 'public', transaction: 'GET /confirm' }
    })
    expect(dynamicSamplingContext.transaction).toBe('GET /confirm?code=abc')
  })

  it('counts the dynamic sampling context from the depth of the metadata', () => {
    const depth = (levels: number): string =>
      JSON.stringify(scrubSentryEvent({ sdkProcessingMetadata: { dynamicSamplingContext: nestedObjects(levels) } }))

    expect(depth(32)).toContain('bottom')
    expect(depth(33)).not.toContain('bottom')
  })

  it('adds no processing metadata to an event that has none', () => {
    expect(scrubSentryEvent({ message: 'x' })).toStrictEqual({ message: 'x' })
  })
})

describe('scrubSentryEvent: values that are not plain data', () => {
  it.each([
    ['a number', 7],
    ['a boolean', false],
    ['null', null],
    ['undefined', undefined]
  ])('keeps %s', (_label, value) => {
    expect(scrubbed(value)).toBe(value)
  })

  it.each([
    ['a Buffer', Buffer.from('fake key bytes')],
    ['a typed array', new Uint8Array([1, 2, 3])],
    ['a data view', new DataView(new ArrayBuffer(2))],
    ['a function', () => FAKE],
    ['a function with a serialiser of its own', Object.assign(() => FAKE, { toJSON: () => FAKE })]
  ])('replaces %s', (_label, value) => {
    expect(scrubbed(value)).toBe('[Filtered]')
  })

  it('scrubs what a date serialises to', () => {
    expect(scrubbed(new Date('2026-11-28T10:00:00.000Z'))).toBe('2026-11-28T10:00:00.000Z')
  })

  it('scrubs what a URL object serialises to', () => {
    expect(scrubbed(new URL('https://app:fake-pw@host.test/x?token=abc'))).toBe('https://[Filtered]@host.test/x')
  })

  it('scrubs what a class with toJSON serialises to, calling it on the object', () => {
    class Holder {
      inner = { password: FAKE, name: 'kept' }

      toJSON(): unknown {
        return this.inner
      }
    }

    expect(scrubbed(new Holder())).toStrictEqual({ name: 'kept' })
  })

  it('walks an object whose toJSON is not a function', () => {
    expect(scrubbed({ toJSON: 'text', password: FAKE })).toStrictEqual({ toJSON: 'text' })
  })
})

describe('scrubSentryEvent: cycles and depth', () => {
  it('marks an object that contains itself', () => {
    const loop: Record<string, unknown> = { name: 'kept' }
    loop['self'] = loop

    expect(scrubbed(loop)).toStrictEqual({ name: 'kept', self: '[Repeated]' })
  })

  it('marks an array that contains itself', () => {
    const loop: unknown[] = ['kept']
    loop.push(loop)

    expect(scrubbed(loop)).toStrictEqual(['kept', '[Repeated]'])
  })

  it('marks an event that contains itself', () => {
    const event: Record<string, unknown> = { message: 'x' }
    event['self'] = event

    expect(scrubSentryEvent(event)).toStrictEqual({ message: 'x', self: '[Repeated]' })
  })

  it('marks an object that serialises to itself', () => {
    const loop = {
      toJSON(): unknown {
        return this
      }
    }

    expect(scrubbed(loop)).toBe('[Repeated]')
  })

  it('reads an object referenced twice once', () => {
    const shared = { name: 'kept' }

    expect(scrubbed([shared, shared])).toStrictEqual([{ name: 'kept' }, '[Repeated]'])
  })

  it.each([
    ['objects', nestedObjects, 'next'],
    ['arrays', nestedArrays, '0']
  ])('reads %s 32 levels below the event, and no deeper', (_label, nest, step) => {
    const innermost = (value: unknown, levels: number): unknown => {
      let current = value
      for (let level = 1; level < levels; level += 1) current = (current as Record<string, unknown>)[step]

      return current
    }

    expect(innermost(scrubbed(nest(32)), 32)).toStrictEqual(nest(1))
    expect(innermost(scrubbed(nest(33)), 33)).toBe('[Filtered]')
  })

  it('counts a serialiser as a level', () => {
    expect(scrubbed(nestedSerialisers(31))).toStrictEqual({ end: 'kept' })
    expect(scrubbed(nestedSerialisers(32))).toBe('[Filtered]')
  })

  it('survives a hundred thousand levels and passes nothing of the bottom on', () => {
    const result = scrubSentryEvent({ deep: nestedObjects(100_000) })

    expect(result).not.toBeNull()
    expect(JSON.stringify(result)).not.toContain('bottom')
  })
})

describe('scrubSentryEvent: fail closed', () => {
  const fail = (): never => {
    throw new Error(FAKE)
  }

  it.each([
    ['a getter throws', Object.defineProperty({}, 'name', { enumerable: true, get: fail })],
    ['a serialiser throws', { toJSON: fail }],
    ['the keys cannot be listed', new Proxy({}, { ownKeys: fail })]
  ])('drops the event when %s', (_label, value) => {
    expect(scrubSentryEvent({ probe: value })).toBeNull()
  })
})

describe('withholdText', () => {
  /** An error event that says things in every place text can sit. */
  const talkative = () => ({
    type: undefined,
    environment: 'staging',
    message: 'Tr0ub4dor in a message',
    logentry: { message: 'Tr0ub4dor in a log entry' },
    extra: { __serialized__: { note: 'Tr0ub4dor in an object' } },
    breadcrumbs: [{ message: 'Tr0ub4dor in a breadcrumb' }],
    request: { url: 'https://host.test/x' },
    user: { id: 'Tr0ub4dor' },
    exception: {
      values: [
        { type: 'Error', value: 'Tr0ub4dor in the cause', stacktrace: { frames: [{ function: 'login', lineno: 3 }] } },
        { type: 'TypeError', value: 'Tr0ub4dor in the error' }
      ]
    }
  })

  it('replaces every exception message and drops every other text, the request and the user, keeping the class and the frames', () => {
    expect(withholdText(talkative())).toStrictEqual({
      type: undefined,
      environment: 'staging',
      exception: {
        values: [
          { type: 'Error', value: '[Filtered]', stacktrace: { frames: [{ function: 'login', lineno: 3 }] } },
          { type: 'TypeError', value: '[Filtered]' }
        ]
      }
    })
  })

  it('adds no exception to an event without one, and leaves the event it was given alone', () => {
    const event: { type: undefined; message: string; level: string; exception?: { values?: object[] } } = {
      type: undefined,
      message: 'text',
      level: 'error'
    }

    expect(withholdText(event)).toStrictEqual({ type: undefined, level: 'error' })
    expect(event.message).toBe('text')
    expect(withholdText({ exception: {} })).toStrictEqual({ exception: {} })
  })

  it('leaves the given event as it was, exceptions included', () => {
    const event = talkative()

    withholdText(event)

    expect(event).toStrictEqual(talkative())
  })
})
