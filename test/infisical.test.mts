import { describe, expect, it } from 'vitest'

import {
  describeInfisicalLoad,
  INFISICAL_SETTINGS,
  INFISICAL_TIMEOUT_MS,
  InfisicalError,
  type InfisicalFetch,
  type InfisicalOptions,
  type InfisicalRequestInit,
  loadInfisicalSecrets
} from '../src/config/infisical.mts'

// Every value below is made up for this file. The expected requests are written out here and never built from the source.

const CREDENTIAL = 'obviously-fake-identity-password'
const TOKEN = 'obviously-fake-access-token'
const VALUE = 'obviously-fake-value'

const LOGIN_URL = 'https://vault.example/api/v1/auth/universal-auth/login'

function settings(extra: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv {
  return {
    INFISICAL_URL: 'https://vault.example',
    INFISICAL_CLIENT_ID: 'identity-1',
    INFISICAL_CLIENT_SECRET: CREDENTIAL,
    INFISICAL_PROJECT_ID: 'project-1',
    INFISICAL_ENVIRONMENT: 'staging',
    ...extra
  }
}

function listUrl(folder: string): string {
  return (
    'https://vault.example/api/v4/secrets?projectId=project-1&environment=staging' +
    `&secretPath=${encodeURIComponent(folder)}&viewSecretValue=true&expandSecretReferences=true&includeImports=true`
  )
}

function entry(secretKey: string, secretValue: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return { secretKey, secretValue, secretValueHidden: false, ...extra }
}

function answer(body: unknown, status = 200): Awaited<ReturnType<InfisicalFetch>> {
  return { ok: status >= 200 && status < 300, status, json: () => Promise.resolve(body) }
}

interface Call {
  readonly url: string
  readonly init: InfisicalRequestInit
}

/** A made-up instance: the login, then one answer per folder in the order they are asked. */
function instance(folders: readonly unknown[], login: unknown = { accessToken: TOKEN }) {
  const calls: Call[] = []
  const queue = [login, ...folders]
  const fetch: InfisicalFetch = (url, init) => {
    calls.push({ url, init })

    return Promise.resolve(answer(queue[calls.length - 1]))
  }

  return { calls, fetch }
}

function options(fetch: InfisicalFetch, extra: Partial<InfisicalOptions> = {}): InfisicalOptions {
  return { names: ['REDIS_PASSWORD', 'DATABASE_URL', 'DSN'], secretPaths: ['/shared'], fetch, ...extra }
}

/** Loads from one folder that answers `body`. */
function loadFrom(body: unknown, env: NodeJS.ProcessEnv = settings()) {
  return loadInfisicalSecrets(env, options(instance([body]).fetch))
}

describe('INFISICAL_SETTINGS and the timeout', () => {
  it('are these', () => {
    expect(INFISICAL_SETTINGS).toEqual([
      'INFISICAL_URL',
      'INFISICAL_CLIENT_ID',
      'INFISICAL_CLIENT_SECRET',
      'INFISICAL_PROJECT_ID',
      'INFISICAL_ENVIRONMENT'
    ])
    expect(INFISICAL_TIMEOUT_MS).toBe(10_000)
  })
})

describe('loadInfisicalSecrets: the settings', () => {
  it.each([
    ['absent', {}],
    [
      'empty',
      {
        INFISICAL_URL: '',
        INFISICAL_CLIENT_ID: '',
        INFISICAL_CLIENT_SECRET: '',
        INFISICAL_PROJECT_ID: '',
        INFISICAL_ENVIRONMENT: ''
      }
    ],
    ['absent but the folder list', { INFISICAL_SECRET_PATHS: '/shared' }]
  ])('is off when every setting is %s: no request, nothing touched', async (_label, env: NodeJS.ProcessEnv) => {
    const before = { ...env }
    const vault = instance([])

    await expect(loadInfisicalSecrets(env, options(vault.fetch))).resolves.toBeUndefined()
    expect(vault.calls).toEqual([])
    expect(env).toEqual(before)
  })

  it.each(INFISICAL_SETTINGS)('names %s when it alone is missing, and asks nothing', async (name) => {
    const vault = instance([])

    await expect(loadInfisicalSecrets(settings({ [name]: '' }), options(vault.fetch))).rejects.toThrow(
      new InfisicalError(`Missing environment variables: ${name}`)
    )
    expect(vault.calls).toEqual([])
  })

  it('names every missing setting', async () => {
    const env = { INFISICAL_URL: 'https://vault.example', INFISICAL_ENVIRONMENT: 'dev' }

    await expect(loadInfisicalSecrets(env, options(instance([]).fetch))).rejects.toThrow(
      'Missing environment variables: INFISICAL_CLIENT_ID, INFISICAL_CLIENT_SECRET, INFISICAL_PROJECT_ID'
    )
  })

  it.each(['http://vault.example', 'vault.example', 'ftp://vault.example', 'not a url'])(
    'refuses the address %s without quoting it',
    async (url) => {
      const vault = instance([])

      await expect(loadInfisicalSecrets(settings({ INFISICAL_URL: url }), options(vault.fetch))).rejects.toThrow(
        new InfisicalError('Not an https URL: INFISICAL_URL')
      )
      expect(vault.calls).toEqual([])
    }
  )

  it.each(['shared', '/shared,logout', '/shared,', ' '])('refuses the folder list "%s"', async (list) => {
    const vault = instance([])

    await expect(loadInfisicalSecrets(settings({ INFISICAL_SECRET_PATHS: list }), options(vault.fetch))).rejects.toThrow(
      new InfisicalError('Not a comma-separated list of folders, each starting with "/": INFISICAL_SECRET_PATHS')
    )
    expect(vault.calls).toEqual([])
  })

  it('keeps only the origin of the address', async () => {
    const vault = instance([{ secrets: [] }])

    await loadInfisicalSecrets(settings({ INFISICAL_URL: 'https://vault.example/some/page?x=1' }), options(vault.fetch))

    expect(vault.calls.map((call) => call.url)).toEqual([LOGIN_URL, listUrl('/shared')])
  })
})

describe('loadInfisicalSecrets: the requests', () => {
  it('logs in, then reads each folder with the token, never following a redirect', async () => {
    const vault = instance([{ secrets: [] }, { secrets: [] }])

    await loadInfisicalSecrets(settings(), options(vault.fetch, { secretPaths: ['/shared', '/logout'] }))

    expect(vault.calls).toEqual([
      {
        url: LOGIN_URL,
        init: {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: `{"clientId":"identity-1","clientSecret":"${CREDENTIAL}"}`,
          redirect: 'error',
          signal: expect.any(AbortSignal) as AbortSignal
        }
      },
      ...['/shared', '/logout'].map((folder) => ({
        url: listUrl(folder),
        init: {
          method: 'GET',
          headers: { authorization: `Bearer ${TOKEN}` },
          redirect: 'error',
          signal: expect.any(AbortSignal) as AbortSignal
        }
      }))
    ])
  })

  it('reads the folders INFISICAL_SECRET_PATHS lists instead of the defaults, trimmed', async () => {
    const vault = instance([{ secrets: [] }, { secrets: [] }])

    await loadInfisicalSecrets(settings({ INFISICAL_SECRET_PATHS: ' /a , /b/c ' }), options(vault.fetch))

    expect(vault.calls.map((call) => call.url)).toEqual([LOGIN_URL, listUrl('/a'), listUrl('/b/c')])
  })

  it('gives each request a signal that gives up after the timeout', async () => {
    const fetch: InfisicalFetch = (_url, init) =>
      new Promise((_resolve, reject) => {
        init.signal.addEventListener('abort', () => {
          reject(init.signal.reason as Error)
        })
      })

    await expect(loadInfisicalSecrets(settings(), options(fetch, { timeoutMs: 5 }))).rejects.toThrow(
      new InfisicalError('Infisical cannot be reached (TimeoutError)')
    )
  })

  it('does not give up at once when no timeout is passed', async () => {
    const signals: AbortSignal[] = []
    const vault = instance([{ secrets: [] }])
    const fetch: InfisicalFetch = async (url, init) => {
      await new Promise((resolve) => setTimeout(resolve, 20))
      signals.push(init.signal)

      return vault.fetch(url, init)
    }

    await loadInfisicalSecrets(settings(), options(fetch))

    expect(signals.map((signal) => signal.aborted)).toEqual([false, false])
  })
})

describe('loadInfisicalSecrets: what reaches the environment', () => {
  it('sets the names asked for and nothing else, and says which', async () => {
    const env = settings()
    const load = await loadFrom(
      { secrets: [entry('DATABASE_URL', VALUE), entry('NODE_OPTIONS', VALUE), entry('REDIS_PASSWORD', 'other')] },
      env
    )

    expect(load).toEqual({ loaded: ['REDIS_PASSWORD', 'DATABASE_URL'], kept: [] })
    expect(env).toEqual({ ...settings(), DATABASE_URL: VALUE, REDIS_PASSWORD: 'other' })
  })

  it('leaves what is already set, and fills what is empty', async () => {
    const env = settings({ DATABASE_URL: 'mine', REDIS_PASSWORD: '' })
    const load = await loadFrom({ secrets: [entry('DATABASE_URL', VALUE), entry('REDIS_PASSWORD', VALUE)] }, env)

    expect(load).toEqual({ loaded: ['REDIS_PASSWORD'], kept: ['DATABASE_URL'] })
    expect(env['DATABASE_URL']).toBe('mine')
    expect(env['REDIS_PASSWORD']).toBe(VALUE)
  })

  it('lets a later folder win, and an empty value shadow nothing', async () => {
    const env = settings()
    const vault = instance([
      { secrets: [entry('DATABASE_URL', 'first'), entry('REDIS_PASSWORD', 'first'), entry('DSN', '')] },
      { secrets: [entry('DATABASE_URL', 'second'), entry('REDIS_PASSWORD', '')] }
    ])
    const load = await loadInfisicalSecrets(env, options(vault.fetch, { secretPaths: ['/shared', '/logout'] }))

    expect(load).toEqual({ loaded: ['REDIS_PASSWORD', 'DATABASE_URL'], kept: [] })
    expect(env['DATABASE_URL']).toBe('second')
    expect(env['REDIS_PASSWORD']).toBe('first')
    expect(env).not.toHaveProperty('DSN')
  })

  it("takes a folder's imports in order, and its own secrets over them", async () => {
    const env = settings()

    await loadFrom(
      {
        secrets: [entry('DSN', 'own')],
        imports: [
          { secrets: [entry('DSN', 'imported'), entry('DATABASE_URL', 'first'), entry('REDIS_PASSWORD', 'first')] },
          { secrets: [entry('DATABASE_URL', 'second')] }
        ]
      },
      env
    )

    expect([env['DSN'], env['DATABASE_URL'], env['REDIS_PASSWORD']]).toEqual(['own', 'second', 'first'])
  })

  it('refuses a hidden value, naming the variable and quoting nothing', async () => {
    const env = settings()

    await expect(loadFrom({ secrets: [entry('DATABASE_URL', '<hidden>', { secretValueHidden: true })] }, env)).rejects.toThrow(
      new InfisicalError('Infisical hides the value of DATABASE_URL: let the identity read secret values')
    )
    expect(env).not.toHaveProperty('DATABASE_URL')
  })

  it('does not mind a hidden value of a variable that is already set', async () => {
    const load = await loadFrom(
      { secrets: [entry('DATABASE_URL', '<hidden>', { secretValueHidden: true })] },
      settings({ DATABASE_URL: 'mine' })
    )

    expect(load).toEqual({ loaded: [], kept: ['DATABASE_URL'] })
  })

  it('does not mind a hidden value of a variable nobody asked for', async () => {
    await expect(loadFrom({ secrets: [entry('OTHER', '<hidden>', { secretValueHidden: true })] })).resolves.toEqual({
      loaded: [],
      kept: []
    })
  })
})

describe('loadInfisicalSecrets: failures', () => {
  it.each([
    ['a network code', { name: 'TypeError', cause: { code: 'ECONNREFUSED' } }, 'Infisical cannot be reached (ECONNREFUSED)'],
    ['no code', { name: 'TypeError', cause: {} }, 'Infisical cannot be reached (TypeError)'],
    ['no cause', { name: 'AbortError' }, 'Infisical cannot be reached (AbortError)'],
    [
      'a certificate it does not trust',
      { name: 'TypeError', cause: { code: 'DEPTH_ZERO_SELF_SIGNED_CERT' } },
      'Infisical cannot be reached (DEPTH_ZERO_SELF_SIGNED_CERT). Check its certificate and NODE_EXTRA_CA_CERTS, which Node reads when it starts'
    ],
    [
      'a signature it cannot verify',
      { name: 'TypeError', cause: { code: 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' } },
      'Infisical cannot be reached (UNABLE_TO_VERIFY_LEAF_SIGNATURE). Check its certificate and NODE_EXTRA_CA_CERTS, which Node reads when it starts'
    ]
  ])('says %s', async (_label, failure, message) => {
    const thrown = Object.assign(new Error(`quotes ${CREDENTIAL}`), failure)
    const load = loadInfisicalSecrets(
      settings(),
      options(() => Promise.reject(thrown))
    )

    await expect(load).rejects.toStrictEqual(new InfisicalError(message))
  })

  it.each([
    ['the login', 401, 0],
    ['secret folder 1', 403, 1],
    ['secret folder 2', 404, 2]
  ])('says that %s was refused, with the status', async (what, status, failing) => {
    let asked = 0
    const fetch: InfisicalFetch = () => {
      const index = asked++

      if (index === failing) return Promise.resolve(answer({ message: CREDENTIAL }, status))

      return Promise.resolve(answer(index === 0 ? { accessToken: TOKEN } : { secrets: [] }))
    }

    await expect(loadInfisicalSecrets(settings(), options(fetch, { secretPaths: ['/a', '/b'] }))).rejects.toThrow(
      new InfisicalError(`Infisical refused ${what}: HTTP ${String(status)}`)
    )
    expect(asked).toBe(failing + 1)
  })

  it('does not chain or quote an answer that is not JSON', async () => {
    const fetch: InfisicalFetch = () =>
      Promise.resolve({ ok: true, status: 200, json: () => Promise.reject(new SyntaxError(`near ${CREDENTIAL}`)) })

    await expect(loadInfisicalSecrets(settings(), options(fetch))).rejects.toStrictEqual(
      new InfisicalError('Infisical answered the login with something unexpected')
    )
  })

  it.each([
    ['null', null],
    ['no token', {}],
    ['an empty token', { accessToken: '' }],
    ['a token that is no text', { accessToken: 7 }]
  ])('refuses a login answer with %s', async (_label, login) => {
    const vault = instance([], login)

    await expect(loadInfisicalSecrets(settings(), options(vault.fetch))).rejects.toThrow(
      new InfisicalError('Infisical answered the login with something unexpected')
    )
    expect(vault.calls).toHaveLength(1)
  })

  it.each([
    ['is null', null],
    ['has no list', {}],
    ['has a list that is none', { secrets: 'none' }],
    ['has an entry where a list belongs', { secrets: entry('DSN', VALUE), imports: [{ secrets: [] }] }],
    ['has imports that are no list', { secrets: [], imports: {} }],
    ['has an import that is null', { secrets: [], imports: [null] }],
    ['has an import with no list', { secrets: [], imports: [{}] }],
    ['has an entry that is null', { secrets: [null] }],
    ['has an entry with no name', { secrets: [{ secretValue: VALUE }] }],
    ['has an entry with no value', { secrets: [{ secretKey: 'DSN' }] }],
    ['has one good entry and one bad', { secrets: [entry('DSN', VALUE), { secretKey: 'DATABASE_URL' }] }]
  ])('refuses a folder answer that %s', async (_label, body) => {
    const env = settings()

    await expect(loadFrom(body, env)).rejects.toStrictEqual(
      new InfisicalError('Infisical answered secret folder 1 with something unexpected')
    )
    expect(env).toEqual(settings())
  })

  it('is an error of its own name', () => {
    expect(new InfisicalError('x').name).toBe('InfisicalError')
  })
})

describe('describeInfisicalLoad', () => {
  it('lists the names', () => {
    expect(describeInfisicalLoad({ loaded: ['DSN', 'PORT'], kept: ['REDIS_KEY', 'REDIS_TLS'] })).toBe(
      'Infisical: loaded DSN, PORT; already set, left as they are: REDIS_KEY, REDIS_TLS'
    )
  })

  it('says none for an empty list', () => {
    expect(describeInfisicalLoad({ loaded: [], kept: [] })).toBe('Infisical: loaded none; already set, left as they are: none')
  })
})
