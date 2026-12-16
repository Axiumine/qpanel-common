import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import tls from 'node:tls'
import { fileURLToPath } from 'node:url'

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { fillGateEnv } from '../.githooks/gate-env.mjs'

// `.githooks/gate-env.mjs` is the same file in every package repository, and it is tested here. It reads Infisical with
// the official SDK, which calls the global `fetch`: a vault stands in for it. Every value below is made up for this file.

const SCRIPT = fileURLToPath(new URL('../.githooks/gate-env.mjs', import.meta.url))
const RULE = fileURLToPath(new URL('../.githooks/env-file.sh', import.meta.url))

const CREDENTIAL = 'obviously-fake-identity-password'

const SETTINGS = [
  'INFISICAL_URL=https://vault.example',
  'INFISICAL_CLIENT_ID=identity-1',
  `INFISICAL_CLIENT_SECRET=${CREDENTIAL}`,
  'INFISICAL_PROJECT_ID=project-1',
  'INFISICAL_ENVIRONMENT=dev'
]

// A public certificate made for this file, and nobody's authority: its private key was thrown away as it was made.
const CERTIFICATE = `-----BEGIN CERTIFICATE-----
MIIBuzCCAWGgAwIBAgIUepHyeH+3pKzLckbtmRfi3bQA5C0wCgYIKoZIzj0EAwIw
MjEwMC4GA1UEAwwnbWFkZS11cCBhdXRob3JpdHkgb2YgdGhlIGdhdGUtZW52IHRl
c3RzMCAXDTI2MTIwMTA4MDUxOVoYDzIxMjYxMTA3MDgwNTE5WjAyMTAwLgYDVQQD
DCdtYWRlLXVwIGF1dGhvcml0eSBvZiB0aGUgZ2F0ZS1lbnYgdGVzdHMwWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAASFcDNG4I2Jm9HCaLzoqIGw25lfxni5tsYn7oCD
lb4wg9sENiH3Th9j+sHPG2xNvY+6xMNyGXq1TpHC32zIF4eyo1MwUTAdBgNVHQ4E
FgQUFJdkZ2owrIsWBE0IX9I+/MWc5xYwHwYDVR0jBBgwFoAUFJdkZ2owrIsWBE0I
X9I+/MWc5xYwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiBBBWmK
2lmrHCeBUlYAgqrxi+nsdmtqu4RPuSTpCwnVFwIhAKm7ONuySuMl5oKwv4BjRXZC
8XuS6ai3/pe4y155f00R
-----END CERTIFICATE-----`

let workspace: string
let tree: string

beforeEach(() => {
  workspace = mkdtempSync(join(tmpdir(), 'qpanel-gate-env-'))
  tree = join(workspace, 'repo')
  mkdirSync(join(tree, '.git'), { recursive: true })
  mkdirSync(join(tree, '.githooks'))
  copyFileSync(RULE, join(tree, '.githooks', 'env-file.sh'))
  writeFileSync(join(tree, 'package.json'), JSON.stringify({ name: '@made-up/qpanel-example' }))
})

afterEach(() => {
  vi.unstubAllGlobals()
  rmSync(workspace, { recursive: true, force: true })
})

/** The workspace's shared file, above the repository, or the repository's own. */
function writeEnvFile(file: 'shared' | 'own', lines: readonly string[]): void {
  writeFileSync(file === 'shared' ? join(workspace, '.env.shared') : join(tree, '.env'), `${lines.join('\n')}\n`)
}

type Folder = Record<string, string> | { own?: Record<string, string>; imported?: Record<string, string>; hidden?: string[] }

const reply = (body: unknown, status = 200): Response =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })

/** An Infisical that holds `folders`, the requests it got and the folders it was asked for. It replaces `fetch`. */
function vault(folders: Record<string, Folder>, status = 200) {
  const asked: string[] = []
  const requests: { url: string; redirect: string | undefined }[] = []

  vi.stubGlobal('fetch', (input: string | URL, init: RequestInit = {}) => {
    const url = new URL(input)
    requests.push({ url: url.href, redirect: init.redirect })
    if (status !== 200) return Promise.resolve(reply({ message: 'no, obviously-fake-server-text' }, status))
    const folder = url.searchParams.get('secretPath')
    if (folder === null) {
      return Promise.resolve(
        reply({ accessToken: 'obviously-fake-access-token', expiresIn: 60, accessTokenMaxTTL: 60, tokenType: 'Bearer' })
      )
    }
    asked.push(folder)
    const held = folders[folder] ?? {}
    const {
      own,
      imported,
      hidden = []
    } = 'own' in held || 'imported' in held || 'hidden' in held
      ? (held as Exclude<Folder, Record<string, string>>)
      : { own: held as Record<string, string> }
    const entries = (secrets: Record<string, string> = {}) =>
      Object.entries(secrets).map(([secretKey, secretValue]) => ({
        secretKey,
        secretValue,
        secretValueHidden: hidden.includes(secretKey)
      }))
    return Promise.resolve(reply({ secrets: entries(own), imports: [{ secretPath: '/imported', secrets: entries(imported) }] }))
  })

  return { asked, requests }
}

/** Any request at all fails the test that expects none. */
const unreachable = () => {
  const asked: string[] = []
  vi.stubGlobal('fetch', (input: string | URL) => {
    asked.push(String(input))
    return Promise.reject(new Error('Infisical was asked'))
  })
  return asked
}

const quiet = () => undefined

describe('fillGateEnv', () => {
  it('asks nothing when every name has a value, in the shell or in an env file', async () => {
    writeEnvFile('shared', [...SETTINGS, 'IN_THE_SHARED_FILE=1'])
    writeEnvFile('own', ['IN_THE_OWN_FILE=2'])
    const asked = unreachable()
    const env = { IN_THE_SHELL: '3' }
    const names = ['IN_THE_SHARED_FILE', 'IN_THE_OWN_FILE', 'IN_THE_SHELL']

    await expect(fillGateEnv({ tree, env, names })).resolves.toEqual([])
    expect(env).toEqual({ IN_THE_SHELL: '3' })
    expect(asked).toEqual([])
  })

  it('asks nothing without the settings, whatever is missing', async () => {
    writeEnvFile('shared', ['INFISICAL_SECRET_PATHS=/elsewhere', 'INFISICAL_URL='])
    const asked = unreachable()
    const env = {}

    await expect(fillGateEnv({ tree, env, names: ['MISSING'] })).resolves.toEqual([])
    expect(env).toEqual({})
    expect(asked).toEqual([])
  })

  it('sets only the names without a value, from /shared and the folder of the repository, and prints names alone', async () => {
    writeEnvFile('shared', SETTINGS)
    writeEnvFile('own', ['KEPT=from-the-file'])
    const { asked, requests } = vault({
      '/shared': { MISSING_SHARED: 'shared-value', KEPT: 'other-value', NOT_ASKED_FOR: 'never' },
      '/qpanel-example': { MISSING_OWN: 'own-value' }
    })
    const env = {}
    const printed: string[] = []

    const loaded = await fillGateEnv({
      tree,
      env,
      names: ['MISSING_SHARED', 'MISSING_OWN', 'KEPT'],
      print: (line) => printed.push(line)
    })

    expect(loaded).toEqual(['MISSING_SHARED', 'MISSING_OWN'])
    expect(env).toEqual({ MISSING_SHARED: 'shared-value', MISSING_OWN: 'own-value' })
    expect(asked).toEqual(['/shared', '/qpanel-example'])
    expect(printed).toEqual(['Infisical: loaded MISSING_SHARED, MISSING_OWN; already set, left as they are: KEPT'])
    // A redirect would carry the identity's credential with it, so every request refuses one.
    expect(requests.map((request) => request.redirect)).toEqual(['error', 'error', 'error'])
    expect(requests[0]?.url.startsWith('https://vault.example/api/v1/auth/universal-auth/login')).toBe(true)
  })

  it('takes QODANA_TOKEN from Infisical alone: a value in the shell or in an env file is dropped', async () => {
    writeEnvFile('shared', [...SETTINGS, 'QODANA_TOKEN=from-the-shared-file'])
    writeEnvFile('own', ['QODANA_TOKEN=from-the-own-file'])
    vault({ '/qpanel-example': { QODANA_TOKEN: 'from-the-vault' } })
    const env = { QODANA_TOKEN: 'from-the-shell' }

    await expect(fillGateEnv({ tree, env, names: ['QODANA_TOKEN'], print: quiet })).resolves.toEqual(['QODANA_TOKEN'])
    expect(env).toEqual({ QODANA_TOKEN: 'from-the-vault' })
  })

  it.each([
    ['Infisical is not set up', []],
    ['the vault holds none', SETTINGS]
  ])('leaves no QODANA_TOKEN behind when %s', async (_label, settings) => {
    writeEnvFile('shared', [...settings, 'QODANA_TOKEN=from-the-file'])
    vault({})
    const env: NodeJS.ProcessEnv = { QODANA_TOKEN: 'from-the-shell' }

    await expect(fillGateEnv({ tree, env, names: ['QODANA_TOKEN'], print: quiet })).resolves.toEqual([])
    expect(env).toEqual({})
  })

  it('lets a later folder win, a folder its own secrets over its imports, and no empty value shadow', async () => {
    writeEnvFile('shared', SETTINGS)
    vault({
      '/shared': { own: { LATER: 'shared', EMPTIED: 'shared' }, imported: { BOTH: 'imported', ONLY_IMPORTED: 'imported' } },
      '/qpanel-example': { own: { LATER: 'repository', EMPTIED: '' }, imported: {} }
    })
    const env = {}

    await fillGateEnv({ tree, env, names: ['LATER', 'EMPTIED', 'BOTH', 'ONLY_IMPORTED'], print: quiet })

    expect(env).toEqual({ LATER: 'repository', EMPTIED: 'shared', BOTH: 'imported', ONLY_IMPORTED: 'imported' })
  })

  it('refuses a secret whose value the identity may not read', async () => {
    writeEnvFile('shared', SETTINGS)
    vault({ '/shared': { own: { HIDDEN: 'stars' }, hidden: ['HIDDEN'] } })

    await expect(fillGateEnv({ tree, env: {}, names: ['HIDDEN'], print: quiet })).rejects.toThrow(
      /^Infisical hides the value of HIDDEN:/
    )
  })

  it('reads the folders INFISICAL_SECRET_PATHS names, in their order, and refuses one that is no path', async () => {
    writeEnvFile('shared', [...SETTINGS, 'INFISICAL_SECRET_PATHS=/one, /two'])
    const { asked } = vault({})

    await fillGateEnv({ tree, env: {}, names: ['MISSING'], print: quiet })
    expect(asked).toEqual(['/one', '/two'])

    await expect(
      fillGateEnv({ tree, env: { INFISICAL_SECRET_PATHS: 'one' }, names: ['MISSING'], print: quiet })
    ).rejects.toThrow(/INFISICAL_SECRET_PATHS$/)
  })

  it('refuses an Infisical that is not reached over https, before it sends anything', async () => {
    writeEnvFile('shared', SETTINGS)
    const asked = unreachable()

    await expect(
      fillGateEnv({ tree, env: { INFISICAL_URL: 'http://vault.example' }, names: ['MISSING'], print: quiet })
    ).rejects.toThrow('Not an https URL: INFISICAL_URL')
    expect(asked).toEqual([])
  })

  it('says the status of a refusal and nothing Infisical said, and puts `fetch` back', async () => {
    writeEnvFile('shared', SETTINGS)
    vault({}, 401)
    const stub = globalThis.fetch

    await expect(fillGateEnv({ tree, env: {}, names: ['MISSING'], print: quiet })).rejects.toThrow(
      /^Infisical refused a request: HTTP 401$/
    )
    expect(globalThis.fetch).toBe(stub)
  })

  it('names the code of a server that cannot be reached, and hints at the certificate when it is the certificate', async () => {
    writeEnvFile('shared', SETTINGS)
    vi.stubGlobal('fetch', () =>
      Promise.reject(new TypeError('fetch failed obviously-fake', { cause: { code: 'SELF_SIGNED_CERT_IN_CHAIN' } }))
    )

    await expect(fillGateEnv({ tree, env: {}, names: ['MISSING'], print: quiet })).rejects.toThrow(
      /^Infisical cannot be reached \(SELF_SIGNED_CERT_IN_CHAIN\)\. Check its certificate and NODE_EXTRA_CA_CERTS$/
    )
  }, 60_000)

  it('refuses settings with a gap in them', async () => {
    writeEnvFile('shared', SETTINGS.slice(0, 1))
    unreachable()

    await expect(fillGateEnv({ tree, env: {}, names: ['MISSING'] })).rejects.toThrow(
      /^Missing environment variables: INFISICAL_CLIENT_ID,/
    )
  })

  it('trusts the authority NODE_EXTRA_CA_CERTS names in an env file', async () => {
    const authorities = tls.getCACertificates('default')
    const file = join(workspace, 'authority.crt')
    writeFileSync(file, CERTIFICATE)
    writeEnvFile('shared', [...SETTINGS, `NODE_EXTRA_CA_CERTS=${file}`])
    vault({})

    try {
      await fillGateEnv({ tree, env: {}, names: ['MISSING'], print: quiet })

      expect(tls.getCACertificates('default').map((pem) => pem.trim())).toContain(CERTIFICATE)
    } finally {
      tls.setDefaultCACertificates(authorities)
    }
  })
})

describe('gate-env.mjs as a command', () => {
  const run = (...args: string[]) =>
    spawnSync(process.execPath, [SCRIPT, ...args], { cwd: tree, env: { PATH: process.env['PATH'] }, encoding: 'utf8' })

  it('answers 2 and its usage to anything it does not understand', () => {
    for (const args of [[], ['NAME'], ['NAME', '--'], ['NAME', 'true']]) {
      expect(run(...args), args.join(' ')).toMatchObject({ status: 2, stderr: expect.stringMatching(/^usage: /) as string })
    }
  })

  it('says with its status whether any setting is there, in the shell or in an env file', () => {
    expect(run('--configured').status).toBe(1)
    writeEnvFile('shared', SETTINGS)
    expect(run('--configured').status).toBe(0)
  })

  it('runs the command and answers its status', () => {
    writeEnvFile('own', ['PRESENT=1'])

    expect(run('PRESENT', '--', process.execPath, '-e', 'process.exit(7)').status).toBe(7)
  })

  it('stops before the command when it cannot load, and says why without a value', () => {
    writeEnvFile('shared', [`INFISICAL_CLIENT_SECRET=${CREDENTIAL}`])

    const { status, stdout, stderr } = run('MISSING', '--', process.execPath, '-e', 'console.log("ran")')

    expect({ status, stdout }).toEqual({ status: 1, stdout: '' })
    expect(stderr).toMatch(/^gate-env: Missing environment variables: INFISICAL_URL,/)
    expect(stderr).not.toContain(CREDENTIAL)
  })
})
