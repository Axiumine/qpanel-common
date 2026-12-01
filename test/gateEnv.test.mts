import { spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import tls from 'node:tls'
import { fileURLToPath } from 'node:url'

import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { fillGateEnv, type GateEnvOptions } from '../.githooks/gate-env.mjs'

// `.githooks/gate-env.mjs` is the same file in every package repository, and this repository holds the client it calls, so
// it is tested here. Every value below is made up for this file.

const SCRIPT = fileURLToPath(new URL('../.githooks/gate-env.mjs', import.meta.url))
const RULE = fileURLToPath(new URL('../.githooks/env-file.sh', import.meta.url))
const CLIENT = new URL('../src/config/infisical.mts', import.meta.url).href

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
  mkdirSync(join(tree, 'src', 'config'), { recursive: true })
  writeFileSync(join(tree, 'src', 'config', 'infisical.mts'), `export * from '${CLIENT}'\n`)
  writeFileSync(join(tree, 'package.json'), JSON.stringify({ name: '@made-up/qpanel-example' }))
})

afterEach(() => {
  rmSync(workspace, { recursive: true, force: true })
})

/** The workspace's shared file, above the repository, or the repository's own. */
function writeEnvFile(file: 'shared' | 'own', lines: readonly string[]): void {
  writeFileSync(file === 'shared' ? join(workspace, '.env.shared') : join(tree, '.env'), `${lines.join('\n')}\n`)
}

/** An Infisical that holds `folders`, and the folders it was asked for. */
function vault(folders: Record<string, Record<string, string>>) {
  const asked: string[] = []
  const fetch: NonNullable<GateEnvOptions['fetch']> = (url) => {
    const folder = new URL(url).searchParams.get('secretPath')
    if (folder !== null) asked.push(folder)
    const secrets = Object.entries(folders[folder ?? ''] ?? {}).map(([secretKey, secretValue]) => ({ secretKey, secretValue }))
    const answer = folder === null ? { accessToken: 'obviously-fake-access-token' } : { secrets }
    return Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(answer) })
  }
  return { fetch, asked }
}

const unreachable: NonNullable<GateEnvOptions['fetch']> = () => Promise.reject(new Error('Infisical was asked'))

describe('fillGateEnv', () => {
  it('asks nothing when every name has a value, in the shell or in an env file', async () => {
    writeEnvFile('shared', [...SETTINGS, 'IN_THE_SHARED_FILE=1'])
    writeEnvFile('own', ['IN_THE_OWN_FILE=2'])
    const env = { IN_THE_SHELL: '3' }
    const names = ['IN_THE_SHARED_FILE', 'IN_THE_OWN_FILE', 'IN_THE_SHELL']

    await expect(fillGateEnv({ tree, env, names, fetch: unreachable })).resolves.toEqual([])
    expect(env).toEqual({ IN_THE_SHELL: '3' })
  })

  it('asks nothing without the settings, whatever is missing', async () => {
    writeEnvFile('shared', ['INFISICAL_SECRET_PATHS=/elsewhere', 'INFISICAL_URL='])
    const env = {}

    await expect(fillGateEnv({ tree, env, names: ['MISSING'], fetch: unreachable })).resolves.toEqual([])
    expect(env).toEqual({})
  })

  it('sets only the names without a value, from /shared and the folder of the repository, and prints names alone', async () => {
    writeEnvFile('shared', SETTINGS)
    writeEnvFile('own', ['KEPT=from-the-file'])
    const { fetch, asked } = vault({
      '/shared': { MISSING_SHARED: 'shared-value', KEPT: 'other-value', NOT_ASKED_FOR: 'never' },
      '/qpanel-example': { MISSING_OWN: 'own-value' }
    })
    const env = {}
    const printed: string[] = []

    const loaded = await fillGateEnv({
      tree,
      env,
      names: ['MISSING_SHARED', 'MISSING_OWN', 'KEPT'],
      fetch,
      print: (line) => printed.push(line)
    })

    expect(loaded).toEqual(['MISSING_SHARED', 'MISSING_OWN'])
    expect(env).toEqual({ MISSING_SHARED: 'shared-value', MISSING_OWN: 'own-value' })
    expect(asked).toEqual(['/shared', '/qpanel-example'])
    expect(printed).toEqual(['Infisical: loaded MISSING_SHARED, MISSING_OWN; already set, left as they are: KEPT'])
  })

  it('refuses settings with a gap in them', async () => {
    writeEnvFile('shared', SETTINGS.slice(0, 1))

    await expect(fillGateEnv({ tree, env: {}, names: ['MISSING'], fetch: unreachable })).rejects.toThrow(
      /^Missing environment variables: INFISICAL_CLIENT_ID,/
    )
  })

  it('trusts the authority NODE_EXTRA_CA_CERTS names in an env file', async () => {
    const authorities = tls.getCACertificates('default')
    const file = join(workspace, 'authority.crt')
    writeFileSync(file, CERTIFICATE)
    writeEnvFile('shared', [...SETTINGS, `NODE_EXTRA_CA_CERTS=${file}`])

    try {
      await fillGateEnv({ tree, env: {}, names: ['MISSING'], fetch: vault({}).fetch, print: () => undefined })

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
