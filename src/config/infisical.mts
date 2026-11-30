// Secrets from the owner's self-hosted Infisical, read once, when a program starts (ADR-040). Nothing here reads
// `process.env` or logs: the environment and `fetch` arrive as arguments, and the caller prints what it wants to.

/** The settings that switch Infisical on: all of them, or none. */
export const INFISICAL_SETTINGS = [
  'INFISICAL_URL',
  'INFISICAL_CLIENT_ID',
  'INFISICAL_CLIENT_SECRET',
  'INFISICAL_PROJECT_ID',
  'INFISICAL_ENVIRONMENT'
] as const

/** How long one request to Infisical may take. */
export const INFISICAL_TIMEOUT_MS = 10_000

/** A load that cannot be completed. ⚠️ A message names settings, variables and statuses, never a value. */
export class InfisicalError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'InfisicalError'
  }
}

export interface InfisicalRequestInit {
  readonly method: 'GET' | 'POST'
  readonly headers: Record<string, string>
  readonly body?: string
  /** A redirect would carry the identity's credential to wherever it points. */
  readonly redirect: 'error'
  readonly signal: AbortSignal
}

/** What this module needs of `fetch`; Node's own is one. */
export type InfisicalFetch = (
  url: string,
  init: InfisicalRequestInit
) => Promise<{ readonly ok: boolean; readonly status: number; json(): Promise<unknown> }>

export interface InfisicalOptions {
  /** The variables the program reads. Whatever else a folder holds is never put in the environment. */
  readonly names: readonly string[]
  /** The folders read when `INFISICAL_SECRET_PATHS` is empty, in order: a later one wins. */
  readonly secretPaths: readonly string[]
  readonly fetch: InfisicalFetch
  /** `INFISICAL_TIMEOUT_MS` when absent. */
  readonly timeoutMs?: number
}

export interface InfisicalLoad {
  /** The variables set from Infisical. */
  readonly loaded: readonly string[]
  /** The variables Infisical holds too, left as the environment had them. */
  readonly kept: readonly string[]
}

interface Settings {
  readonly origin: string
  readonly clientId: string
  readonly clientSecret: string
  readonly projectId: string
  readonly environment: string
  readonly secretPaths: readonly string[]
}

interface Entry {
  readonly secretKey: string
  readonly secretValue: string
  readonly secretValueHidden?: unknown
}

type Send = (url: string, init: Pick<InfisicalRequestInit, 'method' | 'headers' | 'body'>, what: string) => Promise<unknown>

/** `undefined` when none of `INFISICAL_SETTINGS` is set: Infisical is off. */
function readSettings(env: NodeJS.ProcessEnv, defaultPaths: readonly string[]): Settings | undefined {
  const missing = INFISICAL_SETTINGS.filter((name) => !env[name])

  if (missing.length === INFISICAL_SETTINGS.length) return undefined

  if (missing.length > 0) throw new InfisicalError(`Missing environment variables: ${missing.join(', ')}`)

  const values = env as Record<(typeof INFISICAL_SETTINGS)[number], string>
  const url = URL.parse(values.INFISICAL_URL)

  if (url?.protocol !== 'https:') throw new InfisicalError('Not an https URL: INFISICAL_URL')

  const listed = env['INFISICAL_SECRET_PATHS']
  const secretPaths = listed ? listed.split(',').map((path) => path.trim()) : defaultPaths

  if (!secretPaths.every((path) => path.startsWith('/'))) {
    throw new InfisicalError('Not a comma-separated list of folders, each starting with "/": INFISICAL_SECRET_PATHS')
  }

  return {
    origin: url.origin,
    clientId: values.INFISICAL_CLIENT_ID,
    clientSecret: values.INFISICAL_CLIENT_SECRET,
    projectId: values.INFISICAL_PROJECT_ID,
    environment: values.INFISICAL_ENVIRONMENT,
    secretPaths
  }
}

/** The failure of a request that got no answer: Node's code for it, never its message, which quotes the address. */
function unreachable(error: unknown): InfisicalError {
  const failure = error as { readonly name: string; readonly cause?: { readonly code?: string } }
  const code = failure.cause?.code ?? failure.name
  const hint = /CERT|VERIFY/.test(code) ? '. Check its certificate and NODE_EXTRA_CA_CERTS, which Node reads when it starts' : ''

  return new InfisicalError(`Infisical cannot be reached (${code})${hint}`)
}

function unexpected(what: string): InfisicalError {
  return new InfisicalError(`Infisical answered ${what} with something unexpected`)
}

function createSend(fetch: InfisicalFetch, timeoutMs: number): Send {
  return async (url, init, what) => {
    const response = await fetch(url, { ...init, redirect: 'error', signal: AbortSignal.timeout(timeoutMs) }).catch(
      (error: unknown) => {
        throw unreachable(error)
      }
    )

    if (!response.ok) throw new InfisicalError(`Infisical refused ${what}: HTTP ${String(response.status)}`)

    // The parser's own message quotes the text around a failure, which here may be a secret: it is dropped, and the
    // caller refuses `undefined` as it refuses any other answer it cannot read.
    return response.json().catch(() => undefined)
  }
}

async function logIn(send: Send, settings: Settings): Promise<string> {
  const what = 'the login'
  const answer = (await send(
    `${settings.origin}/api/v1/auth/universal-auth/login`,
    {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ clientId: settings.clientId, clientSecret: settings.clientSecret })
    },
    what
  )) as { readonly accessToken?: unknown } | null
  const token = answer?.accessToken

  if (typeof token !== 'string' || token === '') throw unexpected(what)

  return token
}

function isEntry(value: unknown): value is Entry {
  const entry = value as Partial<Entry> | null

  return typeof entry?.secretKey === 'string' && typeof entry.secretValue === 'string'
}

/** A folder's entries, the weakest first: what it imports, in the order of the imports, then what it holds itself. */
function entriesOf(answer: unknown, what: string): Entry[] {
  const { secrets, imports = [] } = (answer ?? {}) as { readonly secrets?: unknown; readonly imports?: unknown }

  if (!Array.isArray(imports)) throw unexpected(what)

  const lists: unknown[] = [...imports.map((imported: { readonly secrets?: unknown } | null) => imported?.secrets), secrets]

  if (!lists.every((list) => Array.isArray(list))) throw unexpected(what)

  const entries: unknown[] = lists.flat()

  if (!entries.every(isEntry)) throw unexpected(what)

  return entries
}

/** Every secret of the folders, by name. A later folder wins; an empty value never shadows anything. */
async function readFolders(send: Send, settings: Settings, token: string): Promise<Map<string, Entry>> {
  const found = new Map<string, Entry>()

  for (const [index, secretPath] of settings.secretPaths.entries()) {
    // By position, not by name: an error quotes no setting.
    const what = `secret folder ${String(index + 1)}`
    const query = new URLSearchParams({
      projectId: settings.projectId,
      environment: settings.environment,
      secretPath,
      viewSecretValue: 'true',
      expandSecretReferences: 'true',
      includeImports: 'true'
    })
    const answer = await send(
      `${settings.origin}/api/v4/secrets?${query.toString()}`,
      { method: 'GET', headers: { authorization: `Bearer ${token}` } },
      what
    )

    for (const entry of entriesOf(answer, what)) {
      if (entry.secretValue !== '') found.set(entry.secretKey, entry)
    }
  }

  return found
}

/**
 * Fills in `env` from Infisical: each of `names` that Infisical holds and `env` leaves unset or empty. What is already set
 * wins, as it does over an env file. Answers `undefined`, having touched nothing, when no setting of `INFISICAL_SETTINGS`
 * is set; otherwise the names it set and the names it left. Throws `InfisicalError` when the settings are incomplete or a
 * secret cannot be had: a program that was told to use Infisical never starts without it.
 */
export async function loadInfisicalSecrets(
  env: NodeJS.ProcessEnv,
  options: InfisicalOptions
): Promise<InfisicalLoad | undefined> {
  const settings = readSettings(env, options.secretPaths)

  if (settings === undefined) return undefined

  const send = createSend(options.fetch, options.timeoutMs ?? INFISICAL_TIMEOUT_MS)
  const found = await readFolders(send, settings, await logIn(send, settings))
  const loaded: string[] = []
  const kept: string[] = []

  for (const name of options.names) {
    const entry = found.get(name)

    if (entry === undefined) continue

    if (env[name]) {
      kept.push(name)
      continue
    }

    if (entry.secretValueHidden === true) {
      throw new InfisicalError(`Infisical hides the value of ${name}: let the identity read secret values`)
    }

    env[name] = entry.secretValue
    loaded.push(name)
  }

  return { loaded, kept }
}

function listNames(names: readonly string[]): string {
  return names.length === 0 ? 'none' : names.join(', ')
}

/** The one line a program prints after a load: names only. */
export function describeInfisicalLoad({ loaded, kept }: InfisicalLoad): string {
  return `Infisical: loaded ${listNames(loaded)}; already set, left as they are: ${listNames(kept)}`
}
