// Error reporting to Sentry for the four services: the options `Sentry.init` gets and the scrubber every event passes
// through before it leaves the process. The types are structural and nothing is imported from `@sentry/*`: the service owns
// the SDK and its version, this module owns what may be in an event. It reads no environment variable and logs nothing.

/** What stands where a value was taken out. */
const FILTERED = '[Filtered]'

/** What stands where an object appears a second time: a cycle, or one object referenced twice. */
const REPEATED = '[Repeated]'

/** The event is depth 0. An object nested deeper than this is not read: it becomes `FILTERED`. */
const MAX_DEPTH = 32

/**
 * Keys removed wherever they appear, matched against the whole key once it is lower-cased and stripped of `-` and `_`, so
 * that `client_address`, `clientAddress` and `Client-Address` are one name. These are the names too short or too common to
 * be matched inside a longer one.
 */
const REMOVED_NAMES: ReadonlySet<string> = new Set([
  // What a request, a response or a call carries, whole.
  'request',
  'user',
  'headers',
  'body',
  'query',
  'variables',
  'arguments',
  'vars',
  // Key material and the Sentry or database DSN.
  'key',
  'keys',
  'kek',
  'dek',
  'dsn',
  // The client's address, as a field, a header or a span attribute.
  'ip',
  'ipaddress',
  'remoteaddr',
  'remoteaddress',
  'clientip',
  'clientaddress',
  'xrealip',
  'forwarded',
  'http.clientip',
  'client.address',
  'client.port',
  'net.peer.ip',
  'net.host.ip',
  'net.sock.peer.addr',
  'net.sock.host.addr',
  'network.peer.address',
  'network.local.address',
  // Query strings, fragments and GraphQL operations as span attributes.
  'http.query',
  'url.query',
  'http.fragment',
  'url.fragment',
  'graphql.source',
  'graphql.document',
  'graphql.variables'
])

/** Every attribute the SDK builds from a header or a GraphQL variable, whatever follows the prefix. */
const REMOVED_PREFIXES: readonly string[] = ['http.request.header.', 'http.response.header.', 'graphql.variables.']

/**
 * A key that contains one of these (after the same normalisation) is removed, so that a name nobody has listed yet,
 * `adminPasswordHash` or `REDIS_PASSWORD`, is caught too. It also takes harmless neighbours such as `hasSecret`: in a
 * credential vault a field lost from a report costs less than a value in it.
 */
const REMOVED_FRAGMENTS: readonly string[] = [
  'password',
  'passwd',
  'passphrase',
  'secret',
  'plaintext',
  'token',
  'cookie',
  'authorization',
  'credential',
  'apikey',
  'socketlabs',
  'masterkey',
  'keygrip',
  'datakey',
  'wrappeddek',
  'ciphertext',
  'databaseurl',
  'migratorurl',
  'redisurl',
  'connectionstring',
  'connectionurl',
  'connectionuri',
  'useragent',
  'forwardedfor',
  'querystring'
]

/** Keys whose text is an address: it is kept up to its query string or fragment, whatever follows. */
const URL_NAMES: ReadonlySet<string> = new Set(['url', 'url.full', 'http.url', 'http.target', 'referer', 'referrer'])

type TextRule = readonly [pattern: RegExp, replacement: string]

const CREDENTIAL_RULES: readonly TextRule[] = [
  // A database or Redis URL: everything up to the last `@` of the word, because a password is not always percent-encoded.
  [/((?:postgres(?:ql)?|rediss?|mysql|mariadb|mongodb(?:\+srv)?|(?:neo4j|bolt)(?:\+s(?:sc)?)?):\/\/)\S*@/gi, `$1${FILTERED}@`],
  // The user information of any other URL.
  [/(:\/\/)[^\s/?#]*@/g, `$1${FILTERED}@`]
]

const TEXT_RULES: readonly TextRule[] = [
  ...CREDENTIAL_RULES,
  // The query string and the fragment of an absolute URL, or of a path that starts a word, quoted or not.
  [/((?::\/\/|(?<![\w.-])\/)[^\s?#]*)[?#]\S*/g, '$1'],
  // `token=`, `refresh_token.sig=`, `PGPASSWORD='…'` and their like, in a query, a cookie or a command.
  [/((?:token|password|secret|api[-_]?key)[\w.]*=)(?:"[^"]*"?|'[^']*'?|[^&#\s"';,]+)/gi, `$1${FILTERED}`],
  // An `api-key:` header, Qdrant's in a `curl` command, and the `apiKey:` of a client's options.
  [/(\bapi-?key:\s*["']?)[^\s"',;}]+/gi, `$1${FILTERED}`],
  // A bearer header. Eight characters at least, so that "bearer token" stays readable.
  [/(bearer\s+)[\w.~+/=:-]{8,}/gi, `$1${FILTERED}`],
  // A session token, `access:<uuid>` or `refresh:<uuid>`, whole or cut short.
  [/((?:access|refresh):)[0-9a-f]{8}[0-9a-f-]*/gi, `$1${FILTERED}`],
  // `Authorization: Basic …`: the base64 of `user:password`. Eight characters at least, as for a bearer.
  [/(basic\s+)[\w+/=-]{8,}/gi, `$1${FILTERED}`],
  // A JSON Web Token, whole: three base64url parts, the first two starting `eyJ` (`{"`).
  [/\beyJ[\w-]{4,}\.[\w-]{4,}\.[\w-]*/g, FILTERED],
  // A JSON member whose name holds a credential word, whatever its value is: `"password":"…"`, `"refresh_token": 12`.
  [
    /("[\w.-]*(?:token|password|passwd|secret|authorization|api[-_]?key)[\w.-]*"\s*:\s*)(?:"(?:[^"\\]|\\.)*"?|[^\s,}\]]+)/gi,
    `$1"${FILTERED}"`
  ],
  // The values graphql-js quotes in its messages: `got invalid value "…"`, `…, found "…"`, `… value: "…"`, `Value "…" does not
  // exist in "Role" enum`, `Unexpected Name "…"`. A variable that carries a password lands in one of these.
  [/(\binvalid value |, found |\bvalue: )(?:"(?:[^"\\]|\\.)*"?|[^\s;,]+)/gi, `$1${FILTERED}`],
  [/(\bValue )"(?:[^"\\]|\\.)*"?( does not exist)/g, `$1${FILTERED}$2`],
  [/(\bUnexpected\b[^"\n]*)"(?:[^"\\]|\\.)*"?/g, `$1${FILTERED}`]
]

function applyRules(text: string, rules: readonly TextRule[]): string {
  return rules.reduce((result, [pattern, replacement]) => result.replace(pattern, replacement), text)
}

function scrubText(text: string): string {
  return applyRules(text, TEXT_RULES)
}

/** The credentials go first: a password with a `?` or a `#` in it must not be cut in half and left behind. */
function scrubUrl(url: string): string {
  return scrubText(applyRules(url, CREDENTIAL_RULES).replace(/[?#].*/s, ''))
}

function normalise(key: string): string {
  return key.toLowerCase().replace(/[-_]/g, '')
}

/** Whether a key goes, with its value. A key that itself holds something to scrub goes too. */
function isRemovedKey(key: string): boolean {
  const name = normalise(key)

  return (
    REMOVED_NAMES.has(name) ||
    REMOVED_PREFIXES.some((prefix) => name.startsWith(prefix)) ||
    REMOVED_FRAGMENTS.some((fragment) => name.includes(fragment)) ||
    scrubText(key) !== key
  )
}

function scrubObject(source: Record<string, unknown>, depth: number, seen: WeakSet<object>): Record<string, unknown> {
  // A console breadcrumb is whatever the process printed, the first-run setup token included, and no pattern can tell that
  // token from any other text: its words go whole, and what stays says that something was printed, and when.
  const printed = source['category'] === 'console'

  return Object.fromEntries(
    Object.keys(source)
      .filter((key) => !isRemovedKey(key) && !(printed && (key === 'message' || key === 'data')))
      .map((key) => {
        const value = source[key]

        return [
          key,
          typeof value === 'string' && URL_NAMES.has(normalise(key)) ? scrubUrl(value) : scrubValue(value, depth + 1, seen)
        ]
      })
  )
}

/** A scrubbed copy of one value. Nothing of the original object is changed, and nothing it holds is passed on unread. */
function scrubValue(value: unknown, depth: number, seen: WeakSet<object>): unknown {
  if (typeof value === 'string') return scrubText(value)
  // A function can carry a `toJSON` of its own, which serialisation would call after this scrubber is done.
  if (typeof value === 'function') return FILTERED
  if (typeof value !== 'object' || value === null) return value
  if (seen.has(value)) return REPEATED
  // Binary data may be key material, and its bytes match no pattern.
  if (depth > MAX_DEPTH || ArrayBuffer.isView(value)) return FILTERED

  seen.add(value)

  const { toJSON } = value as { toJSON?: unknown }

  // What serialisation would send is what has to be scrubbed: a `Date`, a `URL`, any class with a `toJSON`.
  if (typeof toJSON === 'function') return scrubValue(toJSON.call(value), depth + 1, seen)
  if (Array.isArray(value)) return value.map((item) => scrubValue(item, depth + 1, seen))

  return scrubObject(value as Record<string, unknown>, depth, seen)
}

/** What `withholdText` reads of an error event: only where the exceptions sit. Structural, like the rest of this module. */
export interface ExceptionBearingEvent {
  exception?: { values?: readonly object[] }
}

/**
 * An error event without anything an error or a library said in words, and without the request and the user: no message of an
 * exception, no message, extra or breadcrumb. What is left says what kind of failure it was and where: the exception's class, the
 * stack frames, the runtime (parent ADR-028). Run it before `scrubSentryEvent` on every error event, whoever captured it. The event
 * it is given is left as it is.
 *
 * ⚠️ **qPanel is a credential vault, so no error text is sent.** A message can quote whatever the service was handed, and the
 * scrubber removes only what has a name or a shape it knows: a bare password has neither.
 */
export function withholdText<TEvent extends ExceptionBearingEvent>(event: TEvent): TEvent {
  const sent = { ...event } as Record<string, unknown>
  const values = event.exception?.values

  delete sent['message']
  delete sent['logentry']
  delete sent['extra']
  delete sent['breadcrumbs']
  delete sent['request']
  delete sent['user']
  if (values !== undefined) sent['exception'] = { values: values.map((exception) => ({ ...exception, value: FILTERED })) }

  return sent as TEvent
}

/**
 * A scrubbed copy of a Sentry event, or `null`, which makes the SDK drop it, if the event cannot be scrubbed. Wire it as
 * `beforeSend` **and** as `beforeSendTransaction`: the SDK sends transactions through the second hook only.
 *
 * Wherever they sit, the keys that can carry a credential, key material, the request, the user, the client's address or
 * agent, or a query string are removed; every remaining string has URL credentials, query strings, session tokens, bearer
 * headers and `token=` values taken out of it; a console breadcrumb loses its message and data.
 *
 * `sdkProcessingMetadata` holds the SDK's own live objects, which it deletes before it serialises the event: they are
 * handed back unread. The one exception is `dynamicSamplingContext`, which the SDK sends in the envelope header, with the
 * name of the transaction in it: it is scrubbed like the rest.
 */
export function scrubSentryEvent<TEvent extends object>(event: TEvent): TEvent | null {
  try {
    const { sdkProcessingMetadata, ...sent } = event as Record<string, unknown>
    const seen = new WeakSet<object>([event])
    const scrubbed = scrubObject(sent, 0, seen)

    if (sdkProcessingMetadata === undefined) return scrubbed as TEvent

    const { dynamicSamplingContext } = sdkProcessingMetadata as { dynamicSamplingContext?: unknown }

    return {
      ...scrubbed,
      sdkProcessingMetadata: {
        ...(sdkProcessingMetadata as object),
        dynamicSamplingContext: scrubValue(dynamicSamplingContext, 1, seen)
      }
    } as TEvent
  } catch {
    // Fail closed. Nothing is said about why: the reason could quote the event.
    return null
  }
}

/** The two values of a service's environment that reporting depends on. The service reads them; this module does not. */
export interface SentryConfig {
  /** `DSN`. Empty or absent: no reporting. */
  dsn?: string | undefined
  /** `NODE_ENV`. */
  environment?: string | undefined
}

/** Every category of the SDK's `dataCollection` option, each one off. */
export interface SentryDataCollection {
  userInfo: false
  cookies: false
  httpHeaders: { request: false; response: false }
  httpBodies: never[]
  urlQueryParams: false
  graphQL: { document: false; variables: false }
  genAI: { inputs: false; outputs: false }
  databaseQueryData: false
  stackFrameVariables: false
  frameContextLines: 0
}

/** What `Sentry.init` of `@sentry/node` gets. */
export interface SentryOptions<TIntegration> {
  dsn: string
  environment: string
  integrations: TIntegration[]
  dataCollection: SentryDataCollection
  enableLogs: false
  enableMetrics: false
  beforeSend: typeof scrubSentryEvent
  beforeSendTransaction: typeof scrubSentryEvent
}

/**
 * The options `Sentry.init` gets, or `undefined` while the DSN is empty: no event is built, nothing is sent and there is no
 * transport. Error reporting is optional. `httpIntegration` is the SDK's own, passed in by the service, and is told not to
 * count requests as sessions: a release in the environment (`SENTRY_RELEASE`, `GITHUB_SHA`) would make it send one per
 * window, and a session is not an error (ADR-028). The session of the process is one of the SDK's default integrations:
 * `withoutSessionIntegrations` takes it out.
 *
 * ⚠️ **`dataCollection` names every category, and it must.** Supplying the option at all makes the SDK's base the fully
 * permissive set, so an omitted category is an enabled one: a category a new SDK release adds goes here. ⚠️ **No TLS
 * option, ever**: a collector behind a private CA is reached with `NODE_EXTRA_CA_CERTS`, from outside the process.
 * ⚠️ **No `sendDefaultPii`.** Request bodies are never read (`maxIncomingRequestBodySize: 'none'`): they hold passwords.
 * Logs and metrics are off because they do not pass through `beforeSend`.
 */
export function buildSentryOptions<TIntegration>(
  { dsn, environment }: SentryConfig,
  httpIntegration: (options: { maxIncomingRequestBodySize: 'none'; trackIncomingRequestsAsSessions: false }) => TIntegration
): SentryOptions<TIntegration> | undefined {
  if (!dsn) return undefined

  return {
    dsn,
    // `unknown` rather than `development` when unset: an unset NODE_ENV on a real deployment must not be labelled the one
    // thing it is least likely to be.
    environment: environment || 'unknown',
    integrations: [httpIntegration({ maxIncomingRequestBodySize: 'none', trackIncomingRequestsAsSessions: false })],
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
  }
}

/**
 * The SDK's default integrations without `ProcessSession`, which opens a session for the process and sends it. For the
 * function form of `integrations`: `(defaults) => [...withoutSessionIntegrations(defaults), ...options.integrations]`.
 */
export function withoutSessionIntegrations<TIntegration extends { name: string }>(
  defaults: readonly TIntegration[]
): TIntegration[] {
  return defaults.filter(({ name }) => name !== 'ProcessSession')
}
