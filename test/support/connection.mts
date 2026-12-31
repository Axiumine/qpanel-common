import { execFileSync } from 'node:child_process'

import { mongodbOutputs } from '../../src/connection/mongodb.mts'
import { mysqlOutputs } from '../../src/connection/mysql.mts'
import { neo4jOutputs } from '../../src/connection/neo4j.mts'
import { postgresOutputs } from '../../src/connection/postgres.mts'
import { qdrantOutputs } from '../../src/connection/qdrant.mts'
import { redisOutputs } from '../../src/connection/redis.mts'
import { resolveConnection, type ResolvedConnection } from '../../src/connection/resolve.mts'
import {
  type ConnectionInput,
  type ConnectionOutput,
  type InstanceDescription,
  MASK,
  type NodeChoice,
  type NodeDescription,
  type UserDescription
} from '../../src/connection/types.mts'
import type { DbEngine } from '../../src/db/schema.mts'

/**
 * Text with a control character in it (C0, DEL, C1: a tab and a line break are among them). `resolveConnection` refuses all of
 * it, in every field: a generated command is pasted into a terminal, where an escape sequence acts.
 */
export const CONTROL_TEXTS: readonly string[] = [
  'tab\there',
  'new\nline',
  'cr\rlf',
  'ctrl\u0001\u007fchars',
  '\u0000',
  'esc\u001b[31mred\u001b[0m',
  'c1\u0085next',
  'c1\u009fend',
  '\u001b]0;title\u0007'
]

/**
 * Text that breaks a builder that quotes badly: quotes of every kind, backslashes (also last), `$`, backticks, command and
 * variable substitutions, spaces, the characters a URI treats as syntax, a lone percent sign and an escape that looks like
 * one, non-ASCII text, an emoji, the closing of a comment, and the line separator JavaScript counts as a line end. No control
 * character (`CONTROL_TEXTS`, which the builders refuse), NUL included.
 */
export const HOSTILE_TEXTS: readonly string[] = [
  "it's",
  'say "hi"',
  'back\\slash',
  'trailing\\',
  '\\',
  "'",
  '"',
  '`',
  '$',
  '$HOME',
  '${PATH}',
  '`id`',
  '$(echo INJECTED)',
  'a b',
  ' leading',
  'trailing ',
  'a@b:c/d?e#f%g',
  '@',
  ':',
  '/',
  '?',
  '#',
  '%',
  '%41',
  '!(*)',
  'caffè',
  'ユーザー',
  '😀',
  "'; DROP TABLE secret; --",
  '"; DROP TABLE secret; --',
  "\\'",
  '*/ // /*',
  'line\u2028separator\u2029paragraph',
  '-oProxyCommand=id',
  '>x ~* +@all',
  '--password=x'
]

/** The same, without the ones a place cannot hold: whitespace, and the quote or line break an env value cannot carry. */
export const HOSTILE_WITHOUT_WHITESPACE: readonly string[] = HOSTILE_TEXTS.filter((text) =>
  [...text].every((c) => c.trim() !== '')
)

const BASH = '/bin/bash'

function bash(script: string, environment: Record<string, string> = {}): string {
  return execFileSync(BASH, ['-c', script], { encoding: 'utf8', env: { PATH: '/usr/bin:/bin', ...environment } })
}

/**
 * Runs a generated shell command with `program` defined as a function that prints what it was called with, and returns the
 * arguments exactly as the shell split them, plus the two libpq variables the command sets for it. If a quote in the command
 * were wrong, the arguments would differ, and a substitution that got through would run (here, only harmless text).
 */
export function shellCall(command: string, program: string): { args: string[]; pgpassword: string; pgsslmode: string } {
  const script = `${program}() { printf '%s\\0' "\${PGPASSWORD-}" "\${PGSSLMODE-}" "$@"; }\n${command}\n`
  const [pgpassword = '', pgsslmode = '', ...args] = bash(script).split('\0').slice(0, -1)

  return { args, pgpassword, pgsslmode }
}

/**
 * Runs a shell script that calls the real `ssh` with `-v`, with `config` written to the file named in `$config`, and returns the key
 * files `ssh` says it is about to open, the names its log doubles backslashes in put back. `ssh` fails at the end (there is no
 * server), which is expected: what counts is what it read before.
 */
export function identityFiles(script: string, config: string): string[] {
  const shell = `config=$(mktemp) && printf '%s' "$CONFIG" > "$config" && export config && { bash -c "$SCRIPT" 2>&1 || true; } && rm -f "$config"`
  const log = bash(shell, { CONFIG: config, SCRIPT: script })

  return [...log.matchAll(/^debug1: identity file (.*?) type -?\d+\r?$/gm)]
    .map(([, file]) => (file as string).replaceAll('\\\\', '\\'))
    .filter((file) => !file.endsWith('-cert'))
}

/** Sources an env block the way a shell or dotenv would, and returns the variables it sets. Comment lines set nothing. */
export function envVariables(block: string, names: readonly string[]): Record<string, string> {
  const script = `set -a\neval "$BLOCK"\n${names.map((name) => `if [ "\${${name}+set}" ]; then printf '${name}=%s\\0' "$${name}"; fi`).join('\n')}\n`
  const found: Record<string, string> = {}

  for (const entry of bash(script, { BLOCK: block }).split('\0').slice(0, -1)) {
    const separator = entry.indexOf('=')

    found[entry.slice(0, separator)] = entry.slice(separator + 1)
  }

  return found
}

/** A port of Redis' `sdssplitargs`, the function `redis-cli` splits a line with. Returns `null` for a line it refuses. */
export function splitRedisArguments(line: string): string[] | null {
  const bytes = Buffer.from(line)
  const isSpace = (byte: number | undefined): boolean =>
    byte !== undefined && [0x20, 0x0a, 0x0d, 0x09, 0x0b, 0x0c].includes(byte)
  const hex = (byte: number | undefined): number => (byte === undefined ? -1 : parseInt(String.fromCharCode(byte), 16))
  const tokens: Buffer[] = []
  let position = 0

  for (;;) {
    while (position < bytes.length && isSpace(bytes[position])) position++

    if (position >= bytes.length) return tokens.map((token) => token.toString())

    const current: number[] = []
    let inDouble = false
    let inSingle = false
    let done = false

    while (!done) {
      const byte = bytes[position]

      if (inDouble) {
        if (byte === 0x5c && bytes[position + 1] === 0x78 && hex(bytes[position + 2]) >= 0 && hex(bytes[position + 3]) >= 0) {
          current.push(hex(bytes[position + 2]) * 16 + hex(bytes[position + 3]))
          position += 3
        } else if (byte === 0x5c && bytes[position + 1] !== undefined) {
          position++
          const next = bytes[position] as number

          current.push({ 0x6e: 0x0a, 0x72: 0x0d, 0x74: 0x09, 0x62: 0x08, 0x61: 0x07 }[next] ?? next)
        } else if (byte === 0x22) {
          if (bytes[position + 1] !== undefined && !isSpace(bytes[position + 1])) return null
          done = true
        } else if (byte === undefined) {
          return null
        } else {
          current.push(byte)
        }
      } else if (inSingle) {
        if (byte === 0x5c && bytes[position + 1] === 0x27) {
          position++
          current.push(0x27)
        } else if (byte === 0x27) {
          if (bytes[position + 1] !== undefined && !isSpace(bytes[position + 1])) return null
          done = true
        } else if (byte === undefined) {
          return null
        } else {
          current.push(byte)
        }
      } else if (byte === undefined || isSpace(byte)) {
        done = true
      } else if (byte === 0x22) {
        inDouble = true
      } else if (byte === 0x27) {
        inSingle = true
      } else {
        current.push(byte)
      }

      if (position < bytes.length) position++
    }

    tokens.push(Buffer.from(current))
  }
}

export type SqlDialect = 'postgres' | 'mysql' | 'mysql-no-backslash-escapes'

/**
 * Splits a SQL script into its statements the way the server's lexer would: a `;` inside a string, a quoted identifier or a
 * comment does not end one. Comments are dropped. `'…'` doubles its quote in every dialect; MySQL's also reads a backslash
 * as an escape (unless the server runs with `NO_BACKSLASH_ESCAPES`: the `mysql-no-backslash-escapes` dialect, where a
 * backslash is an ordinary character), and PostgreSQL's does so only for an `E'…'` string. If a builder let a value out of its quotes, the count
 * of statements, or the text of one, would show it.
 */
export function splitSql(script: string, dialect: SqlDialect): string[] {
  const statements: string[] = []
  let current = ''
  let index = 0

  const copyQuoted = (quote: string, backslashEscapes: boolean): void => {
    current += script[index]
    index++

    while (index < script.length) {
      const character = script[index] as string

      if (backslashEscapes && character === '\\') {
        current += script.slice(index, index + 2)
        index += 2
      } else if (character === quote && script[index + 1] === quote) {
        current += character + character
        index += 2
      } else {
        current += character
        index++

        if (character === quote) return
      }
    }

    throw new Error('unterminated quote')
  }

  while (index < script.length) {
    const character = script[index] as string

    if (character === '-' && script[index + 1] === '-') {
      while (index < script.length && script[index] !== '\n') index++
    } else if (character === '/' && script[index + 1] === '*') {
      const end = script.indexOf('*/', index + 2)

      if (end === -1) throw new Error('unterminated comment')

      index = end + 2
    } else if (character === "'") {
      const escapeString = dialect === 'postgres' && /[eE]$/.test(current) && !/[A-Za-z0-9_]$/.test(current.slice(0, -1))

      copyQuoted("'", dialect === 'mysql' || escapeString)
    } else if (character === '"' || character === '`') {
      copyQuoted(character, false)
    } else if (character === ';') {
      statements.push(current.trim())
      current = ''
      index++
    } else {
      current += character
      index++
    }
  }

  if (current.trim() !== '') statements.push(current.trim())

  return statements.filter((statement) => statement !== '')
}

/** The value of one SQL string literal (`'…'` or PostgreSQL's `E'…'`). Throws if `literal` is not exactly one. */
export function decodeSqlLiteral(literal: string, dialect: SqlDialect): string {
  const escapeString = literal.startsWith("E'")
  const body = escapeString ? literal.slice(1) : literal

  if (!body.startsWith("'") || !body.endsWith("'") || body.length < 2) throw new Error('not a string literal')

  const inner = body.slice(1, -1)
  const backslashEscapes = dialect === 'mysql' || escapeString
  let value = ''

  for (let index = 0; index < inner.length; index++) {
    const character = inner[index] as string

    if (backslashEscapes && character === '\\') {
      value += inner[index + 1] as string
      index++
    } else if (character === "'") {
      if (inner[index + 1] !== "'") throw new Error('a lone quote inside a literal')

      value += "'"
      index++
    } else {
      value += character
    }
  }

  return value
}

/** The name inside one quoted identifier, `"…"` or `` `…` ``, with a doubled quote read as one. */
export function decodeSqlIdentifier(identifier: string): string {
  const quote = identifier[0] as string

  if (identifier.length < 2 || identifier.at(-1) !== quote || (quote !== '"' && quote !== '`'))
    throw new Error('not an identifier')

  const inner = identifier.slice(1, -1)

  if (inner.replaceAll(quote + quote, '').includes(quote)) throw new Error('a lone quote inside an identifier')

  return inner.replaceAll(quote + quote, quote)
}

/** libpq's `conninfo_parse`: `key=value` pairs, a value bare or single-quoted, a backslash taking the next character. */
export function parseConninfo(text: string): [string, string][] {
  const pairs: [string, string][] = []
  const space = /[ \t\n\v\f\r]/
  let at = 0
  const skipSpace = (): void => {
    while (space.test(text.charAt(at))) at++
  }

  skipSpace()

  while (at < text.length) {
    const equals = text.indexOf('=', at)

    if (equals === -1) throw new Error('missing "="')

    const key = text.slice(at, equals)
    let value = ''

    at = equals + 1
    skipSpace()

    const quoted = text[at] === "'"

    if (quoted) at++

    for (;;) {
      if (at >= text.length) {
        if (quoted) throw new Error('unterminated quoted value')
        break
      }

      const character = text.charAt(at)

      if (quoted ? character === "'" : space.test(character)) {
        at++
        break
      }
      if (character === '\\') at++

      value += text.charAt(at)
      at++
    }

    pairs.push([key, value])
    skipSpace()
  }

  return pairs
}

/** The password-shaped pieces of a masked or revealed output that must not appear when the output is masked. */
export function secretFragments(password: string): string[] {
  const forms = [password, encodeURIComponent(password)]
  const fragments = new Set<string>()

  for (const form of forms) {
    for (let start = 0; start + 3 <= form.length; start++) fragments.add(form.slice(start, start + 3))
  }

  return [...fragments]
}

export { MASK }

const DEFAULT_PORTS: Record<DbEngine, number> = {
  mongodb: 27017,
  postgres: 5432,
  mysql: 3306,
  redis: 6379,
  neo4j: 7687,
  qdrant: 6333
}

export interface InputOverrides {
  readonly instance?: Partial<InstanceDescription>
  readonly nodes?: NodeDescription[]
  readonly database?: string | null
  readonly user?: Partial<UserDescription>
  readonly password?: string | null
  readonly nodeChoice?: NodeChoice
}

/** A standalone instance of `engine` with one node, the database `shop`, the user `app` and a password; `overrides` change any of it. */
export function connectionInput(engine: DbEngine, overrides: InputOverrides = {}): ConnectionInput {
  return {
    instance: {
      engine,
      topology: 'standalone',
      replicaSetName: null,
      tls: false,
      srvHost: null,
      params: {},
      ...overrides.instance
    },
    nodes: overrides.nodes ?? [{ host: 'db1.example.test', port: DEFAULT_PORTS[engine], position: 0 }],
    database: overrides.database === undefined ? 'shop' : overrides.database,
    user: { username: 'app', hostPattern: null, roles: [], authDatabase: null, ...overrides.user },
    password: overrides.password === undefined ? 'xS3cret-Pw' : overrides.password,
    ...(overrides.nodeChoice === undefined ? {} : { nodeChoice: overrides.nodeChoice })
  }
}

const UNCHECKED_BUILDERS: Readonly<Record<DbEngine, (resolved: ResolvedConnection) => ConnectionOutput[]>> = {
  mongodb: mongodbOutputs,
  postgres: postgresOutputs,
  mysql: mysqlOutputs,
  redis: redisOutputs,
  neo4j: neo4jOutputs,
  qdrant: qdrantOutputs
}

/**
 * The outputs of a connection whose texts were put into the resolved form by hand, `replaced` over what `resolveConnection` made
 * of the input: the builder without the check in front of it. `resolveConnection` refuses a control character, so this is what
 * a builder writes if one ever got past it. Defence in depth: every value is quoted for the place it lands, whatever the check
 * before it let through.
 */
export function buildUnchecked(
  engine: DbEngine,
  overrides: InputOverrides,
  replaced: Partial<ResolvedConnection>
): ConnectionOutput[] {
  const resolved = { ...resolveConnection(connectionInput(engine, overrides)), ...replaced }

  return UNCHECKED_BUILDERS[resolved.engine](resolved)
}

/** The output with `id`, which must be there. */
export function outputById(outputs: readonly ConnectionOutput[], id: string): ConnectionOutput {
  const found = outputs.find((candidate) => candidate.id === id)

  if (found === undefined) throw new Error(`no output ${id}`)

  return found
}

/**
 * Runs a generated code snippet with its `import`s replaced by `fakes` (each named like the binding it stands for) and
 * returns once it has finished. The snippet is the same text the SPA shows: if a string literal in it were wrong, the fake
 * would be called with a different value.
 */
export async function runSnippet(snippet: string, fakes: Record<string, unknown>): Promise<void> {
  const body = snippet
    .split('\n')
    .filter((line) => !line.startsWith('import '))
    .join('\n')
  const names = Object.keys(fakes)
  const run = new Function(...names, `return (async () => {\n${body}\n})()`) as (...values: unknown[]) => Promise<void>

  await run(...names.map((name) => fakes[name]))
}

/** One output's `[id, kind, language, label, text, secret]`, as the golden tables write them. */
export type OutputRow = readonly [id: string, kind: string, language: string, label: string, text: string, secret: boolean]

export function rows(outputs: readonly ConnectionOutput[]): OutputRow[] {
  return outputs.map((o) => [o.id, o.kind, o.language, o.label, o.text, o.secret] as const)
}

/** `text` with the password of the fixtures replaced by the mask, which is how every output but a few reads before the reveal. */
export function masked(row: OutputRow, password: string, mask: string = MASK): OutputRow {
  return [row[0], row[1], row[2], row[3], row[4].replaceAll(password, mask), row[5]]
}

/**
 * Neo4j's pre-parser, `UnicodeEscapeReplacementReader`: a `\uXXXX` is replaced anywhere in a query, before it is read, unless
 * its backslash is itself escaped (an odd number of backslashes stands before it).
 */
export function replaceUnicodeEscapes(query: string): string {
  let replaced = ''
  let escaped = false

  for (let index = 0; index < query.length; index++) {
    const character = query[index] as string

    if (!escaped && character === '\\' && query[index + 1] === 'u') {
      const code = query.slice(index + 2, index + 6)

      if (!/^[0-9a-fA-F]{4}$/.test(code)) throw new Error('not a unicode escape')

      replaced += String.fromCharCode(parseInt(code, 16))
      index += 5
    } else {
      escaped = !escaped && character === '\\'
      replaced += character
    }
  }

  return replaced
}

/** A bare word, a string literal or a backticked name. */
export type CypherToken = string | { readonly string: string } | { readonly name: string }

/**
 * The statements of a create script as Neo4j reads them: the `\uXXXX` escapes replaced first, `//` comments dropped, and each
 * statement cut into words, string literals and names. Anything else is refused, so a value that left its quotes shows.
 */
export function readCypher(script: string): CypherToken[][] {
  const text = replaceUnicodeEscapes(script)
  const token = /\s+|\/\/[^\n]*|'((?:\\['\\]|[^'\\])*)'|`((?:``|[^`])*)`|([A-Z]+)|(;)/y
  const statements: CypherToken[][] = []
  let current: CypherToken[] = []

  while (token.lastIndex < text.length) {
    const match = token.exec(text)

    if (match === null) throw new Error('not Cypher a create script holds')

    const [, literal, name, word, end] = match

    if (literal !== undefined) current.push({ string: literal.replace(/\\(['\\])/g, '$1') })
    if (name !== undefined) current.push({ name: name.replaceAll('``', '`') })
    if (word !== undefined) current.push(word)

    if (end !== undefined) {
      statements.push(current)
      current = []
    }
  }

  if (current.length > 0) throw new Error('a statement with no end')

  return statements
}
