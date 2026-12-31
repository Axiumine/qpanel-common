import { MASK } from './types.mjs'

/**
 * Quoting for every place a builder puts text, one function per place. Each takes the raw value and returns what is safe to
 * write there, so no builder ever concatenates a user name, a password, a host or a database name into a string that has
 * not been through the function of the language it lands in.
 *
 * ⚠️ Browser-safe, like all of `src/connection/`: no Node import, no Node global.
 */

/** ASCII letters and digits. */
export const LETTERS_AND_DIGITS = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'

/** The characters a name can have in a place that takes it bare. */
export const IDENTIFIER_CHARACTERS = `${LETTERS_AND_DIGITS}_-`

/** `true` when `value` is not empty and every character of it is one of `allowed`. */
export function consistsOf(value: string, allowed: string): boolean {
  return value !== '' && [...value].every((character) => allowed.includes(character))
}

/** `true` when `value` holds a space, a tab, a line break or any other character `String.prototype.trim` strips. */
export function hasWhitespace(value: string): boolean {
  return [...value].some((character) => character.trim() === '')
}

/**
 * A user name, a password or a path segment for a URI: `encodeURIComponent`, and also the five characters it leaves bare
 * (`! ' ( ) *`). Those are legal in a URI, but they are exactly what a shell, an env file or a JavaScript string treats
 * as syntax, and the URI is pasted into all three.
 *
 * Throws `URIError` for a lone surrogate: the builders refuse such text before they get here.
 */
export function uriComponent(value: string): string {
  return encodeURIComponent(value)
    .replaceAll('!', '%21')
    .replaceAll("'", '%27')
    .replaceAll('(', '%28')
    .replaceAll(')', '%29')
    .replaceAll('*', '%2A')
}

/** The password of a URI: percent-encoded, or the mask as it is. `MASK` is not run through `uriComponent`, which would encode it. */
export function uriSecret(password: string | null): string {
  return password === null ? MASK : uriComponent(password)
}

/** One shell word: single-quoted, so nothing in `value` is syntax, with each `'` closed, escaped and reopened (`'\''`). */
export function shellQuote(value: string): string {
  return `'${value.replaceAll("'", "'\\''")}'`
}

/**
 * A JavaScript string literal. A JSON string is one: quotes, backslashes and control characters are escaped. U+2028 and
 * U+2029, which JSON leaves as they are, end a line in JavaScript, and so end a `//` comment: they are escaped too.
 */
export function jsString(value: string): string {
  return JSON.stringify(value).replaceAll('\u2028', '\\u2028').replaceAll('\u2029', '\\u2029')
}

/**
 * A PostgreSQL string literal, with `'` doubled. A value with a backslash is written as an `E'…'` literal and its
 * backslashes doubled, so it reads the same whatever `standard_conforming_strings` is set to.
 */
export function pgLiteral(value: string): string {
  const quoted = value.replaceAll("'", "''")

  return value.includes('\\') ? `E'${quoted.replaceAll('\\', '\\\\')}'` : `'${quoted}'`
}

/** A PostgreSQL identifier: double-quoted, with `"` doubled. */
export function pgIdentifier(value: string): string {
  return `"${value.replaceAll('"', '""')}"`
}

/**
 * A MySQL string literal, with `'` doubled. Unless the server runs with `NO_BACKSLASH_ESCAPES` in its `sql_mode`, `\` is an
 * escape character, so it is doubled too: an unescaped trailing backslash would swallow the closing quote. With
 * `noBackslashEscapes` the server reads `\` literally, a doubled one would be two backslashes, and it is left as it is.
 * No default: a call that forgets the setting writes a literal the other kind of server reads wrongly.
 */
export function mysqlLiteral(value: string, noBackslashEscapes: boolean): string {
  const quoted = value.replaceAll("'", "''")

  return `'${noBackslashEscapes ? quoted : quoted.replaceAll('\\', '\\\\')}'`
}

/** A MySQL identifier: backtick-quoted, with each backtick doubled. */
export function mysqlIdentifier(value: string): string {
  return `\`${value.replaceAll('`', '``')}\``
}

/**
 * The database of a database-level `GRANT`, which MySQL reads as a pattern, backticks or not: `_` and `%` are wildcards
 * there, so a grant on `client_1` would reach `client11` too. Each of them, and the backslash that escapes them, gets a
 * backslash before the identifier is quoted. With `partial_revokes` on, the server has no wildcards and reads the name as
 * it is written. Only a `GRANT` takes this: `CREATE DATABASE` names one database.
 */
export function mysqlGrantDatabase(value: string, partialRevokes: boolean): string {
  return mysqlIdentifier(partialRevokes ? value : value.replace(/[\\_%]/g, '\\$&'))
}

/**
 * A Cypher string literal: single-quoted, with `\` and `'` backslash-escaped. Neo4j replaces `\uXXXX` anywhere in a query
 * before it reads it, except where the backslash is itself escaped, so a doubled backslash keeps a `u` after it a letter.
 */
export function cypherString(value: string): string {
  return `'${value.replaceAll('\\', '\\\\').replaceAll("'", "\\'")}'`
}

/**
 * A Cypher name: backtick-quoted, with each backtick doubled. A backslash escapes nothing between backticks, but `\uXXXX` is
 * replaced there too (`\u0060` would end the name), so each backslash is written as the escape of itself, `\u005C`.
 */
export function cypherIdentifier(value: string): string {
  return `\`${value.replaceAll('\\', '\\u005C').replaceAll('`', '``')}\``
}

const DSN_BARE_CHARACTERS = `${LETTERS_AND_DIGITS}_.-`

/** The value of a libpq `key=value` pair: bare when it is plain, otherwise single-quoted with `\` and `'` backslash-escaped. */
export function dsnValue(value: string): string {
  return consistsOf(value, DSN_BARE_CHARACTERS) ? value : `'${value.replaceAll('\\', '\\\\').replaceAll("'", "\\'")}'`
}

/**
 * One line of an env block: `NAME='value'`, single-quoted, which dotenv and a POSIX shell both read literally. A value
 * with a `'` or a line break cannot be written that way in a file both can read, so the line says so instead of
 * writing something that parses to a different value.
 */
export function envAssignment(name: string, value: string): string {
  if (value.includes("'") || value.includes('\n') || value.includes('\r')) {
    return `# ${name} is not written: its value holds a quote or a line break that an env file cannot carry`
  }

  return `${name}='${value}'`
}

const REDIS_BARE_CHARACTERS = `${LETTERS_AND_DIGITS}_-.:/@~+&*%<>=!^,#`

function redisQuotedCharacter(character: string): string {
  const code = character.charCodeAt(0)

  if (character === '\\' || character === '"') {
    return `\\${character}`
  }

  return code < 0x20 || code === 0x7f ? `\\x${code.toString(16).padStart(2, '0')}` : character
}

/**
 * One `redis-cli` word. `redis-cli` starts a quote at a `"` or a `'` anywhere in a word, so a word that is not plain is
 * double-quoted, with `\` and `"` backslash-escaped and control characters written `\xHH`.
 */
export function redisToken(token: string): string {
  return consistsOf(token, REDIS_BARE_CHARACTERS) ? token : `"${Array.from(token, redisQuotedCharacter).join('')}"`
}

const REDIS_GLOB_SPECIAL_CHARACTERS = '\\*?[]'

/** `value` as a literal inside a Redis key pattern: the glob characters are backslash-escaped. */
export function redisGlobLiteral(value: string): string {
  return Array.from(value, (character) =>
    REDIS_GLOB_SPECIAL_CHARACTERS.includes(character) ? `\\${character}` : character
  ).join('')
}

/** An IPv6 host without its brackets, which `psql -h`, `PGHOST` and `pg`'s `host` want; a URI wants them. */
export function bareHost(host: string): string {
  return host.startsWith('[') ? host.slice(1, -1) : host
}

/** A JavaScript object literal from its `key: value` properties, one per line. */
export function jsObject(properties: readonly string[]): string {
  return properties.length === 0 ? '{}' : `{\n${properties.map((property) => `  ${property}`).join(',\n')}\n}`
}

/** The lines that are not `null`, joined with line feeds: a block whose optional lines are left out. */
export function joinLines(lines: readonly (string | null)[]): string {
  return lines.filter((line) => line !== null).join('\n')
}
