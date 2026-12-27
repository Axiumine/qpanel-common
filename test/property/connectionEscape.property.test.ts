import { parseEnv } from 'node:util'

import * as fc from 'fast-check'
import { describe, expect, it } from 'vitest'

import {
  dsnValue,
  envAssignment,
  jsString,
  mysqlGrantDatabase,
  mysqlIdentifier,
  mysqlLiteral,
  pgIdentifier,
  pgLiteral,
  redisGlobLiteral,
  redisToken,
  shellQuote,
  uriComponent
} from '../../src/connection/escape.mts'
import {
  decodeSqlIdentifier,
  decodeSqlLiteral,
  envVariables,
  parseConninfo,
  shellCall,
  splitRedisArguments,
  splitSql,
  type SqlDialect
} from '../support/connection.mts'
import { hostileText } from './arbitraries.ts'

/** Every escaper is checked against a reader of the language it writes for, never against its own rules. */

/** The one string a glob or `LIKE` pattern matches, or `null` if it holds an unescaped wildcard and so matches more. */
function literalOfPattern(pattern: string, wildcards: string): string | null {
  let literal = ''

  for (let at = 0; at < pattern.length; at++) {
    if (pattern[at] === '\\') at++
    else if (wildcards.includes(pattern.charAt(at))) return null

    literal += pattern.charAt(at)
  }

  return literal
}

/** `SELECT <word>; SELECT 1` is two statements only if the word does not break out of its quotes. */
function staysInside(word: string, dialect: SqlDialect): void {
  expect(splitSql(`SELECT ${word} AS x; SELECT 1`, dialect)).toEqual([`SELECT ${word} AS x`, 'SELECT 1'])
}

describe('escapers, fuzzed', () => {
  it('shellQuote: bash receives every value back as exactly one argument', async () => {
    await fc.assert(
      fc.property(fc.array(hostileText(), { minLength: 1, maxLength: 20 }), (values) => {
        expect(shellCall(`prog ${values.map(shellQuote).join(' ')}`, 'prog').args).toEqual(values)
      }),
      { numRuns: 25 }
    )
  })

  it('envAssignment: a shell and dotenv read each written value back, and no value defines another variable', async () => {
    await fc.assert(
      fc.property(fc.array(hostileText(), { minLength: 1, maxLength: 8 }), (values) => {
        const names = values.map((_value, index) => `V${String(index)}`)
        const block = values.map((value, index) => envAssignment(`V${String(index)}`, value)).join('\n')
        const expected = Object.fromEntries(
          values.flatMap((value, index) => (/['\r\n]/.test(value) ? [] : [[`V${String(index)}`, value]]))
        )

        expect(envVariables(block, names)).toEqual(expected)
        expect({ ...parseEnv(block) }).toEqual(expected)
      }),
      { numRuns: 25 }
    )
  })

  it('uriComponent: only unreserved characters and escapes come out, and they decode to the value', async () => {
    await fc.assert(
      fc.property(hostileText(), (value) => {
        const encoded = uriComponent(value)

        expect(encoded).toMatch(/^(?:[A-Za-z0-9\-_.~]|%[0-9A-F]{2})*$/)
        expect(decodeURIComponent(encoded)).toBe(value)
      })
    )
  })

  it('jsString: the JavaScript engine evaluates any string back, from a literal that stays on one line', async () => {
    await fc.assert(
      fc.property(fc.oneof(hostileText(), fc.string({ unit: 'binary' })), (value) => {
        const literal = jsString(value)

        expect(literal).not.toMatch(/[\n\r\u2028\u2029]/)
        expect(new Function(`return ${literal}`)()).toBe(value)
      })
    )
  })

  it('pgLiteral: the value reads back whatever standard_conforming_strings is, inside one statement', async () => {
    await fc.assert(
      fc.property(hostileText(), (value) => {
        const literal = pgLiteral(value)

        expect(decodeSqlLiteral(literal, 'postgres')).toBe(value)
        // `standard_conforming_strings = off` reads a plain literal as MySQL does; an `E'…'` literal does not depend on it.
        expect(decodeSqlLiteral(literal, literal.startsWith('E') ? 'postgres' : 'mysql')).toBe(value)
        staysInside(literal, 'postgres')
      })
    )
  })

  it('mysqlLiteral: the value reads back under the sql_mode it was written for, inside one statement', async () => {
    await fc.assert(
      fc.property(hostileText(), fc.boolean(), (value, noBackslashEscapes) => {
        const dialect = noBackslashEscapes ? 'mysql-no-backslash-escapes' : 'mysql'
        const literal = mysqlLiteral(value, noBackslashEscapes)

        expect(decodeSqlLiteral(literal, dialect)).toBe(value)
        staysInside(literal, dialect)
      })
    )
  })

  it('pgIdentifier and mysqlIdentifier: the name reads back, inside one statement', async () => {
    await fc.assert(
      fc.property(hostileText(1), (value) => {
        expect(decodeSqlIdentifier(pgIdentifier(value))).toBe(value)
        expect(decodeSqlIdentifier(mysqlIdentifier(value))).toBe(value)
        staysInside(pgIdentifier(value), 'postgres')
        staysInside(mysqlIdentifier(value), 'mysql')
      })
    )
  })

  it('mysqlGrantDatabase: without partial_revokes the pattern matches the named database and no other', async () => {
    await fc.assert(
      fc.property(hostileText(1), (value) => {
        expect(literalOfPattern(decodeSqlIdentifier(mysqlGrantDatabase(value, false)), '_%')).toBe(value)
        expect(decodeSqlIdentifier(mysqlGrantDatabase(value, true))).toBe(value)
      })
    )
  })

  it('dsnValue: libpq reads the value back and the next keyword stays a keyword', async () => {
    await fc.assert(
      fc.property(hostileText(), (value) => {
        expect(parseConninfo(`password=${dsnValue(value)} sslmode=require`)).toEqual([
          ['password', value],
          ['sslmode', 'require']
        ])
      })
    )
  })

  it('redisToken: redis-cli splits a line back into exactly the words it was made of', async () => {
    await fc.assert(
      fc.property(fc.array(hostileText(), { minLength: 1, maxLength: 8 }), (words) => {
        expect(splitRedisArguments(words.map(redisToken).join(' '))).toEqual(words)
      })
    )
  })

  it('redisGlobLiteral: the key pattern holds no wildcard and stands for the value', async () => {
    await fc.assert(
      fc.property(hostileText(), (value) => {
        expect(literalOfPattern(redisGlobLiteral(value), '*?[')).toBe(value)
      })
    )
  })
})
