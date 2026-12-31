import { describe, expect, it } from 'vitest'

import {
  bareHost,
  consistsOf,
  cypherIdentifier,
  cypherString,
  dsnValue,
  envAssignment,
  hasWhitespace,
  IDENTIFIER_CHARACTERS,
  joinLines,
  jsObject,
  jsString,
  LETTERS_AND_DIGITS,
  mysqlIdentifier,
  mysqlLiteral,
  pgIdentifier,
  pgLiteral,
  redisGlobLiteral,
  redisToken,
  shellQuote,
  uriComponent,
  uriSecret
} from '../src/connection/escape.mts'
import { MASK } from '../src/connection/types.mts'
import {
  decodeSqlIdentifier,
  decodeSqlLiteral,
  envVariables,
  HOSTILE_TEXTS,
  HOSTILE_WITHOUT_WHITESPACE,
  shellCall,
  splitRedisArguments,
  splitSql
} from './support/connection.mts'

describe('the character sets', () => {
  it('are ASCII letters and digits, and those with _ and -', () => {
    expect(LETTERS_AND_DIGITS).toBe('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789')
    expect(IDENTIFIER_CHARACTERS).toBe(`${LETTERS_AND_DIGITS}_-`)
  })
})

describe('consistsOf', () => {
  it('is true for a non-empty value made of the allowed characters only', () => {
    expect(consistsOf('abc', 'abc')).toBe(true)
    expect(consistsOf('a', 'abc')).toBe(true)
    expect(consistsOf('cba-', 'abc-')).toBe(true)
  })

  it('is false for an empty value, and for any character that is not allowed, first, middle or last', () => {
    expect(consistsOf('', 'abc')).toBe(false)
    expect(consistsOf('xab', 'abc')).toBe(false)
    expect(consistsOf('axb', 'abc')).toBe(false)
    expect(consistsOf('abx', 'abc')).toBe(false)
  })

  it('reads a value by code point, so an astral character is one character', () => {
    expect(consistsOf('😀', '😀')).toBe(true)
  })
})

describe('hasWhitespace', () => {
  it.each([
    ['a space', 'a b'],
    ['a tab', 'a\tb'],
    ['a line feed', 'a\nb'],
    ['a carriage return', 'a\rb'],
    ['a no-break space', 'a b'],
    ['only a space', ' '],
    ['a leading space', ' a'],
    ['a trailing space', 'a ']
  ])('finds %s', (_label, value) => {
    expect(hasWhitespace(value)).toBe(true)
  })

  it('finds none in text without any, or in nothing', () => {
    expect(hasWhitespace('abc-_.:/@')).toBe(false)
    expect(hasWhitespace('')).toBe(false)
    expect(hasWhitespace('😀ユ')).toBe(false)
  })
})

describe('uriComponent', () => {
  it('encodes the five characters encodeURIComponent leaves bare, each by itself', () => {
    expect(uriComponent('!')).toBe('%21')
    expect(uriComponent("'")).toBe('%27')
    expect(uriComponent('(')).toBe('%28')
    expect(uriComponent(')')).toBe('%29')
    expect(uriComponent('*')).toBe('%2A')
  })

  it('encodes the characters a URI treats as syntax', () => {
    expect(uriComponent('a@b:c/d?e#f%g h')).toBe('a%40b%3Ac%2Fd%3Fe%23f%25g%20h')
    expect(uriComponent('[]')).toBe('%5B%5D')
    expect(uriComponent('$&+,;=')).toBe('%24%26%2B%2C%3B%3D')
    expect(uriComponent('\\`"<>{}|^')).toBe('%5C%60%22%3C%3E%7B%7D%7C%5E')
  })

  it('writes non-ASCII text as UTF-8 percent escapes and leaves the unreserved characters alone', () => {
    expect(uriComponent('caffè')).toBe('caff%C3%A8')
    expect(uriComponent('😀')).toBe('%F0%9F%98%80')
    expect(uriComponent('abcXYZ019-_.~')).toBe('abcXYZ019-_.~')
    expect(uriComponent('')).toBe('')
  })

  it.each(HOSTILE_TEXTS.map((text) => [JSON.stringify(text), text] as const))(
    'writes only unreserved characters and escapes, and decodes back: %s',
    (_label, text) => {
      const encoded = uriComponent(text)

      expect(encoded).toMatch(/^[A-Za-z0-9\-_.~%]*$/)
      expect(decodeURIComponent(encoded)).toBe(text)
    }
  )
})

describe('uriSecret', () => {
  it('is the mask, as it is, for a password that is not revealed', () => {
    expect(uriSecret(null)).toBe(MASK)
    expect(MASK).toBe('********')
  })

  it('is the percent-encoded password once it is revealed', () => {
    expect(uriSecret('p@ss*')).toBe('p%40ss%2A')
  })
})

describe('shellQuote', () => {
  it('single-quotes a value and closes, escapes and reopens the quote around each single quote', () => {
    expect(shellQuote('abc')).toBe("'abc'")
    expect(shellQuote('')).toBe("''")
    expect(shellQuote("it's")).toBe("'it'\\''s'")
    expect(shellQuote("'")).toBe("''\\'''")
    expect(shellQuote("a'b'c")).toBe("'a'\\''b'\\''c'")
    expect(shellQuote('$HOME `id` \\ "x"')).toBe('\'$HOME `id` \\ "x"\'')
  })

  it.each(HOSTILE_TEXTS.map((text) => [JSON.stringify(text), text] as const))(
    'reaches the program as one argument, unchanged: %s',
    (_label, text) => {
      const { args } = shellCall(`probe ${shellQuote(text)} ${shellQuote(text)}`, 'probe')

      expect(args).toEqual([text, text])
    }
  )
})

describe('jsString', () => {
  it('writes a JSON string', () => {
    expect(jsString('abc')).toBe('"abc"')
    expect(jsString('a"b\\c\nd')).toBe('"a\\"b\\\\c\\nd"')
    expect(jsString('')).toBe('""')
  })

  it('escapes the two separators JSON leaves in, which end a line and so a // comment', () => {
    expect(jsString('\u2028')).toBe('"\\u2028"')
    expect(jsString('\u2029')).toBe('"\\u2029"')
    expect(jsString('a\u2028b\u2029c\u2028')).toBe('"a\\u2028b\\u2029c\\u2028"')
  })

  it.each(HOSTILE_TEXTS.map((text) => [JSON.stringify(text), text] as const))(
    'is a literal that evaluates to the same text: %s',
    (_label, text) => {
      expect(new Function(`return ${jsString(text)}`)()).toBe(text)
      expect(jsString(text)).not.toMatch(/[\n\r\u2028\u2029]/)
    }
  )
})

describe('pgLiteral', () => {
  it('doubles the single quote', () => {
    expect(pgLiteral('abc')).toBe("'abc'")
    expect(pgLiteral("it's")).toBe("'it''s'")
    expect(pgLiteral("'")).toBe("''''")
    expect(pgLiteral('')).toBe("''")
  })

  it('writes a value with a backslash as an E string, backslashes doubled and quotes doubled', () => {
    expect(pgLiteral('a\\b')).toBe("E'a\\\\b'")
    expect(pgLiteral('\\')).toBe("E'\\\\'")
    expect(pgLiteral("a\\'b")).toBe("E'a\\\\''b'")
    expect(pgLiteral('trailing\\')).toBe("E'trailing\\\\'")
  })

  it.each(HOSTILE_TEXTS.map((text) => [JSON.stringify(text), text] as const))(
    'is one literal that decodes to the same text: %s',
    (_label, text) => {
      expect(decodeSqlLiteral(pgLiteral(text), 'postgres')).toBe(text)
      expect(splitSql(`SELECT ${pgLiteral(text)};`, 'postgres')).toEqual([`SELECT ${pgLiteral(text)}`])
    }
  )
})

describe('mysqlLiteral', () => {
  it('doubles the single quote and the backslash', () => {
    expect(mysqlLiteral('abc', false)).toBe("'abc'")
    expect(mysqlLiteral("it's", false)).toBe("'it''s'")
    expect(mysqlLiteral('a\\b', false)).toBe("'a\\\\b'")
    expect(mysqlLiteral('trailing\\', false)).toBe("'trailing\\\\'")
    expect(mysqlLiteral("\\'", false)).toBe("'\\\\'''")
    expect(mysqlLiteral('', false)).toBe("''")
  })

  it('leaves the backslash as it is under NO_BACKSLASH_ESCAPES, where the server reads it literally, and doubles the quote', () => {
    expect(mysqlLiteral('abc', true)).toBe("'abc'")
    expect(mysqlLiteral("it's", true)).toBe("'it''s'")
    expect(mysqlLiteral('a\\b', true)).toBe("'a\\b'")
    expect(mysqlLiteral('trailing\\', true)).toBe("'trailing\\'")
    expect(mysqlLiteral("\\'", true)).toBe("'\\'''")
    expect(mysqlLiteral('', true)).toBe("''")
  })

  it.each(HOSTILE_TEXTS.map((text) => [JSON.stringify(text), text] as const))(
    'is one literal that decodes to the same text: %s',
    (_label, text) => {
      expect(decodeSqlLiteral(mysqlLiteral(text, false), 'mysql')).toBe(text)
      expect(splitSql(`SELECT ${mysqlLiteral(text, false)};`, 'mysql')).toEqual([`SELECT ${mysqlLiteral(text, false)}`])
    }
  )

  it.each(HOSTILE_TEXTS.map((text) => [JSON.stringify(text), text] as const))(
    'is one literal that decodes to the same text under NO_BACKSLASH_ESCAPES: %s',
    (_label, text) => {
      expect(decodeSqlLiteral(mysqlLiteral(text, true), 'mysql-no-backslash-escapes')).toBe(text)
      expect(splitSql(`SELECT ${mysqlLiteral(text, true)};`, 'mysql-no-backslash-escapes')).toEqual([
        `SELECT ${mysqlLiteral(text, true)}`
      ])
    }
  )

  it('is the wrong literal for the other kind of server: each setting is only right for its own', () => {
    // Without the doubling, a server that reads a backslash as an escape lets a trailing one swallow the closing quote.
    expect(() => splitSql(`SELECT ${mysqlLiteral('trailing\\', true)};`, 'mysql')).toThrow('unterminated quote')
    expect(decodeSqlLiteral(mysqlLiteral('a\\b', true), 'mysql')).not.toBe('a\\b')
    // With it, a server that reads a backslash literally keeps both.
    expect(decodeSqlLiteral(mysqlLiteral('a\\b', false), 'mysql-no-backslash-escapes')).toBe('a\\\\b')
  })
})

describe('pgIdentifier and mysqlIdentifier', () => {
  it('quote, and double the quote character', () => {
    expect(pgIdentifier('app')).toBe('"app"')
    expect(pgIdentifier('a"b')).toBe('"a""b"')
    expect(pgIdentifier('"')).toBe('""""')
    expect(pgIdentifier('a`b')).toBe('"a`b"')
    expect(mysqlIdentifier('app')).toBe('`app`')
    expect(mysqlIdentifier('a`b')).toBe('`a``b`')
    expect(mysqlIdentifier('`')).toBe('````')
    expect(mysqlIdentifier('a"b')).toBe('`a"b`')
  })

  it.each(HOSTILE_TEXTS.map((text) => [JSON.stringify(text), text] as const))(
    'decode to the same name, whatever it holds: %s',
    (_label, text) => {
      expect(decodeSqlIdentifier(pgIdentifier(text))).toBe(text)
      expect(decodeSqlIdentifier(mysqlIdentifier(text))).toBe(text)
      expect(splitSql(`GRANT ${pgIdentifier(text)};`, 'postgres')).toHaveLength(1)
      expect(splitSql(`GRANT ${mysqlIdentifier(text)};`, 'mysql')).toHaveLength(1)
    }
  )
})

describe('cypherString and cypherIdentifier', () => {
  it('escape the backslash and the quote of a literal', () => {
    expect(cypherString('app')).toBe("'app'")
    expect(cypherString("it's")).toBe("'it\\'s'")
    expect(cypherString("a\\b'c\\'")).toBe("'a\\\\b\\'c\\\\\\''")
    expect(cypherString('a`"b')).toBe("'a`\"b'")
  })

  it('double the backtick of a name, and write each backslash as its unicode escape', () => {
    expect(cypherIdentifier('app')).toBe('`app`')
    expect(cypherIdentifier('a`b`')).toBe('`a``b```')
    expect(cypherIdentifier('a\\b\\')).toBe('`a\\u005Cb\\u005C`')
    expect(cypherIdentifier('a"\'b')).toBe('`a"\'b`')
  })
})

describe('dsnValue', () => {
  it('leaves a plain value bare', () => {
    expect(dsnValue('db1.example-test_2')).toBe('db1.example-test_2')
    expect(dsnValue('abcXYZ019')).toBe('abcXYZ019')
  })

  it('single-quotes an empty value and one with any other character, escaping backslash and quote', () => {
    expect(dsnValue('')).toBe("''")
    expect(dsnValue('a b')).toBe("'a b'")
    expect(dsnValue("it's")).toBe("'it\\'s'")
    expect(dsnValue('a\\b')).toBe("'a\\\\b'")
    expect(dsnValue('::1')).toBe("'::1'")
    expect(dsnValue('*')).toBe("'*'")
  })

  it.each(HOSTILE_TEXTS.map((text) => [JSON.stringify(text), text] as const))(
    'reads back as the same value: %s',
    (_label, text) => {
      const written = dsnValue(text)
      const value = written.startsWith("'") ? written.slice(1, -1).replace(/\\(.)/gs, '$1') : written

      expect(value).toBe(text)
      expect(written.startsWith("'") ? written.length : 0).not.toBe(1)
    }
  )
})

describe('envAssignment', () => {
  it('writes NAME=value with the value single-quoted', () => {
    expect(envAssignment('PGHOST', 'db1.example.test')).toBe("PGHOST='db1.example.test'")
    expect(envAssignment('X', '')).toBe("X=''")
    expect(envAssignment('X', '$HOME `id` "q" \\ a b')).toBe('X=\'$HOME `id` "q" \\ a b\'')
  })

  it('says so, in a comment, when the value has a quote or a line break, and writes no value', () => {
    for (const value of ["it's", 'a\nb', 'a\rb', "'", '\n', '\r']) {
      const line = envAssignment('SECRET_NAME', value)

      expect(line).toBe('# SECRET_NAME is not written: its value holds a quote or a line break that an env file cannot carry')
      expect(line).not.toContain(value.trim() === '' ? '\u0000' : value)
    }
  })

  it.each(HOSTILE_TEXTS.map((text) => [JSON.stringify(text), text] as const))(
    'sets exactly the value, or nothing at all: %s',
    (_label, text) => {
      const variables = envVariables(envAssignment('PROBE', text), ['PROBE'])
      const writable = !text.includes("'") && !text.includes('\n') && !text.includes('\r')

      expect(variables).toEqual(writable ? { PROBE: text } : {})
    }
  )
})

describe('redisToken', () => {
  it('leaves a plain word bare, with every character of the plain set', () => {
    expect(redisToken(`${LETTERS_AND_DIGITS}_-.:/@~+&*%<>=!^,#`)).toBe(`${LETTERS_AND_DIGITS}_-.:/@~+&*%<>=!^,#`)
    expect(redisToken('+@all')).toBe('+@all')
    expect(redisToken('~app:*')).toBe('~app:*')
    expect(redisToken('>s3cret')).toBe('>s3cret')
  })

  it('double-quotes an empty word and any word with another character', () => {
    expect(redisToken('')).toBe('""')
    expect(redisToken('a b')).toBe('"a b"')
    expect(redisToken("it's")).toBe('"it\'s"')
    expect(redisToken('say "hi"')).toBe('"say \\"hi\\""')
    expect(redisToken('a\\b')).toBe('"a\\\\b"')
    expect(redisToken('$x')).toBe('"$x"')
    expect(redisToken('caffè')).toBe('"caffè"')
  })

  it('writes the control characters as \\xHH, the edges of the range included', () => {
    expect(redisToken('\u0000')).toBe('"\\x00"')
    expect(redisToken('\u001f')).toBe('"\\x1f"')
    expect(redisToken('\u007f')).toBe('"\\x7f"')
    expect(redisToken('a\nb\tc')).toBe('"a\\x0ab\\x09c"')
  })

  it('leaves the characters next to the control range as they are', () => {
    expect(redisToken(' ')).toBe('" "')
    expect(redisToken('~')).toBe('~')
    expect(redisToken('\u0080')).toBe('"\u0080"')
  })

  it.each(HOSTILE_TEXTS.map((text) => [JSON.stringify(text), text] as const))(
    'is split by redis-cli into the same single word: %s',
    (_label, text) => {
      expect(splitRedisArguments(`ACL SETUSER ${redisToken(text)} on`)).toEqual(['ACL', 'SETUSER', text, 'on'])
    }
  )
})

describe('redisGlobLiteral', () => {
  it('escapes the glob characters with a backslash and nothing else', () => {
    expect(redisGlobLiteral('app')).toBe('app')
    expect(redisGlobLiteral('a*b')).toBe('a\\*b')
    expect(redisGlobLiteral('a?b')).toBe('a\\?b')
    expect(redisGlobLiteral('a[b]c')).toBe('a\\[b\\]c')
    expect(redisGlobLiteral('a\\b')).toBe('a\\\\b')
    expect(redisGlobLiteral('a:b-c^d')).toBe('a:b-c^d')
    expect(redisGlobLiteral('')).toBe('')
  })
})

describe('bareHost', () => {
  it('takes the brackets off an IPv6 address and leaves any other host alone', () => {
    expect(bareHost('[::1]')).toBe('::1')
    expect(bareHost('[2001:db8::1]')).toBe('2001:db8::1')
    expect(bareHost('db1.example.test')).toBe('db1.example.test')
    expect(bareHost('10.0.0.1')).toBe('10.0.0.1')
  })
})

describe('joinLines', () => {
  it('joins the lines with line feeds and leaves out the null ones', () => {
    expect(joinLines(['a', null, 'b', '', null, 'c'])).toBe('a\nb\n\nc')
    expect(joinLines([])).toBe('')
    expect(joinLines([null])).toBe('')
    expect(joinLines(['only'])).toBe('only')
  })
})

describe('jsObject', () => {
  it('writes one property per line, indented, without a trailing comma', () => {
    expect(jsObject(['a: 1', 'b: "two"'])).toBe('{\n  a: 1,\n  b: "two"\n}')
    expect(jsObject(['a: 1'])).toBe('{\n  a: 1\n}')
  })

  it('writes an object with no property as {}', () => {
    expect(jsObject([])).toBe('{}')
  })
})

describe('the helpers that read a quoted value back', () => {
  it('splitRedisArguments reads the quotes of redis-cli', () => {
    expect(splitRedisArguments('a  b\tc')).toEqual(['a', 'b', 'c'])
    expect(splitRedisArguments('"a b" \'c d\' e')).toEqual(['a b', 'c d', 'e'])
    expect(splitRedisArguments('"a\\x41\\n\\r\\t\\b\\a\\q\\"\\\\"')).toEqual(['aA\n\r\t\b\u0007q"\\'])
    expect(splitRedisArguments("'it\\'s'")).toEqual(["it's"])
    expect(splitRedisArguments('')).toEqual([])
    expect(splitRedisArguments('  ')).toEqual([])
    expect(splitRedisArguments('a"b c"')).toEqual(['ab c'])
    expect(splitRedisArguments('"caffè"')).toEqual(['caffè'])
  })

  it('splitRedisArguments refuses what redis-cli refuses', () => {
    expect(splitRedisArguments('"unterminated')).toBeNull()
    expect(splitRedisArguments("'unterminated")).toBeNull()
    expect(splitRedisArguments('"a"b')).toBeNull()
    expect(splitRedisArguments("'a'b")).toBeNull()
    expect(splitRedisArguments('"a\\')).toBeNull()
  })

  it('splitSql keeps a ; inside a string, an identifier or a comment from ending a statement', () => {
    expect(splitSql('SELECT \'a;b\'; SELECT "c;d"; SELECT `e;f`; -- g;h\nSELECT 1 /* i;j */; SELECT 2', 'mysql')).toEqual([
      "SELECT 'a;b'",
      'SELECT "c;d"',
      'SELECT `e;f`',
      'SELECT 1',
      'SELECT 2'
    ])
    expect(splitSql("SELECT E'a\\';b'; SELECT 'c\\'; SELECT 3", 'postgres')).toEqual([
      "SELECT E'a\\';b'",
      "SELECT 'c\\'",
      'SELECT 3'
    ])
    expect(splitSql("SELECT 'a\\';b'; SELECT 3", 'mysql')).toEqual(["SELECT 'a\\';b'", 'SELECT 3'])
    expect(splitSql('', 'postgres')).toEqual([])
    expect(splitSql(';;', 'postgres')).toEqual([])
    expect(splitSql("SELECT 'it''s;'", 'postgres')).toEqual(["SELECT 'it''s;'"])
  })

  it("splitSql tells E'…' from a name that ends in e, and refuses what does not end", () => {
    expect(splitSql("SELECT name'a\\'; SELECT 2", 'postgres')).toEqual(["SELECT name'a\\'", 'SELECT 2'])
    expect(() => splitSql("SELECT 'open", 'postgres')).toThrow('unterminated quote')
    expect(() => splitSql('SELECT 1 /* open', 'postgres')).toThrow('unterminated comment')
  })

  it('decodeSqlLiteral and decodeSqlIdentifier refuse what is not exactly one', () => {
    expect(() => decodeSqlLiteral('abc', 'postgres')).toThrow('not a string literal')
    expect(() => decodeSqlLiteral("'", 'postgres')).toThrow('not a string literal')
    expect(() => decodeSqlLiteral("'a'b'", 'postgres')).toThrow('a lone quote inside a literal')
    expect(() => decodeSqlIdentifier('abc')).toThrow('not an identifier')
    expect(() => decodeSqlIdentifier('"')).toThrow('not an identifier')
    expect(() => decodeSqlIdentifier('"a"b"')).toThrow('a lone quote inside an identifier')
    expect(decodeSqlIdentifier('"a""b"')).toBe('a"b')
  })

  it('HOSTILE_WITHOUT_WHITESPACE is the hostile list without whitespace', () => {
    expect(HOSTILE_WITHOUT_WHITESPACE.length).toBeGreaterThan(10)
    expect(HOSTILE_WITHOUT_WHITESPACE.every((text) => !hasWhitespace(text))).toBe(true)
    expect(HOSTILE_WITHOUT_WHITESPACE).toContain("'")
    expect(HOSTILE_WITHOUT_WHITESPACE).not.toContain('a b')
  })
})
