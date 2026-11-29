import { describe, expect, it } from 'vitest'

import { MYSQL_GLOBAL_PRIVILEGES, MYSQL_PRIVILEGES } from '../src/catalogues/roles.mts'
import { buildConnectionOutputs } from '../src/connection/outputs.mts'
import { type InstanceDescription, MASK } from '../src/connection/types.mts'
import {
  connectionInput,
  decodeSqlIdentifier,
  decodeSqlLiteral,
  envVariables,
  HOSTILE_TEXTS,
  masked,
  outputById,
  type OutputRow,
  rows,
  runSnippet,
  shellCall,
  splitSql
} from './support/connection.mts'

const PASSWORD = 'xS3cret-Pw'

const BASE = connectionInput('mysql', {
  instance: { tls: true },
  nodes: [
    { host: 'db2.example.test', port: 3307, position: 1 },
    { host: 'db1.example.test', port: 3306, position: 0 }
  ],
  user: { hostPattern: '10.0.%', roles: ['SELECT', 'INSERT', 'RELOAD'] },
  password: PASSWORD
})

const GOLDEN: OutputRow[] = [
  ['mysql.uri', 'uri', 'text', 'Connection string', 'mysql://app:xS3cret-Pw@db1.example.test:3306/shop?ssl-mode=REQUIRED', true],
  [
    'mysql.cli',
    'command',
    'shell',
    'mysql',
    "mysql -h 'db1.example.test' -P 3306 -u 'app' --password='xS3cret-Pw' --ssl-mode=REQUIRED -D 'shop'",
    true
  ],
  [
    'mysql.jdbc',
    'uri',
    'text',
    'JDBC URL',
    'jdbc:mysql://db1.example.test:3306/shop?user=app&password=xS3cret-Pw&sslMode=REQUIRED',
    true
  ],
  [
    'mysql.mysql2',
    'snippet',
    'javascript',
    'mysql2',
    [
      "import mysql from 'mysql2/promise'",
      '',
      'const pool = mysql.createPool({',
      '  host: "db1.example.test",',
      '  port: 3306,',
      '  user: "app",',
      '  password: "xS3cret-Pw",',
      '  database: "shop",',
      '  charset: "utf8mb4",',
      '  ssl: {}',
      '})'
    ].join('\n'),
    true
  ],
  [
    'mysql.env',
    'env',
    'dotenv',
    'Environment variables',
    [
      "MYSQL_HOST='db1.example.test'",
      "MYSQL_PORT='3306'",
      "MYSQL_DATABASE='shop'",
      "MYSQL_USER='app'",
      "MYSQL_PASSWORD='xS3cret-Pw'"
    ].join('\n'),
    true
  ],
  [
    'mysql.env-uri',
    'env',
    'dotenv',
    'Environment variable',
    "DATABASE_URL='mysql://app:xS3cret-Pw@db1.example.test:3306/shop?ssl-mode=REQUIRED'",
    true
  ],
  [
    'mysql.create',
    'script',
    'sql',
    'Create script',
    [
      'CREATE DATABASE `shop` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;',
      "CREATE USER 'app'@'10.0.%' IDENTIFIED BY 'xS3cret-Pw';",
      "GRANT SELECT, INSERT ON `shop`.* TO 'app'@'10.0.%';",
      "GRANT RELOAD ON *.* TO 'app'@'10.0.%';"
    ].join('\n'),
    true
  ]
]

function build(overrides: Parameters<typeof connectionInput>[1]): ReturnType<typeof buildConnectionOutputs> {
  return buildConnectionOutputs(connectionInput('mysql', overrides))
}

describe('MySQL outputs', () => {
  it('writes every output of plan section 5, in order, for the node with the lowest position', () => {
    expect(rows(buildConnectionOutputs(BASE))).toEqual(GOLDEN)
  })

  it('writes the same outputs with the mask where the password goes, before the reveal', () => {
    const before = rows(buildConnectionOutputs({ ...BASE, password: null }))

    expect(before).toEqual(GOLDEN.map((row) => masked(row, PASSWORD)))
    expect(before.map((row) => row[4]).join('\n')).not.toContain('S3cret')
    expect(outputById(buildConnectionOutputs({ ...BASE, password: null }), 'mysql.cli').text).toBe(
      `mysql -h 'db1.example.test' -P 3306 -u 'app' --password='${MASK}' --ssl-mode=REQUIRED -D 'shop'`
    )
  })

  it('leaves out every TLS option for an instance without TLS', () => {
    const outputs = build({ instance: { tls: false } })

    expect(outputById(outputs, 'mysql.uri').text).toBe('mysql://app:xS3cret-Pw@db1.example.test:3306/shop')
    expect(outputById(outputs, 'mysql.cli').text).not.toContain('ssl')
    expect(outputById(outputs, 'mysql.jdbc').text).toBe('jdbc:mysql://db1.example.test:3306/shop?user=app&password=xS3cret-Pw')
    expect(outputById(outputs, 'mysql.mysql2').text).not.toContain('ssl')
    expect(outputById(outputs, 'mysql.env-uri').text).toBe("DATABASE_URL='mysql://app:xS3cret-Pw@db1.example.test:3306/shop'")
  })

  it('has no database for a management account, and says so in every output', () => {
    const outputs = build({ database: null, instance: { tls: true }, user: { username: 'admin2', roles: ['SUPER', 'SELECT'] } })

    expect(outputById(outputs, 'mysql.uri').text).toBe('mysql://admin2:xS3cret-Pw@db1.example.test:3306?ssl-mode=REQUIRED')
    expect(outputById(outputs, 'mysql.cli').text).toBe(
      "mysql -h 'db1.example.test' -P 3306 -u 'admin2' --password='xS3cret-Pw' --ssl-mode=REQUIRED"
    )
    expect(outputById(outputs, 'mysql.jdbc').text).toBe(
      'jdbc:mysql://db1.example.test:3306/?user=admin2&password=xS3cret-Pw&sslMode=REQUIRED'
    )
    expect(outputById(outputs, 'mysql.mysql2').text).toBe(
      [
        "import mysql from 'mysql2/promise'",
        '',
        'const pool = mysql.createPool({',
        '  host: "db1.example.test",',
        '  port: 3306,',
        '  user: "admin2",',
        '  password: "xS3cret-Pw",',
        '  charset: "utf8mb4",',
        '  ssl: {}',
        '})'
      ].join('\n')
    )
    expect(outputById(outputs, 'mysql.env').text).toBe(
      ["MYSQL_HOST='db1.example.test'", "MYSQL_PORT='3306'", "MYSQL_USER='admin2'", "MYSQL_PASSWORD='xS3cret-Pw'"].join('\n')
    )
  })

  it('names an IPv6 node with brackets in a URL and without them where a program takes the host alone', () => {
    const outputs = build({ nodes: [{ host: '[2001:db8::1]', port: 3306, position: 0 }] })

    expect(outputById(outputs, 'mysql.uri').text).toContain('@[2001:db8::1]:3306/shop')
    expect(outputById(outputs, 'mysql.jdbc').text).toContain('jdbc:mysql://[2001:db8::1]:3306/shop?')
    expect(outputById(outputs, 'mysql.cli').text).toContain("mysql -h '2001:db8::1' -P 3306")
    expect(outputById(outputs, 'mysql.env').text).toContain("MYSQL_HOST='2001:db8::1'")
    expect(outputById(outputs, 'mysql.mysql2').text).toContain('host: "2001:db8::1"')
  })
})

describe('MySQL outputs: the create script', () => {
  const script = (overrides: Parameters<typeof connectionInput>[1]): string => outputById(build(overrides), 'mysql.create').text

  it('uses % for the host of an account with no host pattern', () => {
    expect(script({ user: { hostPattern: null, roles: ['SELECT'] } })).toContain(
      "CREATE USER 'app'@'%' IDENTIFIED BY 'xS3cret-Pw';"
    )
    expect(script({ user: { hostPattern: '', roles: ['SELECT'] } })).toContain(
      "CREATE USER 'app'@'%' IDENTIFIED BY 'xS3cret-Pw';"
    )
  })

  it('grants the privileges that apply to one database on it, and the server ones on *.*, each privilege once', () => {
    expect(script({ user: { roles: ['SELECT', 'RELOAD', 'SELECT', 'PROCESS', 'INSERT', 'SHOW DATABASES'] } })).toBe(
      [
        'CREATE DATABASE `shop` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;',
        "CREATE USER 'app'@'%' IDENTIFIED BY 'xS3cret-Pw';",
        "GRANT SELECT, INSERT ON `shop`.* TO 'app'@'%';",
        "GRANT RELOAD, PROCESS, SHOW DATABASES ON *.* TO 'app'@'%';"
      ].join('\n')
    )
  })

  // `ALL PRIVILEGES` is a form of GRANT of its own in MySQL: in a list with anything else it is a syntax error (1064).
  const grants = (overrides: Parameters<typeof connectionInput>[1]): string[] =>
    script(overrides)
      .split('\n')
      .filter((line) => line.startsWith('GRANT '))

  it.each([
    ['alone', ['ALL PRIVILEGES'], ["GRANT ALL PRIVILEGES ON `shop`.* TO 'app'@'%';"]],
    ['after another', ['SELECT', 'ALL PRIVILEGES'], ["GRANT ALL PRIVILEGES ON `shop`.* TO 'app'@'%';"]],
    ['before another', ['ALL PRIVILEGES', 'SELECT', 'USAGE'], ["GRANT ALL PRIVILEGES ON `shop`.* TO 'app'@'%';"]],
    [
      'with GRANT OPTION',
      ['GRANT OPTION', 'ALL PRIVILEGES', 'SELECT'],
      ["GRANT ALL PRIVILEGES ON `shop`.* TO 'app'@'%' WITH GRANT OPTION;"]
    ],
    [
      'with server privileges, which keep their own statement',
      ['RELOAD', 'ALL PRIVILEGES', 'GRANT OPTION', 'PROCESS'],
      ["GRANT ALL PRIVILEGES ON `shop`.* TO 'app'@'%' WITH GRANT OPTION;", "GRANT RELOAD, PROCESS ON *.* TO 'app'@'%';"]
    ]
  ])('writes ALL PRIVILEGES %s as the only privilege of the database', (_label, roles, expected) => {
    expect(grants({ user: { roles } })).toEqual(expected)
  })

  it.each([
    ['alone', ['ALL PRIVILEGES'], "GRANT ALL PRIVILEGES ON *.* TO 'app'@'%';"],
    ['with others', ['SELECT', 'ALL PRIVILEGES', 'RELOAD'], "GRANT ALL PRIVILEGES ON *.* TO 'app'@'%';"],
    ['with GRANT OPTION', ['ALL PRIVILEGES', 'GRANT OPTION'], "GRANT ALL PRIVILEGES ON *.* TO 'app'@'%' WITH GRANT OPTION;"]
  ])('writes ALL PRIVILEGES %s as the only privilege of a management account', (_label, roles, expected) => {
    expect(grants({ database: null, user: { roles } })).toEqual([expected])
  })

  it('lists GRANT OPTION like any privilege when ALL PRIVILEGES is not there', () => {
    expect(grants({ user: { roles: ['SELECT', 'GRANT OPTION'] } })).toEqual([
      "GRANT SELECT, GRANT OPTION ON `shop`.* TO 'app'@'%';"
    ])
    expect(grants({ database: null, user: { roles: ['GRANT OPTION'] } })).toEqual(["GRANT GRANT OPTION ON *.* TO 'app'@'%';"])
  })

  // In a database-level GRANT `_` and `%` are wildcards, inside backticks too.
  it.each([
    ['an underscore', 'client_1', 'client\\_1'],
    ['two underscores', 'a_b_c', 'a\\_b\\_c'],
    ['a percent sign', '100%', '100\\%'],
    ['two percent signs', '%a%', '\\%a\\%'],
    ['a backslash, which escapes them', 'a\\_b', 'a\\\\\\_b'],
    ['two backslashes', 'a\\b\\', 'a\\\\b\\\\'],
    ['a backtick beside an underscore', 'a`_b', 'a``\\_b']
  ])('escapes %s in the database of a GRANT, and nowhere else', (_label, database, granted) => {
    const lines = script({ database, user: { roles: ['SELECT'] } }).split('\n')

    expect(lines[2]).toBe(`GRANT SELECT ON \`${granted}\`.* TO 'app'@'%';`)
    expect(lines[0]).toContain(`CREATE DATABASE \`${database.replaceAll('`', '``')}\` CHARACTER SET`)
    expect(script({ database, user: { roles: ['ALL PRIVILEGES'] } })).toContain(`ON \`${granted}\`.* TO`)
    expect(script({ database, instance: { params: { noBackslashEscapes: true } }, user: { roles: ['SELECT'] } })).toContain(
      `GRANT SELECT ON \`${granted}\`.* TO`
    )
  })

  it('writes the database of a GRANT as it is for a server with partial_revokes on, which reads the name literally', () => {
    const grant = (partialRevokes: unknown): string[] =>
      grants({ database: 'client_%\\1', instance: { params: { partialRevokes } }, user: { roles: ['SELECT'] } })

    expect(grant(true)).toEqual(["GRANT SELECT ON `client_%\\1`.* TO 'app'@'%';"])

    for (const value of ['true', 1, false, null, undefined]) {
      expect(grant(value), String(value)).toEqual(["GRANT SELECT ON `client\\_\\%\\\\1`.* TO 'app'@'%';"])
    }
  })

  it('grants a management account every known privilege on *.*', () => {
    expect(script({ database: null, user: { roles: ['SELECT', 'RELOAD', 'CREATE USER'] } })).toBe(
      ["CREATE USER 'app'@'%' IDENTIFIED BY 'xS3cret-Pw';", "GRANT SELECT, RELOAD, CREATE USER ON *.* TO 'app'@'%';"].join('\n')
    )
  })

  it('writes no GRANT for no privilege', () => {
    expect(script({ user: { roles: [] } })).toBe(
      [
        'CREATE DATABASE `shop` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;',
        "CREATE USER 'app'@'%' IDENTIFIED BY 'xS3cret-Pw';"
      ].join('\n')
    )
    expect(script({ database: null, user: { roles: [] } })).toBe("CREATE USER 'app'@'%' IDENTIFIED BY 'xS3cret-Pw';")
  })

  it('writes only server privileges on *.*, and nothing for the database, when every privilege is a server one', () => {
    expect(script({ user: { roles: ['RELOAD'] } })).not.toContain('`shop`.*')
    expect(script({ user: { roles: ['SELECT'] } })).not.toContain('*.*')
  })

  it('every global privilege is one the catalogue knows, and a database privilege is written on the database', () => {
    for (const privilege of MYSQL_GLOBAL_PRIVILEGES) expect(MYSQL_PRIVILEGES).toContain(privilege)

    for (const privilege of MYSQL_PRIVILEGES) {
      const text = script({ user: { roles: [privilege] } })
      const global = (MYSQL_GLOBAL_PRIVILEGES as readonly string[]).includes(privilege)

      expect(text).toContain(global ? `GRANT ${privilege} ON *.* TO` : `GRANT ${privilege} ON \`shop\`.* TO`)
    }
  })

  it('does not write a privilege the catalogue does not know, and counts them in a comment that quotes none', () => {
    const text = script({ user: { roles: ['SELECT', 'select', "x'; DROP USER root; --", 'ALL', ''] } })

    expect(text).toBe(
      [
        'CREATE DATABASE `shop` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;',
        "CREATE USER 'app'@'%' IDENTIFIED BY 'xS3cret-Pw';",
        "GRANT SELECT ON `shop`.* TO 'app'@'%';",
        '-- not written, not a known MySQL privilege (entries: 3)'
      ].join('\n')
    )
    expect(text).not.toContain('DROP USER')
  })

  it('writes the password with the mask when it is not revealed, and doubles a backslash in a revealed one', () => {
    expect(script({ database: null, password: null })).toBe(`CREATE USER 'app'@'%' IDENTIFIED BY '${MASK}';`)
    expect(script({ database: null, password: 'xa\\b' })).toBe("CREATE USER 'app'@'%' IDENTIFIED BY 'xa\\\\b';")
  })
})

describe('MySQL outputs: the noBackslashEscapes setting', () => {
  const noBackslashEscapes = (value: unknown): Partial<InstanceDescription> => ({
    params: { noBackslashEscapes: value }
  })
  const script = (overrides: Parameters<typeof connectionInput>[1]): string => outputById(build(overrides), 'mysql.create').text
  const hostile = { database: null, user: { username: 'a\\b', hostPattern: 'h\\', roles: [] }, password: 'xa\\b\\' }

  it('stops doubling the backslash in every string literal of the create script when it is true', () => {
    expect(script({ ...hostile, instance: noBackslashEscapes(true) })).toBe("CREATE USER 'a\\b'@'h\\' IDENTIFIED BY 'xa\\b\\';")
    expect(script({ ...hostile, instance: noBackslashEscapes(false) })).toBe(
      "CREATE USER 'a\\\\b'@'h\\\\' IDENTIFIED BY 'xa\\\\b\\\\';"
    )
  })

  it('still doubles the single quote when it is true', () => {
    expect(script({ database: null, user: { username: "it's", roles: [] }, instance: noBackslashEscapes(true) })).toBe(
      "CREATE USER 'it''s'@'%' IDENTIFIED BY 'xS3cret-Pw';"
    )
  })

  it('defaults to false: no param, and a param that is not the boolean true, double the backslash', () => {
    const doubled = "CREATE USER 'a\\\\b'@'h\\\\' IDENTIFIED BY 'xa\\\\b\\\\';"

    expect(script(hostile)).toBe(doubled)
    for (const value of ['true', 'TRUE', 1, 'yes', null, undefined, [], {}, ['true']]) {
      expect(script({ ...hostile, instance: noBackslashEscapes(value) }), JSON.stringify(value)).toBe(doubled)
    }
  })

  it('changes nothing else: every other output is the same with the setting on or off, and the database keeps its backticks', () => {
    const base = { user: { hostPattern: 'h\\', roles: ['SELECT'] }, password: 'xa\\b\\' }
    const off = rows(build({ ...base, instance: noBackslashEscapes(false) }))
    const on = rows(build({ ...base, instance: noBackslashEscapes(true) }))

    expect(on.filter((row) => row[0] !== 'mysql.create')).toEqual(off.filter((row) => row[0] !== 'mysql.create'))
    expect(on.map((row) => row[0])).toEqual(off.map((row) => row[0]))
    expect(on.find((row) => row[0] === 'mysql.create')?.[4]).toBe(
      [
        'CREATE DATABASE `shop` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;',
        "CREATE USER 'app'@'h\\' IDENTIFIED BY 'xa\\b\\';",
        "GRANT SELECT ON `shop`.* TO 'app'@'h\\';"
      ].join('\n')
    )
  })

  it('writes the mask as it is in both modes', () => {
    expect(script({ database: null, password: null, instance: noBackslashEscapes(true) })).toBe(
      `CREATE USER 'app'@'%' IDENTIFIED BY '${MASK}';`
    )
  })
})

describe('MySQL outputs: the character set and the collation', () => {
  const first = (overrides: Parameters<typeof connectionInput>[1]): string =>
    outputById(build(overrides), 'mysql.create').text.split('\n')[0] as string
  const charset = (overrides: Parameters<typeof connectionInput>[1]): string =>
    /charset: "([^"]*)"/.exec(outputById(build(overrides), 'mysql.mysql2').text)?.[1] ?? 'none'

  it('defaults to utf8mb4 and its default collation', () => {
    expect(first({})).toBe('CREATE DATABASE `shop` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;')
    expect(charset({})).toBe('utf8mb4')
  })

  it('takes the character set and the collation from the params', () => {
    expect(first({ instance: { params: { charset: 'latin1', collation: 'latin1_bin' } } })).toBe(
      'CREATE DATABASE `shop` CHARACTER SET latin1 COLLATE latin1_bin;'
    )
    expect(first({ instance: { params: { collation: 'utf8mb4_bin' } } })).toBe(
      'CREATE DATABASE `shop` CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;'
    )
    expect(charset({ instance: { params: { charset: 'latin1' } } })).toBe('latin1')
  })

  it('leaves the collation to the server for another character set, which the utf8mb4 default does not fit', () => {
    expect(first({ instance: { params: { charset: 'latin1' } } })).toBe('CREATE DATABASE `shop` CHARACTER SET latin1;')
  })

  it.each([
    ['a value with a space', 'utf8mb4 x'],
    ['a value with a semicolon', 'utf8mb4; DROP DATABASE x'],
    ['a value with a quote', "utf8'mb4"],
    ['a value with a hyphen', 'utf8-mb4'],
    ['an empty string', ''],
    ['a number', 5],
    ['a non-ASCII name', 'utf8é']
  ])('ignores %s, which would go into the SQL as it is', (_label, value) => {
    const outputs = build({ instance: { params: { charset: value, collation: value } } })

    expect(outputById(outputs, 'mysql.create').text.split('\n')[0]).toBe(
      'CREATE DATABASE `shop` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;'
    )
    expect(outputById(outputs, 'mysql.mysql2').text).toContain('charset: "utf8mb4"')
  })

  it('accepts letters, digits and the underscore, the edges of each class included', () => {
    expect(first({ instance: { params: { charset: 'azAZ09_', collation: 'zaZA90_' } } })).toBe(
      'CREATE DATABASE `shop` CHARACTER SET azAZ09_ COLLATE zaZA90_;'
    )
  })
})

describe.each([
  { mode: 'backslash escapes (the default)', noBackslashEscapes: false, dialect: 'mysql' },
  { mode: 'NO_BACKSLASH_ESCAPES', noBackslashEscapes: true, dialect: 'mysql-no-backslash-escapes' }
] as const)(
  'MySQL outputs: hostile text in the user, the host pattern, the password and the database, $mode',
  ({ noBackslashEscapes, dialect }) => {
    it.each(HOSTILE_TEXTS.map((text) => [JSON.stringify(text), text] as const))(
      'is carried exactly, in every place: %s',
      async (_label, text) => {
        const outputs = buildConnectionOutputs(
          connectionInput('mysql', {
            instance: { tls: false, params: { noBackslashEscapes } },
            database: text,
            user: { username: text, hostPattern: text, roles: ['SELECT', 'RELOAD', text + 'x'] },
            password: text
          })
        )
        const uri = outputById(outputs, 'mysql.uri').text
        const parts = /^mysql:\/\/([^:@/]*):([^@/]*)@db1\.example\.test:3306\/([^?]*)$/.exec(uri)

        // The URI, and the JDBC URL after it: user, password and database decode to the text, and nothing else got in.
        expect(parts?.slice(1).map((part) => decodeURIComponent(part))).toEqual([text, text, text])
        expect(uri).toMatch(/^[A-Za-z0-9\-_.~%:/@]*$/)

        const jdbc = /^jdbc:mysql:\/\/db1\.example\.test:3306\/([^?]*)\?user=([^&]*)&password=([^&]*)$/.exec(
          outputById(outputs, 'mysql.jdbc').text
        )

        expect(jdbc?.slice(1).map((part) => decodeURIComponent(part))).toEqual([text, text, text])

        // The mysql command: the shell hands the program exactly the text.
        expect(shellCall(`${outputById(outputs, 'mysql.cli').text}`, 'mysql').args).toEqual([
          '-h',
          'db1.example.test',
          '-P',
          '3306',
          '-u',
          text,
          `--password=${text}`,
          '-D',
          text
        ])

        // The snippet builds the pool with exactly the text.
        const pools: Record<string, unknown>[] = []

        await runSnippet(outputById(outputs, 'mysql.mysql2').text, {
          mysql: {
            createPool: (options: Record<string, unknown>) => {
              pools.push(options)
            }
          }
        })
        expect(pools).toEqual([
          { host: 'db1.example.test', port: 3306, user: text, password: text, database: text, charset: 'utf8mb4' }
        ])

        // The env blocks: a value an env file can carry is set to exactly the text, and one it cannot is not set.
        const writable = !text.includes("'") && !text.includes('\n') && !text.includes('\r')

        expect(envVariables(outputById(outputs, 'mysql.env').text, ['MYSQL_DATABASE', 'MYSQL_USER', 'MYSQL_PASSWORD'])).toEqual(
          writable ? { MYSQL_DATABASE: text, MYSQL_USER: text, MYSQL_PASSWORD: text } : {}
        )
        expect(envVariables(outputById(outputs, 'mysql.env-uri').text, ['DATABASE_URL'])).toEqual({ DATABASE_URL: uri })

        // The create script is five statements however hostile the text; each decodes to the text, and the unknown privilege is not in it.
        const created = outputById(outputs, 'mysql.create').text
        const statements = splitSql(created, dialect)
        const identifier = '(`(?:[^`]|``)*`)'
        const literal = noBackslashEscapes ? "('(?:[^']|'')*')" : "('(?:[^'\\\\]|''|\\\\[^])*')"
        const createDatabase = new RegExp(
          `^CREATE DATABASE ${identifier} CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci$`
        ).exec(statements[0] ?? '')
        const createUser = new RegExp(`^CREATE USER ${literal}@${literal} IDENTIFIED BY ${literal}$`).exec(statements[1] ?? '')
        const grantDatabase = new RegExp(`^GRANT SELECT ON ${identifier}\\.\\* TO ${literal}@${literal}$`).exec(
          statements[2] ?? ''
        )
        const grantServer = new RegExp(`^GRANT RELOAD ON \\*\\.\\* TO ${literal}@${literal}$`).exec(statements[3] ?? '')

        expect(statements).toHaveLength(4)
        expect(decodeSqlIdentifier(createDatabase?.[1] as string)).toBe(text)
        expect(createUser?.slice(1).map((value) => decodeSqlLiteral(value, dialect))).toEqual([text, text, text])
        // The database of a GRANT is a pattern: its wildcards and backslashes carry a backslash, and nothing else changes.
        expect(decodeSqlIdentifier(grantDatabase?.[1] as string)).toBe(text.replace(/[\\_%]/g, '\\$&'))
        expect(grantDatabase?.slice(2).map((value) => decodeSqlLiteral(value, dialect))).toEqual([text, text])
        expect(grantServer?.slice(1).map((value) => decodeSqlLiteral(value, dialect))).toEqual([text, text])
        expect(created).toContain('-- not written, not a known MySQL privilege (entries: 1)')
        expect(created).not.toContain(text + 'x')
      }
    )
  }
)
