import { describe, expect, expectTypeOf, it } from 'vitest'

import {
  checkRoles,
  isRedisAclRule,
  MONGODB_ADMIN_ROLES,
  MONGODB_DATABASE_ROLES,
  MONGODB_ROLES,
  type MongoRole,
  MYSQL_GLOBAL_PRIVILEGES,
  MYSQL_PRIVILEGES,
  NEO4J_ROLES,
  parseMongoRole,
  POSTGRES_ATTRIBUTES,
  POSTGRES_MEMBERSHIPS,
  POSTGRES_ROLES,
  QDRANT_ROLES,
  REDIS_ACL_EXAMPLES,
  ROLE_CATALOGUES,
  type RoleCheck
} from '../src/catalogues/roles.mts'
import { DB_ENGINES } from '../src/db/schema.mts'

describe('the catalogues', () => {
  it('lists the MongoDB roles of plan section 2, in its order', () => {
    expect(MONGODB_ROLES).toEqual([
      'read',
      'readWrite',
      'dbAdmin',
      'dbOwner',
      'userAdmin',
      'clusterAdmin',
      'clusterManager',
      'clusterMonitor',
      'hostManager',
      'backup',
      'restore',
      'readAnyDatabase',
      'readWriteAnyDatabase',
      'userAdminAnyDatabase',
      'dbAdminAnyDatabase',
      'root'
    ])
  })

  it('splits the MongoDB roles into those granted on any database and those that exist on admin only', () => {
    expect(MONGODB_DATABASE_ROLES).toEqual(['read', 'readWrite', 'dbAdmin', 'dbOwner', 'userAdmin'])
    expect(MONGODB_ADMIN_ROLES).toEqual([
      'clusterAdmin',
      'clusterManager',
      'clusterMonitor',
      'hostManager',
      'backup',
      'restore',
      'readAnyDatabase',
      'readWriteAnyDatabase',
      'userAdminAnyDatabase',
      'dbAdminAnyDatabase',
      'root'
    ])
  })

  it('lists the PostgreSQL attributes of plan section 2 and the predefined roles one can be a member of', () => {
    expect(POSTGRES_ATTRIBUTES).toEqual(['SUPERUSER', 'CREATEDB', 'CREATEROLE', 'REPLICATION', 'BYPASSRLS', 'LOGIN'])
    expect(POSTGRES_MEMBERSHIPS).toEqual([
      'pg_read_all_data',
      'pg_write_all_data',
      'pg_monitor',
      'pg_signal_backend',
      'pg_read_all_settings',
      'pg_read_all_stats',
      'pg_stat_scan_tables',
      'pg_read_server_files',
      'pg_write_server_files',
      'pg_execute_server_program',
      'pg_checkpoint',
      'pg_maintain',
      'pg_use_reserved_connections',
      'pg_create_subscription'
    ])
    expect(POSTGRES_ROLES).toEqual([...POSTGRES_ATTRIBUTES, ...POSTGRES_MEMBERSHIPS])
  })

  it('lists the MySQL privileges of plan section 2 first, then the other static privileges', () => {
    expect(MYSQL_PRIVILEGES.slice(0, 14)).toEqual([
      'ALL PRIVILEGES',
      'GRANT OPTION',
      'SELECT',
      'INSERT',
      'UPDATE',
      'DELETE',
      'CREATE',
      'DROP',
      'ALTER',
      'INDEX',
      'RELOAD',
      'PROCESS',
      'REPLICATION SLAVE',
      'REPLICATION CLIENT'
    ])
    expect(MYSQL_PRIVILEGES.slice(14)).toEqual([
      'ALTER ROUTINE',
      'CREATE ROUTINE',
      'CREATE TEMPORARY TABLES',
      'CREATE VIEW',
      'SHOW VIEW',
      'EXECUTE',
      'EVENT',
      'TRIGGER',
      'REFERENCES',
      'LOCK TABLES',
      'SHOW DATABASES',
      'SHUTDOWN',
      'SUPER',
      'FILE',
      'CREATE USER',
      'CREATE ROLE',
      'DROP ROLE',
      'CREATE TABLESPACE',
      'USAGE'
    ])
    expect(new Set(MYSQL_PRIVILEGES).size).toBe(MYSQL_PRIVILEGES.length)
  })

  it('marks the MySQL privileges that exist only on the server, which GRANT takes on *.* and never on one database', () => {
    expect(MYSQL_GLOBAL_PRIVILEGES).toEqual([
      'RELOAD',
      'PROCESS',
      'REPLICATION SLAVE',
      'REPLICATION CLIENT',
      'SHOW DATABASES',
      'SHUTDOWN',
      'SUPER',
      'FILE',
      'CREATE USER',
      'CREATE ROLE',
      'DROP ROLE',
      'CREATE TABLESPACE'
    ])

    for (const privilege of MYSQL_GLOBAL_PRIVILEGES) expect(MYSQL_PRIVILEGES).toContain(privilege)
  })

  it('gives Redis the example rule of plan section 2, as a suggestion', () => {
    expect(REDIS_ACL_EXAMPLES).toEqual(['on ~app:* +@all -@dangerous'])
  })

  it('has one catalogue per engine', () => {
    expect(Object.keys(ROLE_CATALOGUES).sort()).toEqual([...DB_ENGINES].sort())
    expect(ROLE_CATALOGUES.mongodb).toBe(MONGODB_ROLES)
    expect(ROLE_CATALOGUES.postgres).toBe(POSTGRES_ROLES)
    expect(ROLE_CATALOGUES.mysql).toBe(MYSQL_PRIVILEGES)
    expect(ROLE_CATALOGUES.redis).toBe(REDIS_ACL_EXAMPLES)
    expect(ROLE_CATALOGUES.neo4j).toBe(NEO4J_ROLES)
    expect(ROLE_CATALOGUES.qdrant).toBe(QDRANT_ROLES)
  })

  it('lists the built-in roles of Neo4j and the accesses of a Qdrant key', () => {
    expect(NEO4J_ROLES).toEqual(['reader', 'editor', 'publisher', 'architect', 'admin', 'PUBLIC'])
    expect(QDRANT_ROLES).toEqual(['read_only', 'read_write', 'manage'])
  })
})

describe('parseMongoRole', () => {
  it('reads a role with no database', () => {
    expect(parseMongoRole('readWrite')).toEqual({ role: 'readWrite', db: null })
    expect(parseMongoRole('someCustomRole')).toEqual({ role: 'someCustomRole', db: null })
  })

  it('reads role@db, splitting at the one @', () => {
    expect(parseMongoRole('readWrite@shop_prod')).toEqual({ role: 'readWrite', db: 'shop_prod' })
    expect(parseMongoRole('root@admin')).toEqual({ role: 'root', db: 'admin' })
    expect(parseMongoRole('x@y')).toEqual({ role: 'x', db: 'y' })
    expect(parseMongoRole('read@caffè-ü_1')).toEqual({ role: 'read', db: 'caffè-ü_1' })
  })

  it('is typed', () => {
    expectTypeOf(parseMongoRole).returns.toEqualTypeOf<MongoRole | null>()
  })

  it.each([
    ['an empty entry', ''],
    ['an entry with nothing before the @', '@shop'],
    ['an entry with nothing after the @', 'read@'],
    ['an entry that is only a @', '@'],
    ['a second @', 'read@shop@prod'],
    ['a slash in the database', 'read@a/b'],
    ['a backslash in the database', 'read@a\\b'],
    ['a dot in the database', 'read@a.b'],
    ['a space in the database', 'read@a b'],
    ['a double quote in the database', 'read@a"b'],
    ['a dollar sign in the database', 'read@a$b'],
    ['an asterisk in the database', 'read@a*b'],
    ['a less-than sign in the database', 'read@a<b'],
    ['a greater-than sign in the database', 'read@a>b'],
    ['a colon in the database', 'read@a:b'],
    ['a pipe in the database', 'read@a|b'],
    ['a question mark in the database', 'read@a?b'],
    ['a NUL in the database', 'read@a\0b']
  ])('refuses %s', (_label, entry) => {
    expect(parseMongoRole(entry)).toBeNull()
  })
})

describe('isRedisAclRule', () => {
  it('accepts any single non-blank line', () => {
    expect(isRedisAclRule('on ~app:* +@all -@dangerous')).toBe(true)
    expect(isRedisAclRule('+@read')).toBe(true)
    expect(isRedisAclRule('x')).toBe(true)
    expect(isRedisAclRule('  +@read\t~cache:*  ')).toBe(true)
    expect(isRedisAclRule('not even a real rule')).toBe(true)
  })

  it.each([
    ['empty', ''],
    ['spaces only', '   '],
    ['whitespace only', ' \t '],
    ['a line feed inside', '+@read\n+@write'],
    ['a carriage return inside', '+@read\r+@write'],
    ['a trailing line feed', '+@read\n'],
    ['a line feed only', '\n']
  ])('refuses a rule that is %s', (_label, rule) => {
    expect(isRedisAclRule(rule)).toBe(false)
  })
})

describe('checkRoles', () => {
  it('has the shape the UI reads', () => {
    expectTypeOf(checkRoles('redis', [])).toEqualTypeOf<RoleCheck>()
    expectTypeOf<RoleCheck>().toEqualTypeOf<{ readonly known: string[]; readonly unknown: string[] }>()
  })

  it('returns two empty lists for no roles, for every engine', () => {
    for (const engine of DB_ENGINES) {
      expect(checkRoles(engine, [])).toEqual({ known: [], unknown: [] })
    }
  })

  it('sorts MongoDB entries: the role part against the catalogue, the shape on its own', () => {
    expect(
      checkRoles('mongodb', [
        'readWrite',
        'readWrite@shop',
        'root@admin',
        'dbOwner@a_b-c',
        'myCustomRole',
        'myCustomRole@shop',
        'ReadWrite',
        'read@',
        '@shop',
        'read@a.b',
        'read@a@b',
        ''
      ])
    ).toEqual({
      known: ['readWrite', 'readWrite@shop', 'root@admin', 'dbOwner@a_b-c'],
      unknown: ['myCustomRole', 'myCustomRole@shop', 'ReadWrite', 'read@', '@shop', 'read@a.b', 'read@a@b', '']
    })
  })

  it('knows every role of the MongoDB catalogue, with and without a database', () => {
    expect(checkRoles('mongodb', [...MONGODB_ROLES])).toEqual({ known: [...MONGODB_ROLES], unknown: [] })
    expect(
      checkRoles(
        'mongodb',
        MONGODB_ROLES.map((role) => `${role}@somedb`)
      ).unknown
    ).toEqual([])
  })

  it('sorts PostgreSQL entries: attributes and predefined roles known, anything else free', () => {
    expect(checkRoles('postgres', [...POSTGRES_ROLES]).unknown).toEqual([])
    expect(
      checkRoles('postgres', ['SUPERUSER', 'pg_monitor', 'superuser', 'PG_MONITOR', 'app_owner', 'CONNECTION LIMIT 5', ''])
    ).toEqual({
      known: ['SUPERUSER', 'pg_monitor'],
      unknown: ['superuser', 'PG_MONITOR', 'app_owner', 'CONNECTION LIMIT 5', '']
    })
  })

  it('sorts MySQL entries: privileges known as the catalogue spells them, anything else free', () => {
    expect(checkRoles('mysql', [...MYSQL_PRIVILEGES]).unknown).toEqual([])
    expect(checkRoles('mysql', ['SELECT', 'ALL PRIVILEGES', 'select', 'SELECT, INSERT', 'ALL', 'ALL  PRIVILEGES', ''])).toEqual({
      known: ['SELECT', 'ALL PRIVILEGES'],
      unknown: ['select', 'SELECT, INSERT', 'ALL', 'ALL  PRIVILEGES', '']
    })
  })

  it('sorts Redis entries by shape alone: one non-blank line is known, nothing else is checked', () => {
    expect(
      checkRoles('redis', ['on ~app:* +@all -@dangerous', 'whatever this is', '', '   ', '+@read\n+@write', '+@read\r'])
    ).toEqual({
      known: ['on ~app:* +@all -@dangerous', 'whatever this is'],
      unknown: ['', '   ', '+@read\n+@write', '+@read\r']
    })
  })

  it('sorts Neo4j and Qdrant entries: known as the catalogue spells them, anything else free', () => {
    expect(checkRoles('neo4j', ['reader', 'PUBLIC', 'public', 'Reader', 'custom', 'read_only'])).toEqual({
      known: ['reader', 'PUBLIC'],
      unknown: ['public', 'Reader', 'custom', 'read_only']
    })
    expect(checkRoles('qdrant', ['manage', 'read_only', 'READ_ONLY', 'reader', ''])).toEqual({
      known: ['manage', 'read_only'],
      unknown: ['READ_ONLY', 'reader', '']
    })
  })

  it('keeps the order of the input and every duplicate', () => {
    expect(checkRoles('postgres', ['b_free', 'LOGIN', 'a_free', 'LOGIN', 'b_free', 'CREATEDB'])).toEqual({
      known: ['LOGIN', 'LOGIN', 'CREATEDB'],
      unknown: ['b_free', 'a_free', 'b_free']
    })
  })

  it('does not take an entry of one engine for an entry of another', () => {
    expect(checkRoles('postgres', ['readWrite', 'SELECT']).known).toEqual([])
    expect(checkRoles('mysql', ['readWrite', 'LOGIN']).known).toEqual([])
    expect(checkRoles('mongodb', ['SELECT', 'LOGIN']).known).toEqual([])
  })

  it('does not change the list it is given', () => {
    const roles = ['LOGIN', 'free']

    checkRoles('postgres', roles)
    expect(roles).toEqual(['LOGIN', 'free'])
  })
})
