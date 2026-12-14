import { createHash } from 'node:crypto'

import { describe, expect, it } from 'vitest'

import { createKeyspace } from '../src/session/keyspace.mts'
import {
  indexSession,
  readAccessSession,
  readSessionHash,
  retireAccessSession,
  unindexSession
} from '../src/session/sessionData.mts'
import { FakeRedis } from './support/fakeRedis.mts'

const keys = createKeyspace('qpanel_dev:')
const sha = (value: string): string => createHash('sha256').update(value).digest('hex')

describe('readSessionHash', () => {
  it('reads the hash at the digest of the prefixed token', async () => {
    const fake = new FakeRedis()
    const key = keys.session('access:t')

    fake.seedHash(key, { adminId: '1', email: 'a@x.it' })

    const hash = await readSessionHash(fake, keys, 'access:t')

    expect(fake.calls).toEqual([['hGetAll', key]])
    expect(hash).toEqual({ adminId: '1', email: 'a@x.it' })
    expect(Object.getPrototypeOf(hash)).toBe(Object.prototype)
  })

  it('answers an ordinary empty object for a miss, and for a nullish reply', async () => {
    const fake = new FakeRedis()

    expect(await readSessionHash(fake, keys, 'access:none')).toEqual({})
    expect(await readSessionHash({ hGetAll: () => Promise.resolve(null as never) }, keys, 'access:none')).toEqual({})
  })
})

describe('readAccessSession', () => {
  it('answers the hash when it carries an adminId', async () => {
    const fake = new FakeRedis()

    fake.seedHash(keys.session('access:t'), { adminId: '1', email: 'a@x.it' })

    expect(await readAccessSession(fake, keys, 'access:t')).toEqual({ adminId: '1', email: 'a@x.it' })
  })

  it('answers undefined for a miss, for a hash with no adminId and for an empty one', async () => {
    const fake = new FakeRedis()

    fake.seedHash(keys.session('access:noadmin'), { email: 'a@x.it' })
    fake.seedHash(keys.session('access:empty'), { adminId: '' })

    expect(await readAccessSession(fake, keys, 'access:none')).toBeUndefined()
    expect(await readAccessSession(fake, keys, 'access:noadmin')).toBeUndefined()
    expect(await readAccessSession(fake, keys, 'access:empty')).toBeUndefined()
  })
})

describe('readAccessSession, for a token that is not an access token', () => {
  // A refresh hash holds an `adminId` too: read under the access rules, a refresh token sent as a bearer would be a session.
  it.each(['refresh:t', 'REFRESH:t', 'Access:t', 'xaccess:t', ' access:t', '', 'access', 'bearer access:t'])(
    'answers undefined for %j and reads nothing for it',
    async (token) => {
      const fake = new FakeRedis()

      fake.seedHash(keys.session(token), { adminId: '1', familyId: 'fam', accessKey: 'k' })

      expect(await readAccessSession(fake, keys, token)).toBeUndefined()
      expect(fake.calls).toEqual([])
    }
  )

  it('still reads the token that starts with the access prefix, and only the prefix decides', async () => {
    const fake = new FakeRedis()

    fake.seedHash(keys.session('access:'), { adminId: '2' })

    expect(await readAccessSession(fake, keys, 'access:')).toEqual({ adminId: '2' })
  })
})

describe('retireAccessSession', () => {
  it('deletes the access key a refresh hash names, and only that', async () => {
    const fake = new FakeRedis()

    fake.seedHash('refresh-key', { accessKey: 'access-key' })
    fake.seedHash('access-key', { adminId: '1' })
    await retireAccessSession(fake, 'refresh-key')

    expect(fake.calls).toEqual([
      ['hGet', 'refresh-key', 'accessKey'],
      ['del', 'access-key']
    ])
    expect(fake.hash('access-key')).toBeUndefined()
    expect(fake.hash('refresh-key')).toEqual({ accessKey: 'access-key' })
  })

  it('deletes nothing when the refresh hash is gone', async () => {
    const fake = new FakeRedis()

    await retireAccessSession(fake, 'gone')

    expect(fake.calls).toEqual([['hGet', 'gone', 'accessKey']])
  })

  it('deletes nothing when the field is empty', async () => {
    const fake = new FakeRedis()

    fake.seedHash('refresh-key', { accessKey: '' })
    await retireAccessSession(fake, 'refresh-key')

    expect(fake.commands).toEqual(['hGet'])
  })
})

describe('indexSession', () => {
  const lineage = { adminId: '7', originalLogin: '1700000000000', sessionCapDays: '1' }

  it('files the session under its account, reissues the index TTL and caps the field', async () => {
    const fake = new FakeRedis()
    const index = keys.sessionIndex('7')
    const field = sha('refresh:r')

    await indexSession(fake, keys, 'refresh:r', lineage, 1_700_000_000_000)

    expect(fake.calls).toEqual([
      ['hSet', index, { [field]: '1700000000000' }],
      ['expire', index, 2_592_000],
      ['hExpire', index, field, 86_400]
    ])
    expect(fake.ttlOf(index)).toBe(2_592_000)
    expect(fake.fieldTtlOf(index, field)).toBe(86_400)
  })

  it('gives the field the remainder of the cap, not the whole cap, on a later write', async () => {
    const fake = new FakeRedis()
    const field = sha('refresh:r')

    await indexSession(fake, keys, 'refresh:r', { ...lineage, sessionCapDays: '30' }, 1_700_000_000_000 + 3_600_000)

    expect(fake.fieldTtlOf(keys.sessionIndex('7'), field)).toBe(30 * 86_400 - 3600)
  })

  it('keeps the index alive for the longer cap whatever the cap of this session', async () => {
    const fake = new FakeRedis()

    await indexSession(fake, keys, 'refresh:a', { ...lineage, sessionCapDays: '30' }, 1_700_000_000_000)
    await indexSession(fake, keys, 'refresh:b', { ...lineage, sessionCapDays: '1' }, 1_700_000_000_000)

    expect(fake.ttlOf(keys.sessionIndex('7'))).toBe(2_592_000)
    expect(Object.keys(fake.hash(keys.sessionIndex('7')) ?? {})).toHaveLength(2)
  })

  it('lets a session leave the index by itself when its cap passes', async () => {
    const fake = new FakeRedis()
    const index = keys.sessionIndex('7')

    await indexSession(fake, keys, 'refresh:a', lineage, 1_700_000_000_000)
    fake.now = 1_700_000_000_000
    fake.advance(86_401_000)

    expect(fake.hash(index)).toBeUndefined()
  })
})

describe('unindexSession', () => {
  it('removes the digest of the prefixed token from the account index', async () => {
    const fake = new FakeRedis()
    const index = keys.sessionIndex('7')

    fake.seedHash(index, { [sha('refresh:r')]: '1', [sha('refresh:other')]: '2' })
    await unindexSession(fake, keys, 'refresh:r', '7')

    expect(fake.calls).toEqual([['hDel', index, sha('refresh:r')]])
    expect(fake.hash(index)).toEqual({ [sha('refresh:other')]: '2' })
  })
})
