import { createHash } from 'node:crypto'

import { describe, expect, it } from 'vitest'

import { createKeyspace } from '../src/session/keyspace.mts'
import { logoutSession, REVOKE_INDEX_REREAD_ATTEMPTS, revokeAllSessions, revokeSessionFamily } from '../src/session/revoke.mts'
import { FakeRedis } from './support/fakeRedis.mts'

const keys = createKeyspace('qpanel_dev:')
const sha = (value: string): string => createHash('sha256').update(value).digest('hex')

describe('revokeSessionFamily', () => {
  it('deletes every member one by one, then the family key last, and counts the members', async () => {
    const fake = new FakeRedis()
    const family = keys.family('fam')

    fake.seedHash('a', { x: '1' })
    fake.seedHash('b', { x: '1' })
    await fake.sAdd(family, ['a', 'b', 'c'])
    fake.calls = []

    const count = await revokeSessionFamily(fake, keys, 'fam')

    expect(count).toBe(3)
    expect(fake.calls).toEqual([
      ['sMembers', family],
      ['del', 'a'],
      ['del', 'b'],
      ['del', 'c'],
      ['del', family]
    ])
    expect(fake.keys()).toEqual([])
  })

  it('answers zero for a family that is gone and still removes its key', async () => {
    const fake = new FakeRedis()

    expect(await revokeSessionFamily(fake, keys, 'fam')).toBe(0)
    expect(fake.calls).toEqual([
      ['sMembers', keys.family('fam')],
      ['del', keys.family('fam')]
    ])
  })
})

describe('revokeAllSessions', () => {
  const index = keys.sessionIndex('7')

  /** One live refresh session of account 7, with its access half, filed in the index. */
  function seedSession(fake: FakeRedis, name: string): { field: string; refreshKey: string; accessKey: string } {
    const refreshKey = keys.session(`refresh:${name}`)
    const accessKey = keys.session(`access:${name}`)
    const field = sha(`refresh:${name}`)

    fake.seedHash(refreshKey, { adminId: '7', accessKey })
    fake.seedHash(accessKey, { adminId: '7' })
    fake.addField(index, field, '1')

    return { field, refreshKey, accessKey }
  }

  it('does nothing for an account with no sessions', async () => {
    const fake = new FakeRedis()

    expect(await revokeAllSessions(fake, keys, '7')).toBe(0)
    expect(fake.calls).toEqual([['hKeys', index]])
  })

  it('retires the access half, then the refresh session, then the index last', async () => {
    const fake = new FakeRedis()
    const a = seedSession(fake, 'a')
    const b = seedSession(fake, 'b')

    const count = await revokeAllSessions(fake, keys, '7')

    expect(count).toBe(2)
    expect(fake.calls).toEqual([
      ['hKeys', index],
      ['hGet', a.refreshKey, 'accessKey'],
      ['hGet', b.refreshKey, 'accessKey'],
      ['del', a.accessKey],
      ['del', b.accessKey],
      ['del', a.refreshKey],
      ['del', b.refreshKey],
      ['hKeys', index],
      ['del', index]
    ])
    expect(fake.keys()).toEqual([])
  })

  it('still revokes a session whose refresh hash expired and so names no access half', async () => {
    const fake = new FakeRedis()
    const field = sha('refresh:gone')

    fake.addField(index, field, '1')

    expect(await revokeAllSessions(fake, keys, '7')).toBe(1)
    expect(fake.commands).toEqual(['hKeys', 'hGet', 'del', 'hKeys', 'del'])
    expect(fake.hash(index)).toBeUndefined()
  })

  it('goes round again for a login that landed during the revocation, and keeps the index until nothing new is left', async () => {
    const fake = new FakeRedis()
    const a = seedSession(fake, 'a')

    let late: ReturnType<typeof seedSession> | undefined

    fake.beforeCall('hKeys', 2, () => {
      late = seedSession(fake, 'late')
    })
    fake.calls = []

    const count = await revokeAllSessions(fake, keys, '7')

    expect(count).toBe(2)
    expect(late).toBeDefined()
    expect(fake.calls).toEqual([
      ['hKeys', index],
      ['hGet', a.refreshKey, 'accessKey'],
      ['del', a.accessKey],
      ['del', a.refreshKey],
      ['hKeys', index],
      ['hDel', index, a.field],
      ['hGet', late?.refreshKey, 'accessKey'],
      ['del', late?.accessKey],
      ['del', late?.refreshKey],
      ['hKeys', index],
      ['del', index]
    ])
    expect(fake.keys()).toEqual([])
  })

  it('gives up after a bounded number of rounds and leaves the index naming what it did not revoke', async () => {
    const fake = new FakeRedis()

    seedSession(fake, 'first')

    const late: string[] = []

    for (const nth of [2, 3, 4]) {
      fake.beforeCall('hKeys', nth, () => {
        late.push(seedSession(fake, `late${String(nth)}`).field)
      })
    }

    const count = await revokeAllSessions(fake, keys, '7')

    expect(REVOKE_INDEX_REREAD_ATTEMPTS).toBe(3)
    expect(count).toBe(3)
    expect(fake.commands.filter((command) => command === 'hKeys')).toHaveLength(4)
    expect(Object.keys(fake.hash(index) ?? {})).toEqual([late[2]])
  })
})

describe('logoutSession', () => {
  const refreshToken = 'refresh:r'
  const accessToken = 'access:a'
  const refreshKey = keys.session(refreshToken)
  const accessKey = keys.session(accessToken)
  const index = keys.sessionIndex('7')

  function seed(fake: FakeRedis): void {
    fake.seedHash(refreshKey, { adminId: '7', accessKey })
    fake.seedHash(accessKey, { adminId: '7' })
    fake.seedHash(index, { [sha(refreshToken)]: '1', [sha('refresh:other')]: '2' })
  }

  it('ends both halves and the index field, in that order, and answers true', async () => {
    const fake = new FakeRedis()

    seed(fake)

    expect(await logoutSession(fake, keys, { prefixedRefreshToken: refreshToken, prefixedAccessToken: accessToken })).toBe(true)
    expect(fake.calls).toEqual([
      ['hGet', refreshKey, 'adminId'],
      ['hGet', refreshKey, 'accessKey'],
      ['del', accessKey],
      ['del', accessKey],
      ['del', refreshKey],
      ['hDel', index, sha(refreshToken)]
    ])
    expect(fake.hash(refreshKey)).toBeUndefined()
    expect(fake.hash(index)).toEqual({ [sha('refresh:other')]: '2' })
  })

  it('works without an access token to hand', async () => {
    const fake = new FakeRedis()

    seed(fake)

    expect(await logoutSession(fake, keys, { prefixedRefreshToken: refreshToken })).toBe(true)
    expect(fake.commands).toEqual(['hGet', 'hGet', 'del', 'del', 'hDel'])
    expect(fake.hash(accessKey)).toBeUndefined()
  })

  it('answers false for a session that is already gone, and still drops the presented access token', async () => {
    const fake = new FakeRedis()

    fake.seedHash(accessKey, { adminId: '7' })

    expect(await logoutSession(fake, keys, { prefixedRefreshToken: refreshToken, prefixedAccessToken: accessToken })).toBe(false)
    expect(fake.calls).toEqual([
      ['hGet', refreshKey, 'adminId'],
      ['hGet', refreshKey, 'accessKey'],
      ['del', accessKey],
      ['del', refreshKey]
    ])
    expect(fake.hash(accessKey)).toBeUndefined()
  })
})
