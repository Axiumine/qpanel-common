import { createHash } from 'node:crypto'

import { describe, expect, it } from 'vitest'

import { RefreshRefusedError } from '../src/session/errors.mts'
import { createKeyspace } from '../src/session/keyspace.mts'
import { createSession, resolveRefreshSession, rotateSession } from '../src/session/lifecycle.mts'
import {
  logoutAccessSession,
  logoutSession,
  REVOKE_INDEX_REREAD_ATTEMPTS,
  revokeAllSessions,
  revokeOtherSessions,
  revokeSessionFamily
} from '../src/session/revoke.mts'
import { fakeEnv, FakeRedis } from './support/fakeRedis.mts'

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

describe('revokeOtherSessions', () => {
  const index = keys.sessionIndex('7')

  /** One live refresh session of account 7 in the login `familyId`, with its access half, filed in the index. */
  function seedSession(
    fake: FakeRedis,
    name: string,
    familyId: string | undefined
  ): { field: string; refreshKey: string; accessKey: string } {
    const refreshKey = keys.session(`refresh:${name}`)
    const accessKey = keys.session(`access:${name}`)
    const field = sha(`refresh:${name}`)

    fake.seedHash(refreshKey, { adminId: '7', accessKey, ...(familyId === undefined ? {} : { familyId }) })
    fake.seedHash(accessKey, { adminId: '7' })
    fake.addField(index, field, '1')

    return { field, refreshKey, accessKey }
  }

  it('does nothing for an account with no sessions', async () => {
    const fake = new FakeRedis()

    expect(await revokeOtherSessions(fake, keys, '7', 'fam-a')).toBe(0)
    expect(fake.calls).toEqual([['hKeys', index]])
  })

  it('spares the kept family untouched, ends every other login, and keeps the index with only the live field', async () => {
    const fake = new FakeRedis()
    const a = seedSession(fake, 'a', 'fam-a')
    const b = seedSession(fake, 'b', 'fam-b')

    expect(await revokeOtherSessions(fake, keys, '7', 'fam-a')).toBe(1)
    expect(fake.calls).toEqual([
      ['hKeys', index],
      ['hGet', a.refreshKey, 'familyId'],
      ['hGet', b.refreshKey, 'familyId'],
      ['hGet', b.refreshKey, 'accessKey'],
      ['del', b.accessKey],
      ['del', b.refreshKey],
      ['hKeys', index],
      ['hDel', index, b.field]
    ])
    expect(fake.hash(a.refreshKey)).toBeDefined()
    expect(fake.hash(a.accessKey)).toBeDefined()
    expect(fake.hash(b.refreshKey)).toBeUndefined()
    expect(fake.hash(b.accessKey)).toBeUndefined()
    expect(Object.keys(fake.hash(index) ?? {})).toEqual([a.field])
  })

  it('revokes a field whose refresh hash is gone or names no family, and still spares the kept one', async () => {
    const fake = new FakeRedis()
    const a = seedSession(fake, 'a', 'fam-a')
    const noFamily = seedSession(fake, 'legacy', undefined)
    const gone = sha('refresh:gone')

    fake.addField(index, gone, '1')

    expect(await revokeOtherSessions(fake, keys, '7', 'fam-a')).toBe(2)
    expect(fake.hash(noFamily.refreshKey)).toBeUndefined()
    expect(fake.hash(noFamily.accessKey)).toBeUndefined()
    expect(fake.hash(a.refreshKey)).toBeDefined()
    expect(Object.keys(fake.hash(index) ?? {})).toEqual([a.field])
  })

  it('revokes everything, and removes the index key last, when no session is in the family to keep', async () => {
    const fake = new FakeRedis()
    const a = seedSession(fake, 'a', 'fam-a')
    const b = seedSession(fake, 'b', 'fam-b')

    expect(await revokeOtherSessions(fake, keys, '7', 'fam-other')).toBe(2)
    expect(fake.calls).toEqual([
      ['hKeys', index],
      ['hGet', a.refreshKey, 'familyId'],
      ['hGet', b.refreshKey, 'familyId'],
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

  it('keeps the index when the kept family is all that is left, and does not go round again for it', async () => {
    const fake = new FakeRedis()
    const a = seedSession(fake, 'a', 'fam-a')

    expect(await revokeOtherSessions(fake, keys, '7', 'fam-a')).toBe(0)
    expect(fake.calls).toEqual([
      ['hKeys', index],
      ['hGet', a.refreshKey, 'familyId'],
      ['hKeys', index]
    ])
    expect(Object.keys(fake.hash(index) ?? {})).toEqual([a.field])
  })

  it('goes round again for a login that landed during the revocation, and still keeps the index and the kept family', async () => {
    const fake = new FakeRedis()
    const a = seedSession(fake, 'a', 'fam-a')
    const b = seedSession(fake, 'b', 'fam-b')

    let late: ReturnType<typeof seedSession> | undefined

    fake.beforeCall('hKeys', 2, () => {
      late = seedSession(fake, 'late', 'fam-late')
    })

    expect(await revokeOtherSessions(fake, keys, '7', 'fam-a')).toBe(2)
    expect(late).toBeDefined()
    expect(fake.calls).toEqual([
      ['hKeys', index],
      ['hGet', a.refreshKey, 'familyId'],
      ['hGet', b.refreshKey, 'familyId'],
      ['hGet', b.refreshKey, 'accessKey'],
      ['del', b.accessKey],
      ['del', b.refreshKey],
      ['hKeys', index],
      ['hDel', index, b.field],
      ['hGet', late?.refreshKey, 'familyId'],
      ['hGet', late?.refreshKey, 'accessKey'],
      ['del', late?.accessKey],
      ['del', late?.refreshKey],
      ['hKeys', index],
      ['hDel', index, late?.field]
    ])
    expect(Object.keys(fake.hash(index) ?? {})).toEqual([a.field])
  })

  it('recognises the successor a kept session files under its family while the revocation runs, and spares it too', async () => {
    const fake = new FakeRedis()

    seedSession(fake, 'a', 'fam-a')
    seedSession(fake, 'b', 'fam-b')

    let successor: ReturnType<typeof seedSession> | undefined

    fake.beforeCall('hKeys', 2, () => {
      successor = seedSession(fake, 'a2', 'fam-a')
    })

    expect(await revokeOtherSessions(fake, keys, '7', 'fam-a')).toBe(1)
    expect(fake.hash(successor?.refreshKey ?? '')).toBeDefined()
    expect(fake.hash(successor?.accessKey ?? '')).toBeDefined()
    expect(fake.hash(index)).toHaveProperty(successor?.field ?? '')
    expect(fake.calls.filter(([command, key]) => command === 'del' && key === successor?.refreshKey)).toEqual([])
    expect(fake.calls.filter(([command]) => command === 'hKeys')).toHaveLength(3)
  })

  it('gives up after a bounded number of rounds and leaves the index naming what it did not revoke', async () => {
    const fake = new FakeRedis()

    seedSession(fake, 'kept', 'fam-a')
    seedSession(fake, 'first', 'fam-1')

    const late: string[] = []

    for (const nth of [2, 3, 4]) {
      fake.beforeCall('hKeys', nth, () => {
        late.push(seedSession(fake, `late${String(nth)}`, `fam-late${String(nth)}`).field)
      })
    }

    expect(await revokeOtherSessions(fake, keys, '7', 'fam-a')).toBe(3)
    expect(fake.calls.filter(([command]) => command === 'hKeys')).toHaveLength(4)
    expect(Object.keys(fake.hash(index) ?? {})).toContain(late[2])
    expect(Object.keys(fake.hash(index) ?? {})).toHaveLength(2)
  })

  it('is what revokeAllSessions does when nothing is kept: no family is ever read', async () => {
    const fake = new FakeRedis()

    seedSession(fake, 'a', 'fam-a')
    seedSession(fake, 'b', 'fam-b')

    expect(await revokeAllSessions(fake, keys, '7')).toBe(2)
    expect(fake.calls.filter(([, , field]) => field === 'familyId')).toEqual([])
    expect(fake.keys()).toEqual([])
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

describe('logoutAccessSession', () => {
  const uuid = (n: number): string => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`
  const claims = { email: 'admin@example.com' }
  const index = keys.sessionIndex('7')

  it('ends the whole login from the access token alone: the family walk, then the access key, and answers true', async () => {
    const fake = new FakeRedis()
    const env = fakeEnv(fake)
    const first = await createSession(fake, keys, { adminId: '7', claims, rememberMe: false }, env)

    await createSession(fake, keys, { adminId: '7', claims, rememberMe: true }, env)

    const accessToken = `access:${first.accessToken}`
    const accessKey = keys.session(accessToken)
    const refreshKey = keys.session(`refresh:${first.refreshToken}`)
    const family = keys.family(uuid(1))

    fake.calls = []

    expect(await logoutAccessSession(fake, keys, accessToken)).toBe(true)
    expect(fake.calls).toEqual([
      ['hGetAll', accessKey],
      ['sMembers', family],
      ['del', accessKey],
      ['del', refreshKey],
      ['del', family],
      ['del', accessKey]
    ])
    expect(fake.hash(accessKey)).toBeUndefined()
    expect(fake.hash(refreshKey)).toBeUndefined()
    expect(fake.members(family)).toBeUndefined()
  })

  it('leaves the other logins of the account, and the index, alone', async () => {
    const fake = new FakeRedis()
    const env = fakeEnv(fake)
    const first = await createSession(fake, keys, { adminId: '7', claims, rememberMe: false }, env)
    const second = await createSession(fake, keys, { adminId: '7', claims, rememberMe: false }, env)
    const field = sha(`refresh:${first.refreshToken}`)
    const otherField = sha(`refresh:${second.refreshToken}`)

    await logoutAccessSession(fake, keys, `access:${first.accessToken}`)

    expect(fake.hash(keys.session(`access:${second.accessToken}`))).toBeDefined()
    expect(fake.hash(keys.session(`refresh:${second.refreshToken}`))).toBeDefined()
    expect(fake.members(keys.family(uuid(4)))).toHaveLength(2)
    // the account index is not touched: its fields carry their own TTL, and revokeAllSessions tolerates a stale one
    expect(Object.keys(fake.hash(index) ?? {}).sort()).toEqual([field, otherField].sort())
  })

  it('ends the refresh session of a rotated login too, so its token no longer resolves', async () => {
    const fake = new FakeRedis()
    const env = fakeEnv(fake)
    const login = await createSession(fake, keys, { adminId: '7', claims, rememberMe: false }, env)
    const readClaims = () => Promise.resolve(claims)
    const session = await resolveRefreshSession(fake, keys, { refreshToken: `refresh:${login.refreshToken}`, readClaims }, env)
    const rotated = await rotateSession(fake, keys, { session }, env)
    const family = keys.family(uuid(1))

    expect(await logoutAccessSession(fake, keys, `access:${rotated.accessToken}`)).toBe(true)
    expect(fake.members(family)).toBeUndefined()
    expect(fake.hash(keys.session(`access:${rotated.accessToken}`))).toBeUndefined()
    expect(fake.hash(keys.session(`refresh:${rotated.refreshToken}`))).toBeUndefined()

    const refused = await resolveRefreshSession(
      fake,
      keys,
      { refreshToken: `refresh:${rotated.refreshToken}`, readClaims },
      env
    ).catch((e: unknown) => e)

    expect(refused).toBeInstanceOf(RefreshRefusedError)
    expect(refused).toMatchObject({ reason: 'missing' })
  })

  it('ends only itself for an access hash minted by 0.1.0, which names no family, and answers true', async () => {
    const fake = new FakeRedis()
    const accessKey = keys.session('access:old')
    const refreshKey = keys.session('refresh:old')

    fake.seedHash(accessKey, { adminId: '7', email: 'admin@example.com' })
    fake.seedHash(refreshKey, { adminId: '7', familyId: 'fam', accessKey })

    expect(await logoutAccessSession(fake, keys, 'access:old')).toBe(true)
    expect(fake.calls).toEqual([
      ['hGetAll', accessKey],
      ['del', accessKey]
    ])
    expect(fake.hash(accessKey)).toBeUndefined()
    expect(fake.hash(refreshKey)).toBeDefined()
  })

  it('reads an empty familyId as none, and never builds the key of a family with no name', async () => {
    const fake = new FakeRedis()
    const accessKey = keys.session('access:blank')

    fake.seedHash(accessKey, { adminId: '7', familyId: '' })

    expect(await logoutAccessSession(fake, keys, 'access:blank')).toBe(true)
    expect(fake.calls).toEqual([
      ['hGetAll', accessKey],
      ['del', accessKey]
    ])
  })

  it('answers false for a token that names no session, and still deletes its key', async () => {
    const fake = new FakeRedis()
    const accessKey = keys.session('access:none')

    expect(await logoutAccessSession(fake, keys, 'access:none')).toBe(false)
    expect(fake.calls).toEqual([
      ['hGetAll', accessKey],
      ['del', accessKey]
    ])
  })

  it('answers false for a hash with no adminId and does not trust the family it names', async () => {
    const fake = new FakeRedis()
    const accessKey = keys.session('access:noadmin')
    const family = keys.family('fam')

    fake.seedHash(accessKey, { email: 'admin@example.com', familyId: 'fam' })
    fake.seedHash('member', { adminId: '7' })
    await fake.sAdd(family, ['member'])
    fake.calls = []

    expect(await logoutAccessSession(fake, keys, 'access:noadmin')).toBe(false)
    expect(fake.calls).toEqual([
      ['hGetAll', accessKey],
      ['del', accessKey]
    ])
    expect(fake.hash(accessKey)).toBeUndefined()
    expect(fake.hash('member')).toBeDefined()
    expect(fake.members(family)).toEqual(['member'])
  })

  it('keeps the access key and the family key when deleting a member fails, so the same logout can be tried again', async () => {
    const fake = new FakeRedis()
    const env = fakeEnv(fake)
    const login = await createSession(fake, keys, { adminId: '7', claims, rememberMe: false }, env)
    const accessToken = `access:${login.accessToken}`

    fake.failOn('del', 1)

    await expect(logoutAccessSession(fake, keys, accessToken)).rejects.toThrow('injected failure')
    expect(fake.hash(keys.session(accessToken))).toBeDefined()
    expect(fake.members(keys.family(uuid(1)))).toBeDefined()
    expect(await logoutAccessSession(fake, keys, accessToken)).toBe(true)
    expect(fake.members(keys.family(uuid(1)))).toBeUndefined()
  })
})
