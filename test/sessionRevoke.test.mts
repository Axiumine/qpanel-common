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
import { fakeEnv, FakeRedis, withOverrides } from './support/fakeRedis.mts'
import { seedSealed, TEST_SIGNER } from './support/sessionKeys.mts'

const keys = createKeyspace('qpanel_dev:', TEST_SIGNER)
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
      ['sMembers', family],
      ['del', family]
    ])
    expect(fake.keys()).toEqual([])
  })

  it('goes round again for a pair filed while it was deleting, and counts it', async () => {
    const fake = new FakeRedis()
    const family = keys.family('fam')

    fake.seedHash('a', { x: '1' })
    await fake.sAdd(family, ['a'])
    fake.beforeCall('sMembers', 2, () => {
      fake.seedHash('late', { x: '1' })
      void fake.sAdd(family, ['late'])
    })
    fake.calls = []

    expect(await revokeSessionFamily(fake, keys, 'fam')).toBe(2)
    expect(fake.calls).toEqual([
      ['sMembers', family],
      ['del', 'a'],
      ['sMembers', family],
      ['sAdd', family, ['late']],
      ['del', 'late'],
      ['sMembers', family],
      ['del', family]
    ])
    expect(fake.keys()).toEqual([])
  })

  it('gives up after a bounded number of rounds and keeps the family key, the record of what is left', async () => {
    const fake = new FakeRedis()
    const family = keys.family('fam')

    fake.seedHash('first', { x: '1' })
    await fake.sAdd(family, ['first'])

    for (const nth of [2, 3, 4]) {
      fake.beforeCall('sMembers', nth, () => {
        fake.seedHash(`late${String(nth)}`, { x: '1' })
        void fake.sAdd(family, [`late${String(nth)}`])
      })
    }

    expect(await revokeSessionFamily(fake, keys, 'fam')).toBe(3)
    expect(fake.commands.filter((command) => command === 'sMembers')).toHaveLength(4)
    expect(fake.hash('late4')).toBeDefined()
    expect(fake.members(family)).toContain('late4')
  })

  it('leaves no successor of a rotation that runs while the lineage is being revoked', async () => {
    const fake = new FakeRedis()
    const env = fakeEnv(fake)
    const login = await createSession(fake, keys, { adminId: '7', claims: {}, rememberMe: false }, env)
    const refreshToken = `refresh:${login.refreshToken}`
    const readClaims = () => Promise.resolve({})
    const session = await resolveRefreshSession(fake, keys, { refreshToken, readClaims }, env)
    let successor: { accessToken: string; refreshToken: string } | undefined
    // the revocation has read the members; the rotation runs whole before the first of its deletions
    const store = withOverrides(fake, {
      sMembers: async (key: string) => {
        const members = await fake.sMembers(key)

        successor ??= await rotateSession(fake, keys, { session }, env)

        return members
      }
    })

    await revokeSessionFamily(store, keys, session.familyId)

    expect(successor).toBeDefined()
    expect(fake.hash(keys.session(`refresh:${successor?.refreshToken ?? ''}`))).toBeUndefined()
    expect(fake.hash(keys.session(`access:${successor?.accessToken ?? ''}`))).toBeUndefined()
    expect(fake.members(keys.family(session.familyId))).toBeUndefined()
  })

  it('answers zero for a family that is gone and still removes its key, without reading it twice', async () => {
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

    seedSealed(fake, refreshKey, { adminId: '7', accessKey })
    seedSealed(fake, accessKey, { adminId: '7' })
    fake.addField(index, field, '1')

    return { field, refreshKey, accessKey }
  }

  it('does nothing for an account with no sessions', async () => {
    const fake = new FakeRedis()

    expect(await revokeAllSessions(fake, keys, '7')).toBe(0)
    expect(fake.calls).toEqual([['hKeys', index]])
  })

  it('retires the access half, then the refresh session, then its index field', async () => {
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
      ['hDel', index, a.field],
      ['hDel', index, b.field],
      ['hKeys', index]
    ])
    expect(fake.keys()).toEqual([])
  })

  it('keeps the field of a session indexed after its last read of the index: it stays listed for the next revocation', async () => {
    const fake = new FakeRedis()

    seedSession(fake, 'a')

    let late: ReturnType<typeof seedSession> | undefined
    let reads = 0
    // a login that lands after the revocation has re-read the index and before it does anything with the answer
    const store = withOverrides(fake, {
      hKeys: async (key: string) => {
        const fields = await fake.hKeys(key)

        if ((reads += 1) === 2) late = seedSession(fake, 'late')

        return fields
      }
    })

    expect(await revokeAllSessions(store, keys, '7')).toBe(1)
    expect(Object.keys(fake.hash(index) ?? {})).toEqual([late?.field])
    expect(await revokeAllSessions(fake, keys, '7')).toBe(1)
    expect(fake.keys()).toEqual([])
  })

  it('still revokes a session whose refresh hash expired and so names no access half', async () => {
    const fake = new FakeRedis()
    const field = sha('refresh:gone')

    fake.addField(index, field, '1')

    expect(await revokeAllSessions(fake, keys, '7')).toBe(1)
    expect(fake.commands).toEqual(['hKeys', 'hGet', 'del', 'hDel', 'hKeys'])
    expect(fake.hash(index)).toBeUndefined()
  })

  it('goes round again for a login that landed during the revocation', async () => {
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
      ['hDel', index, a.field],
      ['hKeys', index],
      ['hGet', late?.refreshKey, 'accessKey'],
      ['del', late?.accessKey],
      ['del', late?.refreshKey],
      ['hDel', index, late?.field],
      ['hKeys', index]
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

    seedSealed(fake, refreshKey, { adminId: '7', accessKey, ...(familyId === undefined ? {} : { familyId }) })
    seedSealed(fake, accessKey, { adminId: '7' })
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
      ['hDel', index, b.field],
      ['hKeys', index]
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

  it('revokes everything, and the index goes with its last field, when no session is in the family to keep', async () => {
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
      ['hDel', index, a.field],
      ['hDel', index, b.field],
      ['hKeys', index]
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
      ['hDel', index, b.field],
      ['hKeys', index],
      ['hGet', late?.refreshKey, 'familyId'],
      ['hGet', late?.refreshKey, 'accessKey'],
      ['del', late?.accessKey],
      ['del', late?.refreshKey],
      ['hDel', index, late?.field],
      ['hKeys', index]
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
  const family = keys.family('fam')
  const tombstone = keys.tombstone(refreshToken)

  async function seed(fake: FakeRedis): Promise<void> {
    seedSealed(fake, refreshKey, { adminId: '7', familyId: 'fam', accessKey })
    seedSealed(fake, accessKey, { adminId: '7' })
    fake.seedHash(index, { [sha(refreshToken)]: '1', [sha('refresh:other')]: '2' })
    await fake.sAdd(family, [accessKey, refreshKey])
    fake.calls = []
  }

  it('ends both halves, the index field and the family, in that order, and answers true', async () => {
    const fake = new FakeRedis()

    await seed(fake)

    expect(await logoutSession(fake, keys, { prefixedRefreshToken: refreshToken, prefixedAccessToken: accessToken })).toBe(true)
    expect(fake.calls).toEqual([
      ['hGet', refreshKey, 'adminId'],
      ['hGet', refreshKey, 'familyId'],
      ['hGet', refreshKey, 'accessKey'],
      ['del', accessKey],
      ['del', accessKey],
      ['del', refreshKey],
      ['hDel', index, sha(refreshToken)],
      ['sMembers', family],
      ['del', accessKey],
      ['del', refreshKey],
      ['sMembers', family],
      ['del', family]
    ])
    expect(fake.hash(refreshKey)).toBeUndefined()
    expect(fake.members(family)).toBeUndefined()
    expect(fake.hash(index)).toEqual({ [sha('refresh:other')]: '2' })
  })

  it('works without an access token to hand', async () => {
    const fake = new FakeRedis()

    await seed(fake)

    expect(await logoutSession(fake, keys, { prefixedRefreshToken: refreshToken })).toBe(true)
    expect(fake.commands.slice(0, 7)).toEqual(['hGet', 'hGet', 'hGet', 'del', 'del', 'hDel', 'sMembers'])
    expect(fake.hash(accessKey)).toBeUndefined()
  })

  it('answers false for a session that is already gone, and still drops the presented access token', async () => {
    const fake = new FakeRedis()

    seedSealed(fake, accessKey, { adminId: '7' })

    expect(await logoutSession(fake, keys, { prefixedRefreshToken: refreshToken, prefixedAccessToken: accessToken })).toBe(false)
    expect(fake.calls).toEqual([
      ['hGet', refreshKey, 'adminId'],
      ['hGet', refreshKey, 'familyId'],
      ['hGet', tombstone, 'familyId'],
      ['hGet', refreshKey, 'accessKey'],
      ['del', accessKey],
      ['del', refreshKey]
    ])
    expect(fake.hash(accessKey)).toBeUndefined()
  })

  it.each([
    ['names no family', {}],
    ['names an empty one', { familyId: '' }]
  ])('ends a session that %s on its own, and answers true', async (_name, lineage) => {
    const fake = new FakeRedis()

    seedSealed(fake, refreshKey, { adminId: '7', accessKey, ...lineage })

    expect(await logoutSession(fake, keys, { prefixedRefreshToken: refreshToken })).toBe(true)
    expect(fake.commands).not.toContain('sMembers')
    expect(fake.hash(refreshKey)).toBeUndefined()
  })

  it('ends the family of a session that names no account, and answers true', async () => {
    const fake = new FakeRedis()

    seedSealed(fake, refreshKey, { familyId: 'fam' })
    await fake.sAdd(family, [refreshKey])
    fake.calls = []

    expect(await logoutSession(fake, keys, { prefixedRefreshToken: refreshToken })).toBe(true)
    expect(fake.commands).not.toContain('hDel')
    expect(fake.members(family)).toBeUndefined()
  })

  describe('against a rotation', () => {
    const readClaims = () => Promise.resolve({})

    async function twoLogins(fake: FakeRedis) {
      const env = fakeEnv(fake)
      const first = await createSession(fake, keys, { adminId: '7', claims: {}, rememberMe: false }, env)
      const other = await createSession(fake, keys, { adminId: '7', claims: {}, rememberMe: false }, env)
      const token = `refresh:${first.refreshToken}`
      const rotate = async () =>
        rotateSession(
          fake,
          keys,
          { session: await resolveRefreshSession(fake, keys, { refreshToken: token, readClaims }, env) },
          env
        )

      return { first, other, token, rotate }
    }

    const gone = (fake: FakeRedis, pair: { accessToken: string; refreshToken: string }): void => {
      expect(fake.hash(keys.session(`access:${pair.accessToken}`))).toBeUndefined()
      expect(fake.hash(keys.session(`refresh:${pair.refreshToken}`))).toBeUndefined()
    }

    it('ends the successor of a token that was already consumed, and no other login', async () => {
      const fake = new FakeRedis()
      const { first, other, token, rotate } = await twoLogins(fake)
      const successor = await rotate()

      expect(
        await logoutSession(fake, keys, { prefixedRefreshToken: token, prefixedAccessToken: `access:${first.accessToken}` })
      ).toBe(true)
      gone(fake, successor)
      expect(fake.hash(keys.session(`refresh:${other.refreshToken}`))).toBeDefined()
      expect(fake.hash(keys.session(`access:${other.accessToken}`))).toBeDefined()
    })

    it('ends the successor of a rotation that runs after it has read the session and before it deletes it', async () => {
      const fake = new FakeRedis()
      const { token, rotate } = await twoLogins(fake)
      let successor: { accessToken: string; refreshToken: string } | undefined
      let reads = 0
      const store = withOverrides(fake, {
        hGet: async (key: string, field: string) => {
          const value = await fake.hGet(key, field)

          if ((reads += 1) === 2) successor = await rotate()

          return value
        }
      })

      await logoutSession(store, keys, { prefixedRefreshToken: token })

      expect(successor).toBeDefined()
      gone(fake, successor ?? { accessToken: '', refreshToken: '' })
    })

    it('finds the family in the tombstone when the token is consumed between its two reads of the session', async () => {
      const fake = new FakeRedis()
      const { token, rotate } = await twoLogins(fake)
      let successor: { accessToken: string; refreshToken: string } | undefined
      let reads = 0
      const store = withOverrides(fake, {
        hGet: async (key: string, field: string) => {
          const value = await fake.hGet(key, field)

          if ((reads += 1) === 1) successor = await rotate()

          return value
        }
      })

      expect(await logoutSession(store, keys, { prefixedRefreshToken: token })).toBe(true)
      expect(successor).toBeDefined()
      gone(fake, successor ?? { accessToken: '', refreshToken: '' })
    })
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
      ['sMembers', family],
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

    seedSealed(fake, accessKey, { adminId: '7', email: 'admin@example.com' })
    seedSealed(fake, refreshKey, { adminId: '7', familyId: 'fam', accessKey })

    expect(await logoutAccessSession(fake, keys, 'access:old')).toBe(true)
    expect(fake.calls).toEqual([
      ['hGetAll', accessKey],
      ['del', accessKey]
    ])
    expect(fake.hash(accessKey)).toBeUndefined()
    expect(fake.hash(refreshKey)).toBeDefined()
  })

  // S-01: the family a forged hash names is not walked, so a Redis writer cannot make a logout end somebody else's login.
  it('answers false for an access hash nobody sealed, ends no family, and still deletes its key', async () => {
    const fake = new FakeRedis()
    const accessKey = keys.session('access:forged')

    fake.seedHash(accessKey, { adminId: '7', familyId: 'victim-family' })

    expect(await logoutAccessSession(fake, keys, 'access:forged')).toBe(false)
    expect(fake.calls).toEqual([
      ['hGetAll', accessKey],
      ['del', accessKey]
    ])
  })

  it('reads an empty familyId as none, and never builds the key of a family with no name', async () => {
    const fake = new FakeRedis()
    const accessKey = keys.session('access:blank')

    seedSealed(fake, accessKey, { adminId: '7', familyId: '' })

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

    seedSealed(fake, accessKey, { email: 'admin@example.com', familyId: 'fam' })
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
