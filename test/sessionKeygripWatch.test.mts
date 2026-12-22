import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { SessionInputError } from '../src/session/errors.mts'
import {
  createKeygripRing,
  type KeygripHolder,
  type KeygripKey,
  type KeygripWatcher,
  type KeygripWatchOptions,
  listKeygripHolders,
  readKeygrip,
  rewrapKeygrip,
  rotateKeygrip,
  seedKeygrip,
  watchKeygrip
} from '../src/session/keygrip.mts'
import { createKeyspace } from '../src/session/keyspace.mts'
import { FakeRedis } from './support/fakeRedis.mts'

const keys = createKeyspace('qpanel_dev:')
const HOLDERS = 'qpanel_dev:keygrip-holders'
const KEK = Buffer.alloc(32, 0x42)
const NOW = new Date('2026-06-15T12:00:00.000Z')
const INTERVAL = 10_000

let fake: FakeRedis
let changes: { version: number; keys: KeygripKey[] }[]
let errors: unknown[]
let watchers: KeygripWatcher[]

beforeEach(async () => {
  vi.useFakeTimers()
  fake = new FakeRedis()
  fake.now = NOW.getTime()
  changes = []
  errors = []
  watchers = []
  await seedKeygrip(fake, keys, KEK, NOW)
  fake.calls = []
})

afterEach(async () => {
  await Promise.all(watchers.map((watcher) => watcher.stop()))
  vi.useRealTimers()
})

function watch(overrides: Partial<KeygripWatchOptions> = {}): KeygripWatcher {
  const watcher = watchKeygrip({
    client: fake,
    keys,
    kek: KEK,
    service: 'resource',
    instance: 'one',
    intervalMs: INTERVAL,
    onChange: (change) => {
      changes.push(change)
    },
    onError: (error) => {
      errors.push(error)
    },
    now: () => new Date(fake.now),
    ...overrides
  })

  watchers.push(watcher)

  return watcher
}

/** Lets the poll that is due, and every one due in `milliseconds`, run to its end. */
async function pass(milliseconds = 0): Promise<void> {
  fake.advance(milliseconds)
  await vi.advanceTimersByTimeAsync(milliseconds)
}

const holder = (name = 'resource', instance = 'one'): Record<string, unknown> | undefined => {
  const text = fake.hash(HOLDERS)?.[JSON.stringify([name, instance])]

  return text === undefined ? undefined : (JSON.parse(text) as Record<string, unknown>)
}

const reads = (): number => fake.calls.filter(([command, key]) => command === 'hGetAll' && key === keys.keygrip()).length

describe('watchKeygrip', () => {
  it('hands over the set at once when it was told no version, and records who holds it', async () => {
    watch()
    await pass()

    expect(changes.map(({ version }) => version)).toEqual([1])
    expect(changes[0]?.keys.map((key) => key.id)).toEqual(['k1'])
    expect(holder()).toEqual({
      service: 'resource',
      instance: 'one',
      version: 1,
      seenAt: NOW.toISOString(),
      expiresAt: new Date(NOW.getTime() + 60_000).toISOString()
    })
    expect(fake.ttlOf(HOLDERS)).toBe(60)
    expect(errors).toEqual([])
  })

  it('hands over the set once at its first poll, under the version it was told too', async () => {
    watch({ version: 1 })
    await pass()
    await pass(INTERVAL)

    expect(changes.map(({ version }) => version)).toEqual([1])
    expect(holder()?.['version']).toBe(1)
  })

  it('hands over at its first poll a set newer than the one it was told', async () => {
    await rotateKeygrip(fake, keys, KEK, NOW)
    watch({ version: 1 })
    await pass()

    expect(changes.map(({ version }) => version)).toEqual([2])
  })

  it('hands over at its first poll a record seeded again since the boot read', async () => {
    const before = (await readKeygrip(fake, keys, KEK)).keys[0]?.material

    await fake.del(keys.keygrip())
    await seedKeygrip(fake, keys, KEK, NOW)
    watch({ version: 1 })
    await pass()

    expect(changes[0]?.keys[0]?.material).not.toBe(before)
    expect(changes[0]?.keys).toEqual((await readKeygrip(fake, keys, KEK)).keys)
  })

  it('hands over the keys of a record seeded again under the same version while it runs', async () => {
    watch({ version: 1 })
    await pass()
    const before = changes[0]?.keys[0]?.material

    await fake.del(keys.keygrip())
    await seedKeygrip(fake, keys, KEK, NOW)
    await pass(INTERVAL)
    await pass(INTERVAL)

    expect(changes.map(({ version }) => version)).toEqual([1, 1])
    expect(changes[1]?.keys[0]?.material).not.toBe(before)
    expect(changes[1]?.keys).toEqual((await readKeygrip(fake, keys, KEK)).keys)
    expect(holder()?.['version']).toBe(1)
    expect(errors).toEqual([])
  })

  it('says it holds the told version while it cannot read, and hands over what it reads then', async () => {
    await fake.del(keys.keygrip())
    watch({ version: 1 })
    await pass()

    expect(changes).toEqual([])
    expect(errors).toHaveLength(1)
    expect(holder()?.['version']).toBe(1)

    await seedKeygrip(fake, keys, KEK, NOW)
    await pass(INTERVAL)
    await pass(INTERVAL)

    expect(changes.map(({ version }) => version)).toEqual([1])
    expect(errors).toHaveLength(1)
  })

  it('takes a record wrapped again as one change', async () => {
    watch({ version: 1 })
    await pass()
    await rewrapKeygrip(fake, keys, KEK, KEK)
    await pass(INTERVAL)
    await pass(INTERVAL)

    expect(changes.map(({ version }) => version)).toEqual([1, 2])
  })

  it('hands over a rotation at the next poll, once', async () => {
    watch({ version: 1 })
    await pass()

    const rotated = await rotateKeygrip(fake, keys, KEK, NOW)

    await pass(INTERVAL - 1)
    expect(changes).toHaveLength(1)
    await pass(1)
    await pass(INTERVAL)

    expect(changes.slice(1)).toEqual([{ version: 2, keys: rotated.keys }])
    expect(holder()?.['version']).toBe(2)
    expect(holder()?.['seenAt']).toBe(new Date(NOW.getTime() + 2 * INTERVAL).toISOString())
  })

  it('keeps the last good keys through an error, reports it and goes on polling', async () => {
    watch()
    await pass()

    const record = fake.hash(keys.keygrip()) as Record<string, string>

    fake.seedHash(keys.keygrip(), { ...record, version: '9' })
    await pass(INTERVAL)

    expect(errors).toHaveLength(1)
    expect(changes).toHaveLength(1)
    expect(holder()?.['version']).toBe(1)

    await rotateKeygrip(fake, keys, KEK, NOW).catch(() => undefined)
    fake.seedHash(keys.keygrip(), record)
    await rotateKeygrip(fake, keys, KEK, NOW)
    await pass(INTERVAL)

    expect(changes.map(({ version }) => version)).toEqual([1, 2])
  })

  it('records no holder while it has read nothing', async () => {
    fake = new FakeRedis()
    watch()
    await pass()

    expect(errors).toHaveLength(1)
    expect(fake.hash(HOLDERS)).toBeUndefined()
  })

  it('tries a change again when the service could not take it', async () => {
    let refusals = 1

    watch({
      onChange: (change) => {
        if (refusals-- > 0) throw new Error('not now')
        changes.push(change)
      }
    })
    await pass()

    expect(changes).toEqual([])
    expect(errors).toEqual([new Error('not now')])
    expect(holder()).toBeUndefined()

    await pass(INTERVAL)

    expect(changes.map(({ version }) => version)).toEqual([1])
  })

  it('goes on when the error handler itself throws', async () => {
    watch({
      onError: () => {
        throw new Error('broken logger')
      }
    })
    fake.failOn('hGetAll')
    await pass()
    await pass(INTERVAL)

    expect(changes.map(({ version }) => version)).toEqual([1])
  })

  it('reports a holder it could not write', async () => {
    fake.failOn('hSet')
    watch()
    await pass()

    expect(errors).toEqual([new Error('injected failure')])
    expect(changes).toHaveLength(1)
  })

  it('keeps a holder for three polls when that is over a minute', async () => {
    watch({ intervalMs: 30_500 })
    await pass()

    expect(fake.ttlOf(HOLDERS)).toBe(92)
    expect(holder()?.['expiresAt']).toBe(new Date(NOW.getTime() + 92_000).toISOString())
  })

  it('clears the fields of dead processes at its first poll, and no later one', async () => {
    const dead = JSON.stringify({ service: 'public', instance: 'gone', version: 1, expiresAt: NOW.toISOString() })
    const live = JSON.stringify({ expiresAt: new Date(NOW.getTime() + 500_000).toISOString() })

    fake.seedHash(HOLDERS, { dead, live, junk: 'not json' })
    watch()
    await pass()

    expect(Object.keys(fake.hash(HOLDERS) ?? {}).sort()).toEqual(['["resource","one"]', 'live'])

    fake.addField(HOLDERS, 'late', dead)
    await pass(INTERVAL)

    expect(fake.hash(HOLDERS)?.['late']).toBe(dead)
  })

  it('clears them at the next poll when the first one could not', async () => {
    fake.seedHash(HOLDERS, { junk: 'not json' })
    fake.failOn('hDel')
    watch()
    await pass()
    await pass(INTERVAL)

    expect(fake.hash(HOLDERS)?.['junk']).toBeUndefined()
  })

  it('tells two processes apart by itself and dates them with the system clock by default', async () => {
    watch({ instance: undefined as never, now: undefined as never })
    watch({ instance: undefined as never, now: undefined as never })
    await pass()

    const fields = Object.values(fake.hash(HOLDERS) ?? {}).map((text) => JSON.parse(text) as KeygripHolder)

    expect(new Set(fields.map((field) => field.instance)).size).toBe(2)
    expect(fields[0]?.instance).toMatch(/^[0-9a-f-]{36}$/)
    expect(fields[0]?.seenAt).toBe(new Date(Date.now()).toISOString())
  })

  it('stops polling and leaves the holders', async () => {
    const watcher = watch()

    await pass()
    await watcher.stop()

    const before = reads()

    await pass(INTERVAL * 3)

    expect(reads()).toBe(before)
    expect(holder()).toBeUndefined()
  })

  it('waits for the poll in flight before leaving, and starts no other', async () => {
    let release = (): void => undefined
    const watcher = watch({
      onChange: () =>
        new Promise<void>((resolve) => {
          release = resolve
        })
    })

    await pass()

    let stopped = false
    const stopping = watcher.stop().then(() => {
      stopped = true
    })

    await pass()
    expect(stopped).toBe(false)

    release()
    await stopping
    await pass(INTERVAL * 3)

    expect(reads()).toBe(1)
    expect(holder()).toBeUndefined()
  })

  it('gives up after two seconds on a poll that never ends', async () => {
    let release = (): void => undefined
    const watcher = watch({
      onChange: () =>
        new Promise<void>((resolve) => {
          release = resolve
        })
    })

    await pass()

    let stopped = false

    void watcher.stop().then(() => {
      stopped = true
    })

    await pass(1999)
    expect(stopped).toBe(false)
    await pass(1)
    expect(stopped).toBe(true)

    // The poll ends after all: it starts no other, so the second `stop` of the clean-up returns.
    release()
    await pass()
  })

  it('polls on a timer that does not keep the process alive', async () => {
    vi.useRealTimers()

    const set = vi.spyOn(globalThis, 'setTimeout')

    watch()
    // The first poll is promises only: it has ended by the next turn of the event loop.
    await new Promise((resolve) => setImmediate(resolve))

    const index = set.mock.calls.findIndex(([, milliseconds]) => milliseconds === INTERVAL)

    expect((set.mock.results[index]?.value as NodeJS.Timeout).hasRef()).toBe(false)
    set.mockRestore()
  })

  it('leaves no timer behind once stopped', async () => {
    const watcher = watch()

    await pass()
    await watcher.stop()

    expect(vi.getTimerCount()).toBe(0)
  })

  it('reports a holder it could not remove, and stops all the same', async () => {
    const watcher = watch()

    await pass()
    fake.failOn('hDel')

    await expect(watcher.stop()).resolves.toBeUndefined()
    expect(errors).toEqual([new Error('injected failure')])
  })

  it.each([
    ['no service name', { service: '' }, 'A Keygrip watch needs the name of its service'],
    ['an interval of 0', { intervalMs: 0 }, 'A Keygrip watch polls every whole number of milliseconds, at least 1'],
    ['half a millisecond', { intervalMs: 1.5 }, 'A Keygrip watch polls every whole number of milliseconds, at least 1']
  ])('refuses %s', (_label, overrides, message) => {
    expect(() => watch(overrides)).toThrow(new SessionInputError(message))
  })

  it('takes an interval of one millisecond', async () => {
    watch({ intervalMs: 1 })
    await pass()

    expect(changes).toHaveLength(1)
  })
})

describe('listKeygripHolders', () => {
  const later = (ms: number): string => new Date(NOW.getTime() + ms).toISOString()
  const field = (service: string, instance: string, expiresAt = later(1)): string =>
    JSON.stringify({ service, instance, version: 3, seenAt: NOW.toISOString(), expiresAt })

  it('lists the live ones by service then instance, without their expiry', async () => {
    fake.seedHash(HOLDERS, {
      a: field('resource', 'b'),
      b: field('public', 'z'),
      c: field('resource', 'a'),
      d: field('public', 'expired', NOW.toISOString()),
      e: 'not json',
      f: 'null',
      g: '{}'
    })

    expect(await listKeygripHolders(fake, keys, NOW)).toEqual([
      { service: 'public', instance: 'z', version: 3, seenAt: NOW.toISOString() },
      { service: 'resource', instance: 'a', version: 3, seenAt: NOW.toISOString() },
      { service: 'resource', instance: 'b', version: 3, seenAt: NOW.toISOString() }
    ])
  })

  it('is empty without a watcher, and reads the clock by default', async () => {
    expect(await listKeygripHolders(fake, keys)).toEqual([])

    fake.seedHash(HOLDERS, { a: field('public', 'a', new Date(Date.now() + 60_000).toISOString()) })

    expect(await listKeygripHolders(fake, keys)).toHaveLength(1)
  })
})

describe('createKeygripRing', () => {
  const minted = (id: string, msAgo: number): KeygripKey => ({
    id,
    material: `material-${id}`,
    createdAt: new Date(Date.now() - msAgo).toISOString()
  })

  beforeEach(() => {
    vi.setSystemTime(NOW)
  })

  it('fills one array in signing order and changes it in place when the delay ends', async () => {
    const now = vi.fn(() => new Date())
    const ring = createKeygripRing([minted('k2', 20_000), minted('k1', 900_000)], { now })
    const array = ring.materials

    expect(array).toEqual(['material-k1', 'material-k2'])
    await vi.advanceTimersByTimeAsync(39_999)
    expect(array).toEqual(['material-k1', 'material-k2'])
    await vi.advanceTimersByTimeAsync(1)
    expect(array).toEqual(['material-k2', 'material-k1'])
    expect(ring.materials).toBe(array)
    expect(vi.getTimerCount()).toBe(0)
    // Once at the start and once when the wait ends: it does not wake in between.
    expect(now).toHaveBeenCalledTimes(2)
  })

  it('takes a new set, shorter or longer, and drops the wait of the old one', async () => {
    const ring = createKeygripRing([minted('k2', 0), minted('k1', 900_000)])
    const array = ring.materials

    ring.use([minted('k3', 30_000), minted('k2', 900_000), minted('k1', 900_000)])
    expect(array).toEqual(['material-k2', 'material-k3', 'material-k1'])
    expect(vi.getTimerCount()).toBe(1)

    ring.use([minted('k3', 900_000)])
    expect(array).toEqual(['material-k3'])
    expect(vi.getTimerCount()).toBe(0)
  })

  it('looks again after one delay at the latest when the key is dated ahead of this clock', async () => {
    const now = vi.fn(() => new Date())
    const ring = createKeygripRing([minted('k2', -100_000), minted('k1', 900_000)], { now, delayMs: 1_000 })

    await vi.advanceTimersByTimeAsync(1_000)

    expect(now).toHaveBeenCalledTimes(2)
    expect(ring.materials).toEqual(['material-k1', 'material-k2'])
    ring.stop()
  })

  it('signs at once with a key an undo brought back, and waits for nothing', () => {
    const ring = createKeygripRing([minted('k1', 0), minted('k2', 3_000)])

    expect(ring.materials).toEqual(['material-k1', 'material-k2'])
    expect(vi.getTimerCount()).toBe(0)
  })

  it('lets two new keys go one after the other', async () => {
    const ring = createKeygripRing([minted('k3', 10_000), minted('k2', 40_000), minted('k1', 900_000)])

    expect(ring.materials).toEqual(['material-k1', 'material-k3', 'material-k2'])
    await vi.advanceTimersByTimeAsync(20_000)
    expect(ring.materials).toEqual(['material-k2', 'material-k3', 'material-k1'])
    await vi.advanceTimersByTimeAsync(29_999)
    expect(ring.materials).toEqual(['material-k2', 'material-k3', 'material-k1'])
    await vi.advanceTimersByTimeAsync(1)
    expect(ring.materials).toEqual(['material-k3', 'material-k2', 'material-k1'])
    expect(vi.getTimerCount()).toBe(0)
  })

  it('waits on a timer that does not keep the process alive', () => {
    vi.useRealTimers()

    const set = vi.spyOn(globalThis, 'setTimeout')
    const ring = createKeygripRing([minted('k2', 0), minted('k1', 900_000)])

    expect((set.mock.results[0]?.value as NodeJS.Timeout).hasRef()).toBe(false)
    ring.stop()
    set.mockRestore()
  })

  it('changes nothing once stopped', async () => {
    const ring = createKeygripRing([minted('k2', 0), minted('k1', 900_000)])

    ring.stop()
    await vi.advanceTimersByTimeAsync(120_000)

    expect(ring.materials).toEqual(['material-k1', 'material-k2'])
  })

  it('holds no key and waits for nothing when there is none', () => {
    expect(createKeygripRing([]).materials).toEqual([])
    expect(vi.getTimerCount()).toBe(0)
  })
})
