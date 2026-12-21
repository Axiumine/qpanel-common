import type { SessionEnv } from '../../src/session/lifecycle.mts'

/** One logged command: its name, then its arguments exactly as the helper passed them. */
export type Call = [command: string, ...args: unknown[]]

/**
 * An in-memory stand-in for the commands the session helpers use, with the three things a unit test needs and a real
 * Redis cannot give: an exact log of every command (so a test can assert the whole sequence and the order that is the
 * security content), a clock the test moves (`now` is in epoch milliseconds, and TTLs are measured against it), and a
 * command that fails on demand (to prove a rollback).
 *
 * It enforces what Redis enforces and a stub would not: a hash value must be a string, a missing key answers the way
 * Redis answers (`null`, `{}`, `-2`), and a hash reply has no prototype. It is not a Redis: it knows nothing of slots, so
 * the cluster behaviour is the integration tests' to prove.
 */
export class FakeRedis {
  now = 1_700_000_000_000
  calls: Call[] = []

  private hashes = new Map<string, Map<string, string>>()
  private sets = new Map<string, Set<string>>()
  private strings = new Map<string, string>()
  private expiresAt = new Map<string, number>()
  private fieldExpiresAt = new Map<string, number>()
  private failures: { command: string; remaining: number }[] = []
  private hooks: { command: string; remaining: number; action: () => void }[] = []

  /** Makes the `nth` call of `command` (counted from now) throw `Error('injected failure')` instead of running. */
  failOn(command: string, nth = 1): this {
    this.failures.push({ command, remaining: nth })

    return this
  }

  /** Runs `action` just before the `nth` call of `command` (counted from now) executes: another client acting in the gap. */
  beforeCall(command: string, nth: number, action: () => void): this {
    this.hooks.push({ command, remaining: nth, action })

    return this
  }

  advance(milliseconds: number): void {
    this.now += milliseconds
  }

  /** The commands issued so far, without their arguments. */
  get commands(): string[] {
    return this.calls.map(([command]) => command)
  }

  // ── what a test reads (never logged) ────────────────────────────────────────────────────────────────────────────

  /** The live fields of a hash, or `undefined` when the key does not exist (a hash whose last field expired is gone, as in Redis). */
  hash(key: string): Record<string, string> | undefined {
    const fields = this.fields(key)

    return this.hashes.has(key) && Object.keys(fields).length > 0 ? fields : undefined
  }

  members(key: string): string[] | undefined {
    return this.alive(key) && this.sets.has(key) ? [...(this.sets.get(key) ?? [])] : undefined
  }

  value(key: string): string | undefined {
    return this.alive(key) ? this.strings.get(key) : undefined
  }

  /** Seconds left on a key, rounded up, or `undefined` when the key has no TTL or does not exist. */
  ttlOf(key: string): number | undefined {
    const at = this.expiresAt.get(key)

    return this.alive(key) && at !== undefined ? Math.ceil((at - this.now) / 1000) : undefined
  }

  fieldTtlOf(key: string, field: string): number | undefined {
    const at = this.fieldExpiresAt.get(`${key}\u0000${field}`)

    return at === undefined ? undefined : Math.ceil((at - this.now) / 1000)
  }

  keys(): string[] {
    return [...this.hashes.keys(), ...this.sets.keys(), ...this.strings.keys()].filter((key) => this.alive(key)).sort()
  }

  /** Writes a key directly, as a leftover from "before": never logged. */
  seedHash(key: string, value: Record<string, string>, ttlSeconds?: number): void {
    this.hashes.set(key, new Map(Object.entries(value)))
    if (ttlSeconds !== undefined) this.expiresAt.set(key, this.now + ttlSeconds * 1000)
  }

  /** Adds one field to a hash directly, keeping the rest and the key's TTL: a login that landed in a gap. Never logged. */
  addField(key: string, field: string, value: string): void {
    const hash = this.hashes.get(key) ?? new Map<string, string>()

    hash.set(field, value)
    this.hashes.set(key, hash)
  }

  seedString(key: string, value: string): void {
    this.strings.set(key, value)
  }

  // ── the commands ───────────────────────────────────────────────────────────────────────────────────────────────

  hSet(key: string, value: Record<string, string>): Promise<number> {
    return this.run('hSet', [key, value], () => {
      for (const text of Object.values(value)) {
        if (typeof text !== 'string') throw new Error('a hash value must be a string')
      }

      this.alive(key)
      const hash = this.hashes.get(key) ?? new Map<string, string>()
      let added = 0

      for (const [field, text] of Object.entries(value)) {
        if (!hash.has(field)) added += 1
        hash.set(field, text)
      }

      this.hashes.set(key, hash)

      return added
    })
  }

  hGetAll(key: string): Promise<Record<string, string>> {
    return this.run('hGetAll', [key], () => this.fields(key))
  }

  hGet(key: string, field: string): Promise<string | null> {
    return this.run('hGet', [key, field], () => this.fields(key)[field] ?? null)
  }

  hKeys(key: string): Promise<string[]> {
    return this.run('hKeys', [key], () => Object.keys(this.fields(key)))
  }

  hDel(key: string, field: string): Promise<number> {
    return this.run('hDel', [key, field], () => {
      const hash = this.hashes.get(key)

      if (!this.alive(key) || hash === undefined || !hash.delete(field)) return 0
      if (hash.size === 0) this.hashes.delete(key)

      return 1
    })
  }

  hExpire(key: string, field: string, seconds: number): Promise<number[]> {
    return this.run('hExpire', [key, field, seconds], () => {
      if (!(field in this.fields(key))) return [-2]

      this.fieldExpiresAt.set(`${key}\u0000${field}`, this.now + seconds * 1000)

      return [1]
    })
  }

  sAdd(key: string, members: string[]): Promise<number> {
    return this.run('sAdd', [key, members], () => {
      this.alive(key)
      const set = this.sets.get(key) ?? new Set<string>()
      const before = set.size

      for (const member of members) set.add(member)
      this.sets.set(key, set)

      return set.size - before
    })
  }

  sMembers(key: string): Promise<string[]> {
    return this.run('sMembers', [key], () => (this.alive(key) ? [...(this.sets.get(key) ?? [])] : []))
  }

  del(key: string): Promise<number> {
    return this.run('del', [key], () => {
      const existed = this.alive(key) && (this.hashes.has(key) || this.sets.has(key) || this.strings.has(key))

      this.purge(key)

      return existed ? 1 : 0
    })
  }

  expire(key: string, seconds: number): Promise<number> {
    return this.run('expire', [key, seconds], () => {
      if (!this.alive(key) || !(this.hashes.has(key) || this.sets.has(key) || this.strings.has(key))) return 0

      this.expiresAt.set(key, this.now + seconds * 1000)

      return 1
    })
  }

  ttl(key: string): Promise<number> {
    return this.run('ttl', [key], () => {
      if (!this.alive(key) || !(this.hashes.has(key) || this.sets.has(key) || this.strings.has(key))) return -2

      return this.ttlOf(key) ?? -1
    })
  }

  incr(key: string): Promise<number> {
    return this.run('incr', [key], () => {
      this.alive(key)
      const next = Number(this.strings.get(key) ?? '0') + 1

      this.strings.set(key, String(next))

      return next
    })
  }

  get(key: string): Promise<string | null> {
    return this.run('get', [key], () => (this.alive(key) ? (this.strings.get(key) ?? null) : null))
  }

  set(key: string, value: string, options: { expiration: { type: 'EX'; value: number } }): Promise<string>
  set(
    key: string,
    value: string,
    options: { condition: 'NX'; expiration: { type: 'EX'; value: number } }
  ): Promise<string | null>
  set(
    key: string,
    value: string,
    options: { condition?: 'NX'; expiration: { type: 'EX'; value: number } }
  ): Promise<string | null> {
    return this.run('set', [key, value, options], () => {
      if (options.condition === 'NX' && this.alive(key) && this.strings.has(key)) return null

      this.purge(key)
      this.strings.set(key, value)
      this.expiresAt.set(key, this.now + options.expiration.value * 1000)

      return 'OK'
    })
  }

  // ── internals ──────────────────────────────────────────────────────────────────────────────────────────────────

  private run<T>(command: string, args: unknown[], body: () => T): Promise<T> {
    this.calls.push([command, ...args])

    for (const hook of this.hooks.filter((entry) => entry.command === command && entry.remaining > 0)) {
      hook.remaining -= 1
      if (hook.remaining === 0) hook.action()
    }

    const failure = this.failures.find((entry) => entry.command === command && entry.remaining > 0)

    if (failure !== undefined) {
      failure.remaining -= 1
      if (failure.remaining === 0) return Promise.reject(new Error('injected failure'))
    }

    return Promise.resolve(body())
  }

  /** A key whose TTL has run out is gone, wherever it lived. */
  private alive(key: string): boolean {
    const at = this.expiresAt.get(key)

    if (at !== undefined && at <= this.now) {
      this.purge(key)

      return false
    }

    return true
  }

  private purge(key: string): void {
    this.hashes.delete(key)
    this.sets.delete(key)
    this.strings.delete(key)
    this.expiresAt.delete(key)
  }

  /** The live fields of a hash, as an object with no prototype, which is what the real client hands back. */
  private fields(key: string): Record<string, string> {
    const result: Record<string, string> = Object.create(null) as Record<string, string>

    if (!this.alive(key)) return result

    for (const [field, text] of this.hashes.get(key) ?? []) {
      const at = this.fieldExpiresAt.get(`${key}\u0000${field}`)

      if (at === undefined || at > this.now) result[field] = text
    }

    return result
  }
}

/** A `SessionEnv` over a `FakeRedis`'s clock, with uuids `…0001`, `…0002` … in the order they are asked for, and a fixed access lifetime. */
export function fakeEnv(fake: FakeRedis, options: { accessTtlSeconds?: number; uuidStart?: number } = {}): SessionEnv {
  let counter = options.uuidStart ?? 0

  return {
    now: () => fake.now,
    uuid: () => `00000000-0000-4000-8000-${String((counter += 1)).padStart(12, '0')}`,
    accessTtlSeconds: () => options.accessTtlSeconds ?? 3600
  }
}

/** A view of `target` with some members replaced: for the one reply a test needs to bend (a TTL of 0, say) while the rest stays real. */
export function withOverrides<T extends object>(target: T, overrides: Record<string, unknown>): T {
  return new Proxy(target, {
    get(object, property) {
      if (typeof property === 'string' && property in overrides) return overrides[property]

      const member: unknown = Reflect.get(object, property)

      return typeof member === 'function' ? (member as (...args: unknown[]) => unknown).bind(object) : member
    }
  })
}
