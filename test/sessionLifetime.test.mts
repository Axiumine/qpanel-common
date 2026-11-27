import { describe, expect, it } from 'vitest'

import {
  ACCESS_TOKEN_MAX_SECONDS,
  ACCESS_TOKEN_MIN_SECONDS,
  accessTokenTtlSeconds,
  GRACE_SECONDS,
  MILLISECONDS_PER_DAY,
  resolveSessionCapDays,
  SESSION_CAP_DAYS_DEFAULT,
  SESSION_CAP_DAYS_REMEMBERED,
  SESSION_INDEX_TTL_SECONDS,
  sessionCapDeadline,
  sessionCapRemainingSeconds
} from '../src/session/lifetime.mts'

describe('constants', () => {
  it('holds the lifetimes the platform decided', () => {
    expect(SESSION_CAP_DAYS_DEFAULT).toBe(1)
    expect(SESSION_CAP_DAYS_REMEMBERED).toBe(30)
    expect(GRACE_SECONDS).toBe(10)
    expect(ACCESS_TOKEN_MIN_SECONDS).toBe(1800)
    expect(ACCESS_TOKEN_MAX_SECONDS).toBe(5400)
    expect(MILLISECONDS_PER_DAY).toBe(86_400_000)
    expect(SESSION_INDEX_TTL_SECONDS).toBe(2_592_000)
  })
})

describe('accessTokenTtlSeconds', () => {
  it('asks for the closed range 30 to 90 minutes, as the half-open range [min, max + 1)', () => {
    const asked: [number, number][] = []

    const value = accessTokenTtlSeconds((min, max) => {
      asked.push([min, max])

      return 4242
    })

    expect(asked).toEqual([[1800, 5401]])
    expect(value).toBe(4242)
  })

  it('draws whole seconds inside the range with the system source', () => {
    for (let i = 0; i < 200; i++) {
      const value = accessTokenTtlSeconds()

      expect(Number.isInteger(value)).toBe(true)
      expect(value).toBeGreaterThanOrEqual(1800)
      expect(value).toBeLessThanOrEqual(5400)
    }
  })
})

describe('resolveSessionCapDays', () => {
  it('buys the long cap with the boolean true and nothing else', () => {
    expect(resolveSessionCapDays(true)).toBe(30)
    expect(resolveSessionCapDays(false)).toBe(1)
    expect(resolveSessionCapDays('true')).toBe(1)
    expect(resolveSessionCapDays(1)).toBe(1)
    expect(resolveSessionCapDays(null)).toBe(1)
    expect(resolveSessionCapDays(undefined)).toBe(1)
  })
})

describe('sessionCapDeadline', () => {
  it('is the login instant plus the cap in days, in milliseconds', () => {
    expect(sessionCapDeadline('1000', '2')).toBe(1000 + 2 * 86_400_000)
    expect(sessionCapDeadline('0', '30')).toBe(2_592_000_000)
  })
})

describe('sessionCapRemainingSeconds', () => {
  const login = '1000000'
  const cap = '1'
  const deadline = 1_000_000 + 86_400_000

  it('is the exact remainder in seconds when it is whole', () => {
    expect(sessionCapRemainingSeconds(login, cap, 1_000_000)).toBe(86_400)
    expect(sessionCapRemainingSeconds(login, cap, deadline - 5000)).toBe(5)
  })

  it('rounds up, never down', () => {
    expect(sessionCapRemainingSeconds(login, cap, deadline - 1500)).toBe(2)
    expect(sessionCapRemainingSeconds(login, cap, deadline - 1001)).toBe(2)
    expect(sessionCapRemainingSeconds(login, cap, deadline - 1)).toBe(1)
    expect(sessionCapRemainingSeconds(login, cap, 1_000_000 - 1)).toBe(86_401)
  })

  it('is never below one, at the deadline or after it', () => {
    expect(sessionCapRemainingSeconds(login, cap, deadline)).toBe(1)
    expect(sessionCapRemainingSeconds(login, cap, deadline + 1)).toBe(1)
    expect(sessionCapRemainingSeconds(login, cap, deadline + 999_999_999)).toBe(1)
  })
})
