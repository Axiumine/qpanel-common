import { describe, expect, it } from 'vitest'

import { describeClient, normalizeIp, USER_AGENT_MAX_LENGTH } from '../src/http/client.mts'

describe('normalizeIp', () => {
  it.each([
    ['an IPv4 address', '192.0.2.5', '192.0.2.5'],
    ['an IPv6 address', '2001:db8::1', '2001:db8::1'],
    ['an IPv4-mapped address', '::ffff:192.0.2.5', '192.0.2.5'],
    ['an IPv4-mapped address in capitals', '::FFFF:192.0.2.5', '192.0.2.5'],
    ['a mapped prefix before something that is not IPv4', '::ffff:2', '::ffff:2'],
    ['a zone id', 'fe80::1%eth0', 'fe80::1'],
    ['an address that only ends like a mapped one', '::abcd:192.0.2.5', '::abcd:192.0.2.5']
  ])('reads %s', (_label, raw, expected) => {
    expect(normalizeIp(raw)).toBe(expected)
  })

  it.each([
    ['a host name', 'example.test'],
    ['nothing', ''],
    ['a list', '192.0.2.5, 192.0.2.6']
  ])('answers null for %s', (_label, raw) => {
    expect(normalizeIp(raw)).toBeNull()
  })
})

describe('describeClient', () => {
  it('normalises the address and keeps the agent', () => {
    expect(describeClient('::ffff:192.0.2.5', 'Browser/1')).toEqual({ ip: '192.0.2.5', userAgent: 'Browser/1' })
  })

  it('answers null for a header that is absent and an address that is not one', () => {
    expect(describeClient('unknown', '')).toEqual({ ip: null, userAgent: null })
  })

  it('cuts an agent at 512 characters', () => {
    expect(USER_AGENT_MAX_LENGTH).toBe(512)
    expect(describeClient('192.0.2.5', 'a'.repeat(600)).userAgent).toBe('a'.repeat(512))
  })
})
