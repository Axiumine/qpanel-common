import { describe, expect, it } from 'vitest'

import { defaultNodePort, defaultServerAddress, type ServerAddresses } from '../src/connection/defaults.mts'
import { DB_ENGINES } from '../src/db/schema.mts'

const NONE: ServerAddresses = { privateIpv4: [], privateIpv6: [], publicIpv4: [], publicIpv6: [], floatingIps: [] }

describe('defaultNodePort', () => {
  it('is the port of the engine, whatever the role', () => {
    expect(DB_ENGINES.map((engine) => [engine, defaultNodePort(engine, null)])).toEqual([
      ['mongodb', 27017],
      ['redis', 6379],
      ['postgres', 5432],
      ['mysql', 3306],
      ['neo4j', 7687],
      ['qdrant', 6333]
    ])
    expect(defaultNodePort('redis', 'data')).toBe(6379)
  })

  it('is 26379 for a Redis Sentinel, and only there', () => {
    expect(defaultNodePort('redis', 'sentinel')).toBe(26379)
    expect(defaultNodePort('postgres', 'sentinel')).toBe(5432)
  })
})

describe('defaultServerAddress', () => {
  const lists = ['privateIpv4', 'publicIpv4', 'privateIpv6', 'publicIpv6', 'floatingIps'] as const

  it.each(lists.map((list, index) => [list, index] as const))(
    'takes the first of %s when no list before it has one',
    (list, index) => {
      const after = Object.fromEntries(lists.slice(index).map((name) => [name, [`${name}-1`, `${name}-2`]]))

      expect(defaultServerAddress({ ...NONE, ...after })).toBe(`${list}-1`)
    }
  )

  it('passes over an address with a prefix length, a network nothing connects to', () => {
    expect(defaultServerAddress({ ...NONE, publicIpv6: ['2001:db8:1::/64', '2001:db8::1'] })).toBe('2001:db8::1')
    expect(defaultServerAddress({ ...NONE, publicIpv6: ['2001:db8::/64'], floatingIps: ['192.0.2.9'] })).toBe('192.0.2.9')
    expect(defaultServerAddress({ ...NONE, publicIpv6: ['2001:db8::/64'] })).toBeNull()
  })

  it('is null for a server with no address', () => {
    expect(defaultServerAddress(NONE)).toBeNull()
  })
})
