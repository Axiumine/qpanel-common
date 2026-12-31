import type { DbEngine } from '../db/schema.mjs'

/** The port a server of each engine listens on when its configuration names none. */
const ENGINE_PORTS: Readonly<Record<DbEngine, number>> = {
  mongodb: 27017,
  redis: 6379,
  postgres: 5432,
  mysql: 3306,
  neo4j: 7687,
  qdrant: 6333
}

/** A Redis Sentinel is a process of its own, on a port of its own. */
const SENTINEL_PORT = 26379

/**
 * The port a node of an instance listens on when none is written for it: its engine's, and the Sentinel's for a Redis node
 * whose role is `sentinel`.
 */
export function defaultNodePort(engine: DbEngine, nodeRole: string | null): number {
  return engine === 'redis' && nodeRole === 'sentinel' ? SENTINEL_PORT : ENGINE_PORTS[engine]
}

/** The address lists of a server, each in the order it was given. */
export interface ServerAddresses {
  readonly privateIpv4: readonly string[]
  readonly privateIpv6: readonly string[]
  readonly publicIpv4: readonly string[]
  readonly publicIpv6: readonly string[]
  readonly floatingIps: readonly string[]
}

/**
 * The address a node is reached at when none is written for it: the first of the server's private IPv4, public IPv4, private
 * IPv6, public IPv6 and floating addresses, in that order, or `null` for a server with none. A database is reached over the
 * private network where there is one, and a floating address comes last: it moves between servers, and a node does not. An
 * entry with a prefix length (`2001:db8::/64`, which a public IPv6 may carry) is a network: nothing connects to it.
 */
export function defaultServerAddress(server: ServerAddresses): string | null {
  const { privateIpv4, publicIpv4, privateIpv6, publicIpv6, floatingIps } = server

  return (
    [...privateIpv4, ...publicIpv4, ...privateIpv6, ...publicIpv6, ...floatingIps].find((address) => !address.includes('/')) ??
    null
  )
}
