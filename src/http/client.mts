import { isIP } from 'node:net'

/** The longest `User-Agent` the audit trail keeps: a browser sends a few hundred bytes, and an attacker any number. */
export const USER_AGENT_MAX_LENGTH = 512

/** Who is calling, as far as the rate limits and the audit trail need to know. */
export interface ClientInfo {
  /** A valid IPv4 or IPv6 address, or `null`: it goes into an `inet` column, which refuses anything else. */
  readonly ip: string | null
  readonly userAgent: string | null
}

/**
 * The address as an `inet` column and a rate-limit bucket want it: an IPv4-mapped IPv6 address (`::ffff:192.0.2.5`, which
 * is how a dual-stack socket reports an IPv4 client) is written as the IPv4 address, a zone id (`fe80::1%eth0`) is dropped,
 * and anything that is not an address is `null`.
 */
export function normalizeIp(raw: string): string | null {
  const zone = raw.indexOf('%')
  const unzoned = zone === -1 ? raw : raw.slice(0, zone)
  const address = unzoned.toLowerCase().startsWith('::ffff:') && isIP(unzoned.slice(7)) === 4 ? unzoned.slice(7) : unzoned

  return isIP(address) === 0 ? null : address
}

/** `ip` is `ctx.ip` (with `TRUST_PROXY=1`, the address nginx saw) and `userAgent` is the `User-Agent` header, `''` when absent. */
export function describeClient(ip: string, userAgent: string): ClientInfo {
  return { ip: normalizeIp(ip), userAgent: userAgent === '' ? null : userAgent.slice(0, USER_AGENT_MAX_LENGTH) }
}
