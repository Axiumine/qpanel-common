import { createHash, timingSafeEqual } from 'node:crypto'

/** SHA-256 of `value` as raw bytes. The only `createHash` call in this package: every digest goes through it. */
function sha256(value: string | Buffer): Buffer {
  return createHash('sha256').update(value).digest()
}

/**
 * SHA-256 of `value`, lower-case hex. It exists so that a credential never has to be stored: a Redis key built from
 * the digest of a token names no credential, and a dump of the store is a list of digests.
 *
 * ⚠️ **It does not normalise, trim or lower-case.** `A@x.it` and `a@x.it` are two digests. Normalisation belongs to the
 * caller that also decides what a value means.
 *
 * ⚠️ **Pseudonymisation, not anonymisation.** A digest of a guessable value (an email, an address) is recoverable by
 * dictionary attack against whoever holds the dump. A digest of a 128-bit random token is not.
 */
export function sha256Hex(value: string): string {
  return sha256(value).toString('hex')
}

/**
 * The key body of a session token: the digest of the **prefixed** token (`access:<uuid>` or `refresh:<uuid>`, never the
 * bare uuid). The prefix is what tells an access hash from a refresh hash, so it belongs inside the digest. Hashing the
 * bare uuid names a key that never exists, and nothing ever authenticates.
 */
export function hashSessionToken(prefixedToken: string): string {
  return sha256Hex(prefixedToken)
}

/**
 * Compares two strings without leaking how long a common prefix they share: both are digested first, so the comparison
 * runs over two 32-byte values whatever the operands were.
 *
 * ⚠️ The strings are digested as UTF-16 code units, not as UTF-8: UTF-8 writes every lone surrogate as the replacement
 * character, so `'\ud800'` and `'\ufffd'` would be equal, and so would two different lone surrogates.
 */
export function constantTimeEquals(a: string, b: string): boolean {
  return timingSafeEqual(sha256(Buffer.from(a, 'utf16le')), sha256(Buffer.from(b, 'utf16le')))
}
