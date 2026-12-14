import { createHmac, hkdfSync } from 'node:crypto'

import { constantTimeEquals } from './digest.mjs'
import { SessionInputError } from './errors.mjs'
import { KEYGRIP_KEK_BYTES } from './keygrip.mjs'

/**
 * The seal on a session hash (S-01, ADR-050). A session is a Redis hash; whoever can write Redis (its password crosses the LAN, and it
 * is in the services' environment) could write a hash of their own and be the admin. The seal is an HMAC over the hash, made with a key
 * that is **not in Redis**: the four services derive it from `KEYGRIP_KEK`, which they already hold and which is never written there.
 * A hash that carries no valid seal is no session.
 *
 * - **The seal covers every field and the Redis key it sits under.** A valid hash copied to a key the attacker chose (the digest of a
 *   token they hold) fails the check, because the key is part of what was sealed; so does a hash with one field changed, added or
 *   removed, and a hash of the other kind (an access hash under a refresh key).
 * - **The encoding is JSON of `[context, key, [[name, value], ...]]`, the pairs in the default sort order**: unambiguous (a value cannot
 *   slide into the next field) and independent of the order Redis answers in.
 * - **The seal is compared in constant time.**
 * - **A hash with no seal, which is every session minted before 0.13.0, is no session**: the admin logs in again once.
 * - **What it does not do**: it does not stop a Redis writer from *deleting* a session, a tombstone or a counter (an outage, not a
 *   forgery; ADR-016), and it does not seal the other records of the keyspace (a rate-limit counter, a pending email change); the ADR
 *   says what each of them gives an attacker.
 */

/** The field of a session hash that holds the seal. A claim cannot be named like this: `seal` refuses it. */
export const SESSION_MAC_FIELD = 'mac'

/** Bytes of the derived key: an HMAC-SHA-256 key of the size of its output. */
export const SESSION_MAC_KEY_BYTES = 32

/** The HKDF `info`: this key is for sealing sessions and for nothing else, so the same KEK can never give another use the same key. */
const SESSION_MAC_INFO = 'qpanel/session-mac/v1'

/** The first element of what is sealed, so a seal made for another purpose with the same key could never be taken for this one. */
const SESSION_MAC_CONTEXT = 'qpanel-session-mac-v1'

/**
 * The key a session is sealed with, derived from the decoded `KEYGRIP_KEK` (`readKek` decodes it). HKDF-SHA-256 with a fixed `info`,
 * no salt: the KEK is 32 random bytes already, and a salt would be one more value for the four services to agree on.
 *
 * ⚠️ **A different KEK gives a different key**, so a KEK change ends every session (the Keygrip record has to be seeded again with it
 * anyway). Throws `SessionInputError`, with no part of the value, for anything but 32 bytes.
 */
export function deriveSessionMacKey(kek: Buffer): Buffer {
  if (kek.length !== KEYGRIP_KEK_BYTES) throw new SessionInputError('The key encryption key must be 32 bytes')

  return Buffer.from(hkdfSync('sha256', kek, Buffer.alloc(0), SESSION_MAC_INFO, SESSION_MAC_KEY_BYTES))
}

/** Seals the hash a session is written as, and opens the hash a session is read as. */
export interface SessionSigner {
  /** The fields to write: `fields` and their seal. Throws `SessionInputError` when a field is already named `mac`. */
  seal(redisKey: string, fields: Readonly<Record<string, string>>): Record<string, string>
  /** The fields of a stored hash without the seal, or `{}` when it has none or it does not match the key and the fields. */
  open(redisKey: string, stored: Readonly<Record<string, string>>): Record<string, string>
}

export function createSessionSigner(macKey: Buffer): SessionSigner {
  if (macKey.length !== SESSION_MAC_KEY_BYTES) throw new SessionInputError('The session MAC key must be 32 bytes')

  const sealOf = (redisKey: string, fields: Readonly<Record<string, string>>): string => {
    // Names are unique, so the default order of the pairs is a total order: the seal does not depend on the order Redis answers in.
    const pairs = Object.entries(fields).sort()

    return createHmac('sha256', macKey)
      .update(JSON.stringify([SESSION_MAC_CONTEXT, redisKey, pairs]))
      .digest('hex')
  }

  return {
    seal(redisKey, fields) {
      if (SESSION_MAC_FIELD in fields) throw new SessionInputError('A session field cannot be named mac')

      return { ...fields, [SESSION_MAC_FIELD]: sealOf(redisKey, fields) }
    },
    open(redisKey, stored) {
      const { [SESSION_MAC_FIELD]: seal, ...fields } = stored

      return seal !== undefined && constantTimeEquals(seal, sealOf(redisKey, fields)) ? fields : {}
    }
  }
}
