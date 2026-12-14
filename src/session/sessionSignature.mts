import { createPrivateKey, createPublicKey, hkdfSync, type KeyObject, sign, verify } from 'node:crypto'

import { SessionInputError } from './errors.mjs'
import { KEYGRIP_KEK_BYTES } from './keygrip.mjs'

/**
 * The signature on a session hash (S-01, ADR-053). A session is a Redis hash; whoever can write Redis (its password crosses the LAN, and
 * it is in the services' environment) could write a hash of their own and be the admin. Each session hash therefore carries an Ed25519
 * signature, made with a key that is **not in Redis**, and a hash without a valid signature is no session.
 *
 * - **Two keys, so that reading is not writing.** The private key is derived from `KEYGRIP_KEK`, which the services that write a session
 *   already hold (the public one at login, the refresh one at rotation). The public key is plain text, `SESSION_VERIFY_KEY`, and is all the
 *   services that only read a session (the resource and logout services) are given: a compromise of one of them yields no way to
 *   write a session, which a shared secret (an HMAC) would have handed to every reader.
 * - **The signature covers every field and the Redis key.** A valid hash copied to a key the attacker chose (the digest of a token they
 *   hold) fails the check, because the key is part of what was signed; so does a hash with one field changed, added or removed.
 * - **The message is JSON of `[context, key, [[name, value], ...]]`, the pairs in the default sort order**: unambiguous (a value cannot
 *   slide into the next field) and independent of the order Redis answers in.
 * - **A hash with no valid signature is a miss**, which is every session minted before 0.15.0 and every hash written by hand: the admin
 *   logs in again once.
 * - **What it does not do**: it does not stop a Redis writer from *deleting* a session, a tombstone or a counter (an outage, not a
 *   forgery; ADR-016), and it does not sign the other records of the keyspace (a rate-limit counter, a pending email change); the
 *   ADR says what each of them gives an attacker.
 */

/** The field of a session hash that holds the signature. A claim cannot be named like this: `seal` refuses it. */
export const SESSION_SIGNATURE_FIELD = 'sig'

/** Bytes of an Ed25519 public key as `SESSION_VERIFY_KEY` writes them (base64). */
export const SESSION_VERIFY_KEY_BYTES = 32

/** The HKDF `info`: this key is for signing sessions and for nothing else, so the same KEK can never give another use the same key. */
const SESSION_SIGNATURE_INFO = 'qpanel/session-signature/v1'

/** The first element of what is signed, so a signature made for another purpose with the same key could never be taken for this one. */
const SESSION_SIGNATURE_CONTEXT = 'qpanel-session-signature-v1'

/** An Ed25519 signature as this package writes it: 64 bytes, lower-case hex. */
const SIGNATURE_PATTERN = /^[0-9a-f]{128}$/

/** What turns the 32 bytes of a seed into a PKCS#8 private key, and the 32 bytes of a public key into an SPKI one (RFC 8410). */
const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex')
const SPKI_ED25519_PREFIX = Buffer.from('302a300506032b6570032100', 'hex')

/** Reads sessions: opens a stored hash, with the public key. */
export interface SessionVerifier {
  /** The fields of a stored hash without the signature, or `{}` when it has none or it does not match the key and the fields. */
  open(redisKey: string, stored: Readonly<Record<string, string>>): Record<string, string>
}

/** Writes sessions too: seals a hash, with the private key. Only a service that creates or rotates a session holds one. */
export interface SessionSigner extends SessionVerifier {
  /** The fields to write: `fields` and their signature. Throws `SessionInputError` when a field is already named `sig`. */
  seal(redisKey: string, fields: Readonly<Record<string, string>>): Record<string, string>
}

function messageOf(redisKey: string, fields: Readonly<Record<string, string>>): Buffer {
  // Names are unique, so the default order of the pairs is a total order: the message does not depend on the order Redis answers in.
  const pairs = Object.entries(fields).sort()

  return Buffer.from(JSON.stringify([SESSION_SIGNATURE_CONTEXT, redisKey, pairs]))
}

function verifierOf(publicKey: KeyObject): SessionVerifier {
  return {
    open(redisKey, stored) {
      const { [SESSION_SIGNATURE_FIELD]: signature, ...fields } = stored

      return signature !== undefined &&
        SIGNATURE_PATTERN.test(signature) &&
        verify(null, messageOf(redisKey, fields), publicKey, Buffer.from(signature, 'hex'))
        ? fields
        : {}
    }
  }
}

/** The raw 32 bytes of a public key, base64: what goes into `SESSION_VERIFY_KEY`. */
function textOf(publicKey: KeyObject): string {
  return publicKey.export({ format: 'der', type: 'spki' }).subarray(SPKI_ED25519_PREFIX.length).toString('base64')
}

/**
 * The reading half, from `SESSION_VERIFY_KEY` (base64 of the 32 bytes of the public key, canonical: what `sessionVerifyKeyOf` prints).
 * Throws `SessionInputError`, with no part of the value, for anything else.
 */
export function createSessionVerifier(verifyKey: string): SessionVerifier {
  const raw = Buffer.from(verifyKey, 'base64')

  if (raw.length !== SESSION_VERIFY_KEY_BYTES || raw.toString('base64') !== verifyKey) {
    throw new SessionInputError('SESSION_VERIFY_KEY is not base64 of 32 bytes')
  }

  return verifierOf(createPublicKey({ key: Buffer.concat([SPKI_ED25519_PREFIX, raw]), format: 'der', type: 'spki' }))
}

function privateKeyOf(kek: Buffer): KeyObject {
  if (kek.length !== KEYGRIP_KEK_BYTES) throw new SessionInputError('The key encryption key must be 32 bytes')

  const seed = Buffer.from(hkdfSync('sha256', kek, Buffer.alloc(0), SESSION_SIGNATURE_INFO, 32))

  return createPrivateKey({ key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]), format: 'der', type: 'pkcs8' })
}

/**
 * The key a session is signed with, derived from the decoded `KEYGRIP_KEK` (`readKek` decodes it): HKDF-SHA-256 of the KEK, no salt, `info`
 * `qpanel/session-signature/v1`, the 32 bytes of an Ed25519 seed.
 *
 * ⚠️ **A different KEK gives a different key**, so a KEK change ends every session (the Keygrip record has to be seeded again with it
 * anyway), and the services that only read have to be given the new `SESSION_VERIFY_KEY`. Throws `SessionInputError`, with no part of
 * the value, for anything but 32 bytes.
 */
export function deriveSessionSigner(kek: Buffer): SessionSigner {
  const privateKey = privateKeyOf(kek)

  return {
    ...verifierOf(createPublicKey(privateKey)),
    seal(redisKey, fields) {
      if (SESSION_SIGNATURE_FIELD in fields) throw new SessionInputError('A session field cannot be named sig')

      return { ...fields, [SESSION_SIGNATURE_FIELD]: sign(null, messageOf(redisKey, fields), privateKey).toString('hex') }
    }
  }
}

/** The public key of the KEK, as `SESSION_VERIFY_KEY` writes it: what the services that only read a session are given. Not a secret. */
export function sessionVerifyKeyOf(kek: Buffer): string {
  return textOf(createPublicKey(privateKeyOf(kek)))
}
