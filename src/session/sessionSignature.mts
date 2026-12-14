import { createPrivateKey, createPublicKey, type KeyObject, sign, verify } from 'node:crypto'

import { SessionInputError } from './errors.mjs'

/**
 * The signature on a session hash (S-01, ADR-053). A session is a Redis hash; whoever can write Redis (its password crosses the LAN, and
 * it is in the services' environment) could write a hash of their own and be the admin. Each session hash therefore carries an Ed25519
 * signature, made with a key that is **not in Redis**, and a hash without a valid signature is no session.
 *
 * - **Two keys, so that reading is not writing.** The private key, `SESSION_SIGNING_KEY` (base64 of a 32-byte Ed25519 seed, made once with
 *   `openssl rand -base64 32`), is held by the two services that write a session: the public one at login, the refresh one at rotation. The
 *   public key, `SESSION_VERIFY_KEY`, is plain text, and is all the services that only read a session (the resource and logout services)
 *   are given: a compromise of one of them yields no way to write a session, which a shared secret (an HMAC, or a key derived from the
 *   `KEYGRIP_KEK` the logout service holds to read its cookie) would have handed to every reader.
 * - **The signature covers every field and the Redis key.** A valid hash copied to a key the attacker chose (the digest of a token they
 *   hold) fails the check, because the key is part of what was signed; so does a hash with one field changed, added or removed.
 * - **The message is JSON of `[context, key, [[name, value], ...]]`, the pairs in the default sort order**: unambiguous (a value cannot
 *   slide into the next field) and independent of the order Redis answers in.
 * - **A hash with no valid signature is a miss**, which is every session minted before 0.15.0 and every hash written by hand: the admin
 *   logs in again once. A signature is canonical: 64 bytes as 128 lower-case hex digits, and nothing else is read.
 * - **What it does not do**: it does not stop a Redis writer from *deleting* a session, a tombstone or a counter (an outage, not a
 *   forgery; ADR-016), and it does not sign the other records of the keyspace (a rate-limit counter, a pending email change); the
 *   ADR says what each of them gives an attacker.
 */

/** The field of a session hash that holds the signature. A claim cannot be named like this: `seal` refuses it. */
export const SESSION_SIGNATURE_FIELD = 'sig'

/** Bytes of an Ed25519 seed (`SESSION_SIGNING_KEY`) and of a public key (`SESSION_VERIFY_KEY`), each written as base64. */
export const SESSION_KEY_BYTES = 32

/** Bytes of an Ed25519 signature. */
const SIGNATURE_BYTES = 64

/** The first element of what is signed, so a signature made for another purpose with the same key could never be taken for this one. */
const SESSION_SIGNATURE_CONTEXT = 'qpanel-session-signature-v1'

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
      // `Buffer.from` reads hex leniently (it stops at the first character that is not a digit, and takes upper case): what it read is
      // written back and has to be the text it came from, 64 bytes, or the hash is no session. `String` turns a missing field into text no
      // signature is.
      const bytes = Buffer.from(String(signature), 'hex')

      return bytes.length === SIGNATURE_BYTES &&
        bytes.toString('hex') === signature &&
        verify(null, messageOf(redisKey, fields), publicKey, bytes)
        ? fields
        : {}
    }
  }
}

/** The raw 32 bytes of a public key, base64: what goes into `SESSION_VERIFY_KEY`. */
function textOf(publicKey: KeyObject): string {
  return publicKey.export({ format: 'der', type: 'spki' }).subarray(SPKI_ED25519_PREFIX.length).toString('base64')
}

/** The 32 bytes of a key as base64 text, canonical: what `openssl rand -base64 32` and `sessionVerifyKeyOf` write. Throws with no part of the value. */
function keyBytes(text: string, name: string): Buffer {
  const raw = Buffer.from(text, 'base64')

  if (raw.length !== SESSION_KEY_BYTES || raw.toString('base64') !== text)
    throw new SessionInputError(`${name} is not base64 of 32 bytes`)

  return raw
}

/**
 * The reading half, from `SESSION_VERIFY_KEY` (base64 of the 32 bytes of the public key, canonical: what `sessionVerifyKeyOf` prints).
 * Throws `SessionInputError`, with no part of the value, for anything else.
 */
export function createSessionVerifier(verifyKey: string): SessionVerifier {
  const raw = keyBytes(verifyKey, 'SESSION_VERIFY_KEY')

  return verifierOf(createPublicKey({ key: Buffer.concat([SPKI_ED25519_PREFIX, raw]), format: 'der', type: 'spki' }))
}

function privateKeyOf(signingKey: string): KeyObject {
  return createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, keyBytes(signingKey, 'SESSION_SIGNING_KEY')]),
    format: 'der',
    type: 'pkcs8'
  })
}

/**
 * The writing half, from `SESSION_SIGNING_KEY`: base64 of 32 random bytes, the seed of an Ed25519 key. It is a secret, held by the
 * services that create or rotate a session and by no other, and it is **independent of every other key** (the `KEYGRIP_KEK` of the
 * cookies, the master key): a service that holds those and not this one cannot write a session.
 *
 * ⚠️ **A different key gives different signatures**, so a change of it ends every session, and the services that only read have to be given
 * the new `SESSION_VERIFY_KEY`. Throws `SessionInputError`, with no part of the value, for anything but base64 of 32 bytes.
 */
export function createSessionSigner(signingKey: string): SessionSigner {
  const privateKey = privateKeyOf(signingKey)

  return {
    ...verifierOf(createPublicKey(privateKey)),
    seal(redisKey, fields) {
      if (SESSION_SIGNATURE_FIELD in fields) throw new SessionInputError('A session field cannot be named sig')

      return { ...fields, [SESSION_SIGNATURE_FIELD]: sign(null, messageOf(redisKey, fields), privateKey).toString('hex') }
    }
  }
}

/** The public key of a signing key, as `SESSION_VERIFY_KEY` writes it: what the services that only read a session are given. Not a secret. */
export function sessionVerifyKeyOf(signingKey: string): string {
  return textOf(createPublicKey(privateKeyOf(signingKey)))
}
