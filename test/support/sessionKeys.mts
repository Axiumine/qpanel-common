import { createSessionSigner, createSessionVerifier, sessionVerifyKeyOf } from '../../src/session/sessionSignature.mts'

/** What a service that creates or rotates a session is given as `SESSION_SIGNING_KEY`: base64 of 32 bytes. */
export const TEST_SIGNING_KEY = Buffer.alloc(32, 7).toString('base64')

/** What it holds: it signs, and opens what it signed. */
export const TEST_SIGNER = createSessionSigner(TEST_SIGNING_KEY)

/** What a service that only reads a session is given as `SESSION_VERIFY_KEY`: the public key, plain text. */
export const TEST_VERIFY_KEY = sessionVerifyKeyOf(TEST_SIGNING_KEY)
export const TEST_VERIFIER = createSessionVerifier(TEST_VERIFY_KEY)

/** A second signer, for the tests that prove a hash signed with another key is refused. */
export const OTHER_SIGNER = createSessionSigner(Buffer.alloc(32, 9).toString('base64'))

/** Seeds a session hash as a service wrote it: with its signature. A hash seeded with `seedHash` has none, which is what a forgery looks like. */
export function seedSealed(
  fake: { seedHash(key: string, value: Record<string, string>, ttlSeconds?: number): void },
  key: string,
  fields: Record<string, string>,
  ttlSeconds?: number
): void {
  fake.seedHash(key, TEST_SIGNER.seal(key, fields), ttlSeconds)
}

/** A stored session hash as a service reads it: opened with the tests' key, `undefined` when there is none, and `{}` when it is not signed. */
export function unsealed(
  fake: { hash(key: string): Record<string, string> | undefined },
  key: string
): Record<string, string> | undefined {
  const stored = fake.hash(key)

  return stored === undefined ? undefined : TEST_SIGNER.open(key, stored)
}
