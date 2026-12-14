import { createSessionVerifier, deriveSessionSigner, sessionVerifyKeyOf } from '../../src/session/sessionSignature.mts'

/** The KEK the tests derive their session keys from, as a service derives them from its `KEYGRIP_KEK`. */
export const TEST_KEK = Buffer.alloc(32, 7)

/** What a service that creates or rotates a session holds: `deriveSessionSigner(readKek(KEYGRIP_KEK))`. */
export const TEST_SIGNER = deriveSessionSigner(TEST_KEK)

/** What a service that only reads a session holds: the public key of the KEK, as `SESSION_VERIFY_KEY` writes it. */
export const TEST_VERIFY_KEY = sessionVerifyKeyOf(TEST_KEK)
export const TEST_VERIFIER = createSessionVerifier(TEST_VERIFY_KEY)

/** A second signer, for the tests that prove a hash signed with another key is refused. */
export const OTHER_SIGNER = deriveSessionSigner(Buffer.alloc(32, 9))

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
