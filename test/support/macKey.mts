import { createSessionSigner, deriveSessionMacKey } from '../../src/session/sessionMac.mts'

/** The key the tests seal sessions with: derived from a fixed KEK, as a service derives it from its `KEYGRIP_KEK`. */
export const TEST_MAC_KEY = deriveSessionMacKey(Buffer.alloc(32, 7))

/** A second key, for the tests that prove a hash sealed under another key is refused. */
export const OTHER_MAC_KEY = deriveSessionMacKey(Buffer.alloc(32, 9))

/** Signs and opens as the tests' keyspaces do (`createKeyspace(prefix, TEST_MAC_KEY).signer`). */
export const TEST_SIGNER = createSessionSigner(TEST_MAC_KEY)

/** Seeds a session hash as a service wrote it: with its seal. A hash seeded with `seedHash` has none, which is what a forgery looks like. */
export function seedSealed(
  fake: { seedHash(key: string, value: Record<string, string>, ttlSeconds?: number): void },
  key: string,
  fields: Record<string, string>,
  ttlSeconds?: number
): void {
  fake.seedHash(key, TEST_SIGNER.seal(key, fields), ttlSeconds)
}

/** A stored session hash as a service reads it: opened with the tests' key, `undefined` when there is none, and `{}` when it is not sealed. */
export function unsealed(
  fake: { hash(key: string): Record<string, string> | undefined },
  key: string
): Record<string, string> | undefined {
  const stored = fake.hash(key)

  return stored === undefined ? undefined : TEST_SIGNER.open(key, stored)
}
