import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

import { describe, expect, it } from 'vitest'

// Repo root, resolved relative to this test file (not process.cwd()).
const root = fileURLToPath(new URL('../../', import.meta.url))

type Cipher = typeof import('../../src/encryption/secretCipher.mts')
type Ring = typeof import('../../src/encryption/masterKeyRing.mts')

const loadCipher = async (): Promise<Cipher> =>
  (await import(pathToFileURL(join(root, 'dist/encryption/secretCipher.mjs')).href)) as Cipher
const loadRing = async (): Promise<Ring> =>
  (await import(pathToFileURL(join(root, 'dist/encryption/masterKeyRing.mjs')).href)) as Ring

describe('dist smoke: encryption', () => {
  it('encrypts, rotates and decrypts through the built files only', async () => {
    const { decryptSecret, encryptSecret, rewrapSecret, SecretDecryptionError } = await loadCipher()
    const { addMasterKeyVersion, parseMasterKeyRing, serializeMasterKeyRing } = await loadRing()
    const id = '0b8f2f3e-6f1d-4c1e-9a53-2d4f6a7b8c9d'
    const binding = { id, purpose: 'db_account.password' } as const

    const ring1 = addMasterKeyVersion({ current: 0, keys: new Map() })
    const row = encryptSecret(ring1, { ...binding, plaintext: 'built and shipped' })
    const ring2 = parseMasterKeyRing(serializeMasterKeyRing(addMasterKeyVersion(ring1)))
    const rotated = { ...row, ...rewrapSecret(ring2, binding, row) }

    expect(decryptSecret(ring1, binding, row)).toBe('built and shipped')
    expect(decryptSecret(ring2, binding, rotated)).toBe('built and shipped')
    expect(() => decryptSecret(ring2, { ...binding, id: '7c9e6679-7425-40de-944b-e07fc1f90ae7' }, rotated)).toThrow(
      SecretDecryptionError
    )
  })
})
