import { createCipheriv, randomBytes } from 'node:crypto'

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { addMasterKeyVersion, MasterKeyError, type MasterKeyRing } from '../src/encryption/masterKeyRing.mts'
import {
  decryptSecret,
  type EncryptedSecret,
  encryptSecret,
  MAX_SECRET_PLAINTEXT_BYTES,
  rewrapSecret,
  SECRET_PURPOSES,
  SecretDecryptionError,
  SecretInputError,
  type SecretPurpose
} from '../src/encryption/secretCipher.mts'

const ID_A = '0b8f2f3e-6f1d-4c1e-9a53-2d4f6a7b8c9d'
const ID_B = '7c9e6679-7425-40de-944b-e07fc1f90ae7'
const DB: SecretPurpose = 'db_account.password'
const APP: SecretPurpose = 'app_database_user.password'
const DECRYPTION_MESSAGE = 'Secret could not be decrypted'

function ringOf(current: number, versions: number[] = [current]): MasterKeyRing {
  return { current, keys: new Map(versions.map((version) => [version, Buffer.alloc(32, version)])) }
}

/** A `random` that hands out the given buffers in order and records the sizes it was asked for. */
function scriptedRandom(...outputs: Buffer[]): { random: (size: number) => Buffer; sizes: number[] } {
  const sizes: number[] = []

  return {
    sizes,
    random: (size) => {
      sizes.push(size)

      const next = outputs.shift()

      if (next === undefined) throw new Error('scriptedRandom ran out of outputs')

      return next
    }
  }
}

function flipByte(buffer: Buffer, index: number): Buffer {
  const copy = Buffer.from(buffer)

  copy[index] = (copy[index] ?? 0) ^ 0xff

  return copy
}

function isZeroed(buffer: Buffer): boolean {
  return buffer.every((byte) => byte === 0)
}

function expectDecryptionError(action: () => unknown): void {
  let caught: unknown

  try {
    action()
  } catch (error) {
    caught = error
  }

  expect(caught).toBeInstanceOf(SecretDecryptionError)
  expect((caught as SecretDecryptionError).name).toBe('SecretDecryptionError')
  expect((caught as SecretDecryptionError).message).toBe(DECRYPTION_MESSAGE)
  expect((caught as SecretDecryptionError).cause).toBeUndefined()
}

function expectInputError(action: () => unknown, message: string): void {
  let caught: unknown

  try {
    action()
  } catch (error) {
    caught = error
  }

  expect(caught).toBeInstanceOf(SecretInputError)
  expect((caught as SecretInputError).name).toBe('SecretInputError')
  expect((caught as SecretInputError).message).toBe(message)
}

/**
 * ⚠️ A known answer, not a round trip. These vectors were computed once, outside this repo's code, with plain
 * `node:crypto` straight from the format in ADR-007: AES-256-GCM, the AAD a JSON array of the format tag, the layer,
 * the row id, the purpose (and the KEK version for the data key), and `wrappedDek = iv ‖ ciphertext ‖ tag`. A round
 * trip against `encryptSecret` would keep passing if both halves of the format moved together, which is the failure
 * that would strand every stored secret at the next deploy.
 *
 * KEK version n is thirty-two bytes of n; the data key is thirty-two bytes of 0xd1.
 */
const GOLDEN_PLAINTEXT = 'correct horse battery staple — çà ✓'
const GOLDEN_DEK = Buffer.alloc(32, 0xd1)
const GOLDEN_VALUE_IV = Buffer.alloc(12, 0xa1)
const GOLDEN_CIPHERTEXT = '2816c39ffa9fa756f778d214c9795a7ccccab1d0989c5e385319ecf99243c54b5e31fafb3bd04ecd6e'
const GOLDEN_TAG = 'b609240939c494b5fb03e7f26c556e46'
const GOLDEN_WRAPPED_V1 =
  'b1b1b1b1b1b1b1b1b1b1b1b170dc6c7b3dc57994f1b54332dd9e5d94bdb0c1fb8bb0f9eb07ca916f4db80c5edaa018502aa8590bdee0ef8c49f629da'
const GOLDEN_WRAPPED_V2 =
  'b2b2b2b2b2b2b2b2b2b2b2b2da3e715f17112383a9c313a2b2aff27c65703d87b1ea0c104a7973def0935c5e0eee9fb1567d583deaf8a14d0d85abb5'
const GOLDEN_WRAPPED_V2_REWRAPPED =
  'c3c3c3c3c3c3c3c3c3c3c3c34406e0292071a5d23e16a96967c62f5b627f0b96a9dec96bfded45ac99b7cb1369c2e30b8bc060f3fa6405de29fb50df'

function goldenRow(wrappedDek: string, keyVersion: number): EncryptedSecret {
  return {
    ciphertext: Buffer.from(GOLDEN_CIPHERTEXT, 'hex'),
    iv: GOLDEN_VALUE_IV,
    authTag: Buffer.from(GOLDEN_TAG, 'hex'),
    wrappedDek: Buffer.from(wrappedDek, 'hex'),
    keyVersion
  }
}

/** AES-256-GCM straight from `node:crypto`, for building rows `encryptSecret` would refuse to write. */
function gcm(key: Buffer, iv: Buffer, aad: string, plaintext: Buffer): { ciphertext: Buffer; tag: Buffer } {
  const cipher = createCipheriv('aes-256-gcm', key, iv)

  cipher.setAAD(Buffer.from(aad))

  return { ciphertext: Buffer.concat([cipher.update(plaintext), cipher.final()]), tag: cipher.getAuthTag() }
}

/**
 * A row that authenticates under `ringOf(1)` for `{ ID_A, DB }` but that no `encryptSecret` call would write: the value
 * is whatever bytes and the IV whatever length. It is what separates "refused because its shape is wrong" from "refused
 * because it failed to authenticate", which are the same error from outside: only a row that would otherwise decrypt
 * shows that the shape check is the one that refused it.
 */
function forgeRow(plaintext: Buffer, ivLength = 12): EncryptedSecret {
  const dek = Buffer.alloc(32, 0xcc)
  const iv = Buffer.alloc(ivLength, 0x5a)
  const wrapIv = Buffer.alloc(12, 0x6b)
  const value = gcm(dek, iv, JSON.stringify(['qpanel-secret-v1', 'value', ID_A, DB]), plaintext)
  const wrapped = gcm(Buffer.alloc(32, 1), wrapIv, JSON.stringify(['qpanel-secret-v1', 'dek', ID_A, DB, 1]), dek)

  return {
    ciphertext: value.ciphertext,
    iv,
    authTag: value.tag,
    wrappedDek: Buffer.concat([wrapIv, wrapped.ciphertext, wrapped.tag]),
    keyVersion: 1
  }
}

afterEach(() => {
  vi.restoreAllMocks()
})

describe('encryptSecret', () => {
  it('writes the documented format, byte for byte', () => {
    const { random, sizes } = scriptedRandom(Buffer.from(GOLDEN_DEK), Buffer.from(GOLDEN_VALUE_IV), Buffer.alloc(12, 0xb2))

    const row = encryptSecret(ringOf(2, [1, 2]), { id: ID_A, purpose: DB, plaintext: GOLDEN_PLAINTEXT }, random)

    expect(row.ciphertext.toString('hex')).toBe(GOLDEN_CIPHERTEXT)
    expect(row.iv.toString('hex')).toBe(GOLDEN_VALUE_IV.toString('hex'))
    expect(row.authTag.toString('hex')).toBe(GOLDEN_TAG)
    expect(row.wrappedDek.toString('hex')).toBe(GOLDEN_WRAPPED_V2)
    expect(row.keyVersion).toBe(2)
    expect(Object.keys(row).sort()).toEqual(['authTag', 'ciphertext', 'iv', 'keyVersion', 'wrappedDek'])
    expect(sizes).toEqual([32, 12, 12])
  })

  it('decrypts the documented format back', () => {
    expect(decryptSecret(ringOf(2, [1, 2]), { id: ID_A, purpose: DB }, goldenRow(GOLDEN_WRAPPED_V2, 2))).toBe(GOLDEN_PLAINTEXT)
    expect(decryptSecret(ringOf(2, [1, 2]), { id: ID_A, purpose: DB }, goldenRow(GOLDEN_WRAPPED_V1, 1))).toBe(GOLDEN_PLAINTEXT)
  })

  it('round-trips with the default random source', () => {
    const ring = ringOf(1)
    const row = encryptSecret(ring, { id: ID_A, purpose: DB, plaintext: 'hunter2' })

    expect(decryptSecret(ring, { id: ID_A, purpose: DB }, row)).toBe('hunter2')
    expect(row.iv).toHaveLength(12)
    expect(row.authTag).toHaveLength(16)
    expect(row.wrappedDek).toHaveLength(60)
    expect(row.ciphertext).toHaveLength(7)
    expect(row.keyVersion).toBe(1)
    expect(Buffer.isBuffer(row.ciphertext) && Buffer.isBuffer(row.iv) && Buffer.isBuffer(row.authTag)).toBe(true)
    expect(Buffer.isBuffer(row.wrappedDek)).toBe(true)
  })

  it('uses the current key version, not the highest or the first', () => {
    const ring = ringOf(2, [1, 2, 3])
    const row = encryptSecret(ring, { id: ID_A, purpose: APP, plaintext: 'x' })

    expect(row.keyVersion).toBe(2)
    expect(decryptSecret(ring, { id: ID_A, purpose: APP }, row)).toBe('x')
    expect(() =>
      decryptSecret({ current: 2, keys: new Map([[3, Buffer.alloc(32, 3)]]) }, { id: ID_A, purpose: APP }, row)
    ).toThrow(SecretDecryptionError)
  })

  it.each(SECRET_PURPOSES.map((purpose) => [purpose]))('round-trips for the purpose %s', (purpose) => {
    const ring = ringOf(1)
    const row = encryptSecret(ring, { id: ID_A, purpose, plaintext: 'p' })

    expect(decryptSecret(ring, { id: ID_A, purpose }, row)).toBe('p')
  })

  it('round-trips unicode, line breaks and NUL', () => {
    const ring = ringOf(1)

    for (const plaintext of ['pässwörd', '密码🔑', 'line1\nline2\r\n', 'a\u0000b', ' padded ', '😀'.repeat(100)]) {
      const row = encryptSecret(ring, { id: ID_A, purpose: DB, plaintext })

      expect(row.ciphertext).toHaveLength(Buffer.byteLength(plaintext))
      expect(decryptSecret(ring, { id: ID_A, purpose: DB }, row)).toBe(plaintext)
    }
  })

  it('accepts one byte and exactly 65536 bytes, counted in UTF-8', () => {
    const ring = ringOf(1)
    const multiByte = `${'€'.repeat(21845)}a`

    expect(MAX_SECRET_PLAINTEXT_BYTES).toBe(65536)
    expect(Buffer.byteLength(multiByte)).toBe(65536)

    for (const plaintext of ['a', 'a'.repeat(65536), multiByte]) {
      const row = encryptSecret(ring, { id: ID_A, purpose: DB, plaintext })

      expect(decryptSecret(ring, { id: ID_A, purpose: DB }, row)).toBe(plaintext)
    }
  })

  it('draws a fresh data key, value IV and wrap IV on every call', () => {
    const ring = ringOf(1)
    const input = { id: ID_A, purpose: DB, plaintext: 'same plaintext' }
    const first = encryptSecret(ring, input)
    const second = encryptSecret(ring, input)

    expect(first.iv.equals(second.iv)).toBe(false)
    expect(first.ciphertext.equals(second.ciphertext)).toBe(false)
    expect(first.wrappedDek.equals(second.wrappedDek)).toBe(false)
    expect(first.wrappedDek.subarray(0, 12).equals(second.wrappedDek.subarray(0, 12))).toBe(false)
  })

  it('never reuses a data key for two rows: the same ciphertext does not open under the other row’s key', () => {
    const ring = ringOf(1)
    const first = encryptSecret(ring, { id: ID_A, purpose: DB, plaintext: 'one' })
    const second = encryptSecret(ring, { id: ID_A, purpose: DB, plaintext: 'two' })

    expectDecryptionError(() => decryptSecret(ring, { id: ID_A, purpose: DB }, { ...first, wrappedDek: second.wrappedDek }))
  })

  it('does not keep or return the plaintext in any field', () => {
    const row = encryptSecret(ringOf(1), { id: ID_A, purpose: DB, plaintext: 'visible-needle-value' })

    for (const field of [row.ciphertext, row.iv, row.authTag, row.wrappedDek]) {
      expect(field.includes('visible-needle-value')).toBe(false)
    }
  })

  describe('validation', () => {
    const ring = ringOf(1)
    const ID_MESSAGE = 'Secret id must be a canonical lowercase UUID'
    const PURPOSE_MESSAGE = 'Secret purpose is not a known purpose'

    it.each([
      ['empty', ''],
      ['free text', 'not-a-uuid'],
      ['uppercase', ID_A.toUpperCase()],
      ['one uppercase digit', `${ID_A.slice(0, 35)}D`],
      ['urn prefix', `urn:uuid:${ID_A}`],
      ['braces', `{${ID_A}}`],
      ['no hyphens', ID_A.replaceAll('-', '')],
      ['trailing newline', `${ID_A}\n`],
      ['trailing space', `${ID_A} `],
      ['leading space', ` ${ID_A}`],
      ['trailing text', `${ID_A}0`],
      ['leading text', `0${ID_A}`],
      ['first group 9 digits', '0b8f2f3e0-6f1d-4c1e-9a53-2d4f6a7b8c9d'],
      ['first group 7 digits', '0b8f2f3-6f1d-4c1e-9a53-2d4f6a7b8c9d'],
      ['second group 5 digits', '0b8f2f3e-6f1d0-4c1e-9a53-2d4f6a7b8c9d'],
      ['second group 3 digits', '0b8f2f3e-6f1-4c1e-9a53-2d4f6a7b8c9d'],
      ['third group 5 digits', '0b8f2f3e-6f1d-4c1e0-9a53-2d4f6a7b8c9d'],
      ['third group 3 digits', '0b8f2f3e-6f1d-4c1-9a53-2d4f6a7b8c9d'],
      ['fourth group 5 digits', '0b8f2f3e-6f1d-4c1e-9a530-2d4f6a7b8c9d'],
      ['fourth group 3 digits', '0b8f2f3e-6f1d-4c1e-9a5-2d4f6a7b8c9d'],
      ['fifth group 13 digits', '0b8f2f3e-6f1d-4c1e-9a53-2d4f6a7b8c9d0'],
      ['fifth group 11 digits', '0b8f2f3e-6f1d-4c1e-9a53-2d4f6a7b8c9'],
      ['non-hex in first group', 'gb8f2f3e-6f1d-4c1e-9a53-2d4f6a7b8c9d'],
      ['non-hex ending first group', '0b8f2f3g-6f1d-4c1e-9a53-2d4f6a7b8c9d'],
      ['non-hex in second group', '0b8f2f3e-gf1d-4c1e-9a53-2d4f6a7b8c9d'],
      ['non-hex ending second group', '0b8f2f3e-6f1g-4c1e-9a53-2d4f6a7b8c9d'],
      ['non-hex in third group', '0b8f2f3e-6f1d-gc1e-9a53-2d4f6a7b8c9d'],
      ['non-hex ending third group', '0b8f2f3e-6f1d-4c1g-9a53-2d4f6a7b8c9d'],
      ['non-hex in fourth group', '0b8f2f3e-6f1d-4c1e-ga53-2d4f6a7b8c9d'],
      ['non-hex ending fourth group', '0b8f2f3e-6f1d-4c1e-9a5g-2d4f6a7b8c9d'],
      ['non-hex in fifth group', '0b8f2f3e-6f1d-4c1e-9a53-gd4f6a7b8c9d'],
      ['non-hex ending fifth group', '0b8f2f3e-6f1d-4c1e-9a53-2d4f6a7b8c9g'],
      ['wrong separator', '0b8f2f3e_6f1d_4c1e_9a53_2d4f6a7b8c9d'],
      ['a number', 12345 as unknown as string],
      ['undefined', undefined as unknown as string]
    ])('refuses an id that is %s', (_label, id) => {
      expectInputError(() => encryptSecret(ring, { id, purpose: DB, plaintext: 'x' }), ID_MESSAGE)
    })

    it('accepts any UUID version and the nil and max UUIDs, in canonical lowercase', () => {
      for (const id of [
        '00000000-0000-0000-0000-000000000000',
        'ffffffff-ffff-ffff-ffff-ffffffffffff',
        '018f3c1e-7b2a-7c3d-8e4f-0a1b2c3d4e5f',
        '6ba7b810-9dad-11d1-80b4-00c04fd430c8',
        'abcdef01-2345-6789-abcd-ef0123456789'
      ]) {
        const row = encryptSecret(ring, { id, purpose: DB, plaintext: 'x' })

        expect(decryptSecret(ring, { id, purpose: DB }, row)).toBe('x')
      }
    })

    it.each([
      ['empty', ''],
      ['unknown', 'other.password'],
      ['uppercase', 'DB_ACCOUNT.PASSWORD'],
      ['a prefix of a known one', 'db_account'],
      ['a known one with a suffix', 'db_account.password '],
      ['undefined', undefined as unknown as SecretPurpose],
      ['a number', 1 as unknown as SecretPurpose]
    ])('refuses a purpose that is %s', (_label, purpose) => {
      expectInputError(
        () => encryptSecret(ring, { id: ID_A, purpose: purpose as SecretPurpose, plaintext: 'x' }),
        PURPOSE_MESSAGE
      )
    })

    it('knows exactly the documented purposes', () => {
      expect([...SECRET_PURPOSES]).toEqual([
        'db_account.password',
        'app_database_user.password',
        'ssh_user.password',
        'ssh_user.otp',
        'ssh_key.private_key',
        'ssh_key.passphrase',
        'ssh_key.pin',
        'service_credential.secret',
        'ssh_identity.private_key',
        'ssh_identity.passphrase',
        'ssh_identity.pin',
        'datacenter_provider.password',
        'system_user.password'
      ])
    })

    it('refuses an empty plaintext', () => {
      expectInputError(() => encryptSecret(ring, { id: ID_A, purpose: DB, plaintext: '' }), 'Secret plaintext must not be empty')
    })

    it('refuses a plaintext over 65536 UTF-8 bytes, however it is made up', () => {
      const message = 'Secret plaintext must be at most 65536 bytes'

      expectInputError(() => encryptSecret(ring, { id: ID_A, purpose: DB, plaintext: 'a'.repeat(65537) }), message)
      expectInputError(() => encryptSecret(ring, { id: ID_A, purpose: DB, plaintext: `${'€'.repeat(21845)}aa` }), message)
      expectInputError(() => encryptSecret(ring, { id: ID_A, purpose: DB, plaintext: '€'.repeat(30000) }), message)
    })

    it.each([
      ['a number', 12345],
      ['undefined', undefined],
      ['null', null],
      ['a Buffer', Buffer.from('secret')],
      ['an array of strings', ['secret']]
    ])('refuses a plaintext that is %s', (_label, plaintext) => {
      expectInputError(
        () => encryptSecret(ring, { id: ID_A, purpose: DB, plaintext: plaintext as unknown as string }),
        'Secret plaintext must be a string'
      )
    })

    it.each([
      ['a lone high surrogate', 'ab\ud800cd'],
      ['a lone low surrogate', '\udc00'],
      ['a reversed pair', '\udc00\ud800']
    ])('refuses a plaintext holding %s, which would come back altered', (_label, plaintext) => {
      expectInputError(
        () => encryptSecret(ring, { id: ID_A, purpose: DB, plaintext }),
        'Secret plaintext must be well-formed Unicode text'
      )
    })

    it('checks the id before the purpose and the purpose before the plaintext', () => {
      expectInputError(
        () => encryptSecret(ring, { id: 'bad', purpose: 'bad' as SecretPurpose, plaintext: '' }),
        'Secret id must be a canonical lowercase UUID'
      )
      expectInputError(
        () => encryptSecret(ring, { id: ID_A, purpose: 'bad' as SecretPurpose, plaintext: '' }),
        'Secret purpose is not a known purpose'
      )
    })

    it('refuses a ring that has no key for its current version, with a MasterKeyError', () => {
      let caught: unknown

      try {
        encryptSecret({ current: 2, keys: new Map([[1, Buffer.alloc(32, 1)]]) }, { id: ID_A, purpose: DB, plaintext: 'x' })
      } catch (error) {
        caught = error
      }

      expect(caught).toBeInstanceOf(MasterKeyError)
      expect((caught as MasterKeyError).message).toBe('Master key ring has no key for its current version')
    })

    it('never puts the plaintext, the id or a key in an error message', () => {
      for (const action of [
        () => encryptSecret(ring, { id: 'secret-looking-id', purpose: DB, plaintext: 'secret-needle' }),
        () => encryptSecret(ring, { id: ID_A, purpose: DB, plaintext: 'secret-needle\ud800' }),
        () => encryptSecret({ current: 2, keys: ring.keys }, { id: ID_A, purpose: DB, plaintext: 'secret-needle' })
      ]) {
        expect(action).toThrow(Error)
        expect(action).not.toThrow(/secret-needle|secret-looking-id/)
      }
    })
  })
})

describe('decryptSecret', () => {
  const ring = ringOf(1)
  const binding = { id: ID_A, purpose: DB }
  let row: EncryptedSecret

  // ⚠️ Not at describe level: a call into the sources made while the file is being collected that throws (a mutant
  // does exactly that) fails "outside of a test run", which Stryker books as a RuntimeError, a status the mutation score
  // leaves out. Inside `beforeEach` it fails a test, and the mutant is counted as killed.
  beforeEach(() => {
    row = encryptSecret(ring, { ...binding, plaintext: 'the value' })
  })

  it('returns the plaintext of an untampered row', () => {
    expect(decryptSecret(ring, binding, row)).toBe('the value')
  })

  it('does not modify the row it is given', () => {
    const copy = { ...row, ciphertext: Buffer.from(row.ciphertext), wrappedDek: Buffer.from(row.wrappedDek) }

    decryptSecret(ring, binding, copy)

    expect(copy.ciphertext.equals(row.ciphertext)).toBe(true)
    expect(copy.wrappedDek.equals(row.wrappedDek)).toBe(true)
  })

  it('fails for another row’s id', () => {
    expectDecryptionError(() => decryptSecret(ring, { ...binding, id: ID_B }, row))
  })

  it('fails for the other purpose', () => {
    expectDecryptionError(() => decryptSecret(ring, { ...binding, purpose: APP }, row))
  })

  it('fails for a ciphertext swapped in from another row', () => {
    const other = encryptSecret(ring, { id: ID_B, purpose: DB, plaintext: 'the other value' })

    expectDecryptionError(() => decryptSecret(ring, binding, { ...row, ciphertext: other.ciphertext }))
    expectDecryptionError(() => decryptSecret(ring, binding, { ...row, iv: other.iv }))
    expectDecryptionError(() => decryptSecret(ring, binding, { ...row, authTag: other.authTag }))
    expectDecryptionError(() => decryptSecret(ring, binding, { ...row, wrappedDek: other.wrappedDek }))
    expectDecryptionError(() => decryptSecret(ring, { id: ID_B, purpose: DB }, row))
    expectDecryptionError(() =>
      decryptSecret(
        ring,
        { id: ID_B, purpose: DB },
        {
          ...other,
          ciphertext: row.ciphertext,
          iv: row.iv,
          authTag: row.authTag
        }
      )
    )
  })

  it('fails for a wrapped data key swapped in from the same id under another purpose', () => {
    const sibling = encryptSecret(ring, { id: ID_A, purpose: APP, plaintext: 'the value' })

    expectDecryptionError(() => decryptSecret(ring, binding, { ...row, wrappedDek: sibling.wrappedDek }))
  })

  it.each([
    ['ciphertext', 0],
    ['ciphertext', 8],
    ['iv', 0],
    ['iv', 11],
    ['authTag', 0],
    ['authTag', 15],
    ['wrappedDek', 0],
    ['wrappedDek', 11],
    ['wrappedDek', 12],
    ['wrappedDek', 43],
    ['wrappedDek', 44],
    ['wrappedDek', 59]
  ] as const)('fails when byte %#: %s[%i] is flipped', (field, index) => {
    expectDecryptionError(() => decryptSecret(ring, binding, { ...row, [field]: flipByte(row[field], index) }))
  })

  it.each([
    ['iv', 11],
    ['iv', 13],
    ['iv', 0],
    ['authTag', 15],
    ['authTag', 8],
    ['authTag', 4],
    ['authTag', 17],
    ['authTag', 0],
    ['wrappedDek', 59],
    ['wrappedDek', 61],
    ['wrappedDek', 0]
  ] as const)('fails when %s is %i bytes long', (field, length) => {
    const source = row[field]
    const resized =
      length <= source.length ? source.subarray(0, length) : Buffer.concat([source, Buffer.alloc(length - source.length)])

    expectDecryptionError(() => decryptSecret(ring, binding, { ...row, [field]: resized }))
  })

  it('fails for a truncated tag even when the truncation is a valid GCM tag prefix', () => {
    expectDecryptionError(() => decryptSecret(ring, binding, { ...row, authTag: row.authTag.subarray(0, 12) }))
  })

  it('fails for an empty ciphertext and for one over 65536 bytes, before any key is used', () => {
    expectDecryptionError(() => decryptSecret(ring, binding, { ...row, ciphertext: Buffer.alloc(0) }))
    expectDecryptionError(() => decryptSecret(ring, binding, { ...row, ciphertext: Buffer.alloc(65537) }))
  })

  it('fails for a key version the ring does not hold', () => {
    for (const keyVersion of [2, 99, 0, -1, 1.5, Number.NaN]) {
      expectDecryptionError(() => decryptSecret(ring, binding, { ...row, keyVersion }))
    }

    expectDecryptionError(() => decryptSecret({ current: 2, keys: new Map([[2, Buffer.alloc(32, 2)]]) }, binding, row))
  })

  it('fails under a different key with the same version number', () => {
    expectDecryptionError(() => decryptSecret({ current: 1, keys: new Map([[1, Buffer.alloc(32, 0x77)]]) }, binding, row))
  })

  it('fails when the key version recorded in the row is not the one the data key was wrapped under', () => {
    const two = ringOf(2, [1, 2])

    expectDecryptionError(() => decryptSecret(two, binding, { ...row, keyVersion: 2 }))
  })

  it('answers every failure with the same error, so no message says which layer failed', () => {
    const messages = new Set<string>()
    const failures: Array<() => unknown> = [
      () => decryptSecret(ring, binding, { ...row, ciphertext: flipByte(row.ciphertext, 0) }),
      () => decryptSecret(ring, binding, { ...row, wrappedDek: flipByte(row.wrappedDek, 20) }),
      () => decryptSecret(ring, binding, { ...row, keyVersion: 9 }),
      () => decryptSecret(ring, binding, { ...row, iv: Buffer.alloc(3) }),
      () => decryptSecret(ring, { ...binding, id: ID_B }, row)
    ]

    for (const failure of failures) {
      try {
        failure()
      } catch (error) {
        messages.add(`${(error as Error).name}: ${(error as Error).message}`)
      }
    }

    expect([...messages]).toEqual([`SecretDecryptionError: ${DECRYPTION_MESSAGE}`])
  })

  it('refuses a malformed id or purpose with a SecretInputError, not a decryption error', () => {
    expectInputError(() => decryptSecret(ring, { id: 'nope', purpose: DB }, row), 'Secret id must be a canonical lowercase UUID')
    expectInputError(
      () => decryptSecret(ring, { id: ID_A, purpose: 'nope' as SecretPurpose }, row),
      'Secret purpose is not a known purpose'
    )
  })

  describe('a row that authenticates but is shaped wrong', () => {
    it('decrypts the forged control row, so the refusals below are the shape checks and nothing else', () => {
      expect(decryptSecret(ring, binding, forgeRow(Buffer.from('forged')))).toBe('forged')
      expect(decryptSecret(ring, binding, forgeRow(Buffer.alloc(65536, 0x61)))).toHaveLength(65536)
      expect(decryptSecret(ring, binding, forgeRow(Buffer.from('x')))).toBe('x')
    })

    it('refuses an empty ciphertext', () => {
      expectDecryptionError(() => decryptSecret(ring, binding, forgeRow(Buffer.alloc(0))))
    })

    it('refuses a ciphertext of 65537 bytes', () => {
      expectDecryptionError(() => decryptSecret(ring, binding, forgeRow(Buffer.alloc(65537, 0x61))))
    })

    it.each([[1], [8], [11], [13], [16], [32]])('refuses an IV of %i bytes, which GCM itself would accept', (length) => {
      expect(decryptSecret(ring, binding, { ...forgeRow(Buffer.from('forged')), iv: Buffer.alloc(12, 0x5a) })).toBe('forged')
      expectDecryptionError(() => decryptSecret(ring, binding, forgeRow(Buffer.from('forged'), length)))
    })
  })

  it('decrypts a row with the maximum ciphertext length and with a single byte', () => {
    const big = encryptSecret(ring, { ...binding, plaintext: 'z'.repeat(65536) })
    const small = encryptSecret(ring, { ...binding, plaintext: 'z' })

    expect(big.ciphertext).toHaveLength(65536)
    expect(decryptSecret(ring, binding, big)).toHaveLength(65536)
    expect(small.ciphertext).toHaveLength(1)
    expect(decryptSecret(ring, binding, small)).toBe('z')
  })
})

describe('rewrapSecret', () => {
  const ring1 = ringOf(1)
  const binding = { id: ID_A, purpose: DB }

  it('moves a row to the new current key and nothing else', () => {
    const row = encryptSecret(ring1, { ...binding, plaintext: 'rotate me' })
    const ring2 = addMasterKeyVersion(ring1)
    const rewrapped = rewrapSecret(ring2, binding, row)

    expect(Object.keys(rewrapped).sort()).toEqual(['keyVersion', 'wrappedDek'])
    expect(rewrapped.keyVersion).toBe(2)
    expect(rewrapped.wrappedDek).toHaveLength(60)
    expect(rewrapped.wrappedDek.equals(row.wrappedDek)).toBe(false)

    const updated = { ...row, ...rewrapped }

    expect(decryptSecret(ring2, binding, updated)).toBe('rotate me')
    expect(updated.ciphertext).toBe(row.ciphertext)
    expect(updated.iv).toBe(row.iv)
    expect(updated.authTag).toBe(row.authTag)
  })

  it('leaves the row decryptable after the old key version is removed from the ring', () => {
    const row = encryptSecret(ring1, { ...binding, plaintext: 'rotate me' })
    const ring2 = addMasterKeyVersion(ring1)
    const updated = { ...row, ...rewrapSecret(ring2, binding, row) }
    const onlyNew: MasterKeyRing = { current: 2, keys: new Map([[2, ring2.keys.get(2) as Buffer]]) }

    expect(decryptSecret(onlyNew, binding, updated)).toBe('rotate me')
    expectDecryptionError(() => decryptSecret(onlyNew, binding, row))
  })

  it('binds the new wrapped key to the new version', () => {
    const row = encryptSecret(ring1, { ...binding, plaintext: 'rotate me' })
    const ring2 = addMasterKeyVersion(ring1)
    const rewrapped = rewrapSecret(ring2, binding, row)

    expectDecryptionError(() => decryptSecret(ring2, binding, { ...row, wrappedDek: rewrapped.wrappedDek, keyVersion: 1 }))
  })

  it('writes the documented format, byte for byte', () => {
    const ring2 = ringOf(2, [1, 2])
    const { random, sizes } = scriptedRandom(Buffer.alloc(12, 0xc3))

    const rewrapped = rewrapSecret(ring2, binding, goldenRow(GOLDEN_WRAPPED_V1, 1), random)

    expect(rewrapped.wrappedDek.toString('hex')).toBe(GOLDEN_WRAPPED_V2_REWRAPPED)
    expect(rewrapped.keyVersion).toBe(2)
    expect(sizes).toEqual([12])
  })

  it('re-wraps under the same version with a fresh IV when the row is already current', () => {
    const row = encryptSecret(ring1, { ...binding, plaintext: 'same' })
    const rewrapped = rewrapSecret(ring1, binding, row)

    expect(rewrapped.keyVersion).toBe(1)
    expect(rewrapped.wrappedDek.subarray(0, 12).equals(row.wrappedDek.subarray(0, 12))).toBe(false)
    expect(decryptSecret(ring1, binding, { ...row, ...rewrapped })).toBe('same')
  })

  it('does not modify the row it is given', () => {
    const row = encryptSecret(ring1, { ...binding, plaintext: 'x' })
    const before = Buffer.from(row.wrappedDek)

    rewrapSecret(addMasterKeyVersion(ring1), binding, row)

    expect(row.wrappedDek.equals(before)).toBe(true)
    expect(row.keyVersion).toBe(1)
  })

  it('fails when the data key cannot be unwrapped', () => {
    const row = encryptSecret(ring1, { ...binding, plaintext: 'x' })
    const ring2 = addMasterKeyVersion(ring1)

    expectDecryptionError(() => rewrapSecret(ring2, binding, { ...row, wrappedDek: flipByte(row.wrappedDek, 30) }))
    expectDecryptionError(() => rewrapSecret(ring2, binding, { ...row, wrappedDek: row.wrappedDek.subarray(0, 59) }))
    expectDecryptionError(() =>
      rewrapSecret(ring2, binding, { ...row, wrappedDek: Buffer.concat([row.wrappedDek, Buffer.alloc(1)]) })
    )
    expectDecryptionError(() => rewrapSecret(ring2, binding, { ...row, keyVersion: 7 }))
    expectDecryptionError(() => rewrapSecret(ring2, { ...binding, id: ID_B }, row))
    expectDecryptionError(() => rewrapSecret(ring2, { ...binding, purpose: APP }, row))
    expectDecryptionError(() => rewrapSecret({ current: 2, keys: new Map([[2, Buffer.alloc(32, 2)]]) }, binding, row))
  })

  it('refuses a malformed id or purpose with a SecretInputError', () => {
    const row = encryptSecret(ring1, { ...binding, plaintext: 'x' })

    expectInputError(() => rewrapSecret(ring1, { id: 'nope', purpose: DB }, row), 'Secret id must be a canonical lowercase UUID')
    expectInputError(
      () => rewrapSecret(ring1, { id: ID_A, purpose: 'nope' as SecretPurpose }, row),
      'Secret purpose is not a known purpose'
    )
  })

  it('refuses a ring that has no key for its current version, with a MasterKeyError', () => {
    const row = encryptSecret(ring1, { ...binding, plaintext: 'x' })

    expect(() => rewrapSecret({ current: 2, keys: ring1.keys }, binding, row)).toThrow(
      new MasterKeyError('Master key ring has no key for its current version')
    )
  })
})

/**
 * ⚠️ Zeroing is observed through `Buffer.prototype.fill`: each call records the buffer and a copy of what it held
 * just before. A buffer that held the data key or the plaintext and was never filled is a buffer these tests cannot
 * see, so they count: the data key lives in exactly two buffers on each path (the one `update` returns and the one
 * `concat` builds), and both must be zeroed, whether the call returns or throws.
 */
describe('zeroing of key material', () => {
  function recordFills(): Array<{ target: Buffer; before: Buffer }> {
    const original = Buffer.prototype.fill as (this: Buffer, ...args: unknown[]) => Buffer
    const fills: Array<{ target: Buffer; before: Buffer }> = []

    vi.spyOn(Buffer.prototype, 'fill').mockImplementation(function (this: Buffer, ...args: unknown[]) {
      fills.push({ target: this, before: Buffer.from(this) })

      return original.apply(this, args)
    } as never)

    return fills
  }

  function heldBy(fills: Array<{ target: Buffer; before: Buffer }>, content: Buffer): Buffer[] {
    return fills.filter(({ before }) => before.equals(content)).map(({ target }) => target)
  }

  const ring = ringOf(1)
  const binding = { id: ID_A, purpose: DB }
  const dek = Buffer.alloc(32, 0xab)

  function rowWithKnownDek(plaintext: string): EncryptedSecret {
    return encryptSecret(
      ring,
      { ...binding, plaintext },
      scriptedRandom(Buffer.from(dek), Buffer.alloc(12, 1), Buffer.alloc(12, 2)).random
    )
  }

  it('encryptSecret zeroes the data key it drew and the plaintext bytes it made', () => {
    const drawn = Buffer.from(dek)
    const fills = recordFills()

    encryptSecret(
      ring,
      { ...binding, plaintext: 'zero me' },
      scriptedRandom(drawn, Buffer.alloc(12, 1), Buffer.alloc(12, 2)).random
    )

    expect(isZeroed(drawn)).toBe(true)
    expect(heldBy(fills, Buffer.from('zero me'))).toHaveLength(1)
    expect(heldBy(fills, Buffer.from('zero me')).every(isZeroed)).toBe(true)
  })

  it('encryptSecret zeroes the data key and the plaintext bytes when it throws', () => {
    const drawn = Buffer.from(dek)
    const fills = recordFills()
    const badKek: MasterKeyRing = { current: 1, keys: new Map([[1, Buffer.alloc(16, 1)]]) }

    expect(() =>
      encryptSecret(
        badKek,
        { ...binding, plaintext: 'zero me' },
        scriptedRandom(drawn, Buffer.alloc(12, 1), Buffer.alloc(12, 2)).random
      )
    ).toThrow(RangeError)

    expect(isZeroed(drawn)).toBe(true)
    expect(heldBy(fills, Buffer.from('zero me'))).toHaveLength(1)
    expect(heldBy(fills, Buffer.from('zero me')).every(isZeroed)).toBe(true)
  })

  it('encryptSecret zeroes the plaintext bytes when the ring has no current key', () => {
    const fills = recordFills()

    expect(() => encryptSecret({ current: 5, keys: new Map() }, { ...binding, plaintext: 'zero me' })).toThrow(MasterKeyError)

    expect(heldBy(fills, Buffer.from('zero me'))).toHaveLength(1)
    expect(heldBy(fills, Buffer.from('zero me')).every(isZeroed)).toBe(true)
  })

  it('decryptSecret zeroes both copies of the data key and both copies of the plaintext', () => {
    const row = rowWithKnownDek('zero me')
    const fills = recordFills()

    expect(decryptSecret(ring, binding, row)).toBe('zero me')

    expect(heldBy(fills, dek)).toHaveLength(2)
    expect(heldBy(fills, dek).every(isZeroed)).toBe(true)
    expect(heldBy(fills, Buffer.from('zero me'))).toHaveLength(2)
    expect(heldBy(fills, Buffer.from('zero me')).every(isZeroed)).toBe(true)
  })

  it('decryptSecret zeroes the data key when the value does not authenticate', () => {
    const row = rowWithKnownDek('zero me')
    const fills = recordFills()

    expectDecryptionError(() => decryptSecret(ring, binding, { ...row, authTag: flipByte(row.authTag, 0) }))

    expect(heldBy(fills, dek)).toHaveLength(2)
    expect(heldBy(fills, dek).every(isZeroed)).toBe(true)
    // The unauthenticated plaintext `update` released before `final` threw is zeroed as well.
    const released = fills.filter(({ before }) => before.length === 'zero me'.length && before.equals(Buffer.from('zero me')))

    expect(released).toHaveLength(1)
    expect(released.every(({ target }) => isZeroed(target))).toBe(true)
  })

  it('decryptSecret zeroes what the unwrap released when the data key does not authenticate', () => {
    const row = rowWithKnownDek('zero me')
    const fills = recordFills()

    expectDecryptionError(() => decryptSecret(ring, binding, { ...row, wrappedDek: flipByte(row.wrappedDek, 59) }))

    const released = fills.filter(({ before }) => before.length === 32)

    expect(released).toHaveLength(1)
    expect(released.every(({ target }) => isZeroed(target))).toBe(true)
  })

  it('rewrapSecret zeroes both copies of the data key', () => {
    const row = rowWithKnownDek('zero me')
    const fills = recordFills()

    rewrapSecret(addMasterKeyVersion(ring), binding, row)

    expect(heldBy(fills, dek)).toHaveLength(2)
    expect(heldBy(fills, dek).every(isZeroed)).toBe(true)
  })

  it('rewrapSecret zeroes both copies of the data key when the new wrap throws', () => {
    const row = rowWithKnownDek('zero me')
    const fills = recordFills()
    const badKek: MasterKeyRing = { current: 2, keys: new Map([...ring.keys, [2, Buffer.alloc(16, 2)]]) }

    expect(() => rewrapSecret(badKek, binding, row)).toThrow(RangeError)

    expect(heldBy(fills, dek)).toHaveLength(2)
    expect(heldBy(fills, dek).every(isZeroed)).toBe(true)
  })
})

describe('with real random bytes', () => {
  it('survives a thousand random round trips', () => {
    const ring = ringOf(1)

    for (let index = 0; index < 1000; index++) {
      const plaintext = randomBytes(1 + (index % 97)).toString('base64')
      const row = encryptSecret(ring, { id: ID_A, purpose: index % 2 === 0 ? DB : APP, plaintext })

      expect(decryptSecret(ring, { id: ID_A, purpose: index % 2 === 0 ? DB : APP }, row)).toBe(plaintext)
    }
  })
})
