import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'

import { MasterKeyError, type MasterKeyRing, type RandomBytes } from './masterKeyRing.mjs'

/**
 * Envelope encryption of the `secret` table (ADR-007).
 *
 * Every value gets a fresh 256-bit data key (DEK) and a random 96-bit IV, and is sealed with AES-256-GCM. The DEK is
 * wrapped, with its own IV, by the master key (KEK) named by `ring.current`. Both layers authenticate the row they
 * belong to: the additional authenticated data (AAD) is the UTF-8 of a JSON array holding the format tag, the layer,
 * the row's own `id` and its `purpose` (and, for the DEK, the KEK version). A ciphertext copied into another row,
 * another purpose or another KEK version therefore fails its tag. The format is stored forever: changing any byte of
 * it is a migration, and the known-answer test in `test/secretCipher.test.mts` is what notices.
 *
 * ⚠️ Nothing here logs, and no error carries data: not the plaintext, not a key, not an id.
 */

/** The purposes a secret can be stored for. The purpose is part of the AAD, so adding one later is safe. */
export const SECRET_PURPOSES = [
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
] as const

export type SecretPurpose = (typeof SECRET_PURPOSES)[number]

/** The most UTF-8 bytes one secret can hold. */
export const MAX_SECRET_PLAINTEXT_BYTES = 65536

/** What a `secret` row stores for one value. `wrappedDek` is `iv(12) ‖ ciphertext(32) ‖ tag(16)`, 60 bytes. */
export interface EncryptedSecret {
  readonly ciphertext: Buffer
  readonly iv: Buffer
  readonly authTag: Buffer
  readonly wrappedDek: Buffer
  readonly keyVersion: number
}

/** What a ciphertext is bound to: the `secret` row's own UUID and what the value is for. */
export interface SecretBinding {
  readonly id: string
  readonly purpose: SecretPurpose
}

export interface SecretToEncrypt extends SecretBinding {
  readonly plaintext: string
}

/** The caller passed a malformed id, purpose or plaintext. A programming error, not an attack: it carries no data. */
export class SecretInputError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'SecretInputError'
  }
}

/**
 * A secret could not be decrypted or re-wrapped. One error and one message for every cause (a malformed row, a key
 * version missing from the ring, a wrong key, a wrong id or purpose, any tampered byte): GCM does not tell them
 * apart, and saying which layer failed would only help someone probing the table.
 */
export class SecretDecryptionError extends Error {
  constructor() {
    super('Secret could not be decrypted')
    this.name = 'SecretDecryptionError'
  }
}

const FORMAT_TAG = 'qpanel-secret-v1'
const IV_LENGTH = 12
const TAG_LENGTH = 16
const DEK_LENGTH = 32
const TAG_OFFSET = IV_LENGTH + DEK_LENGTH
const WRAPPED_DEK_LENGTH = TAG_OFFSET + TAG_LENGTH
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/

function assertBinding({ id, purpose }: SecretBinding): void {
  if (!UUID_PATTERN.test(id)) {
    throw new SecretInputError('Secret id must be a canonical lowercase UUID')
  }

  if (!(SECRET_PURPOSES as readonly string[]).includes(purpose)) {
    throw new SecretInputError('Secret purpose is not a known purpose')
  }
}

/** The UTF-8 bytes of `plaintext`, validated. The caller zeroes them. */
function plaintextToBytes(plaintext: string): Buffer {
  if (typeof plaintext !== 'string') {
    throw new SecretInputError('Secret plaintext must be a string')
  }

  // A lone surrogate encodes as U+FFFD, so it would come back from `decryptSecret` as a different string.
  if (!plaintext.isWellFormed()) {
    throw new SecretInputError('Secret plaintext must be well-formed Unicode text')
  }

  const bytes = Buffer.from(plaintext)

  if (bytes.length === 0) {
    throw new SecretInputError('Secret plaintext must not be empty')
  }

  if (bytes.length > MAX_SECRET_PLAINTEXT_BYTES) {
    throw new SecretInputError(`Secret plaintext must be at most ${String(MAX_SECRET_PLAINTEXT_BYTES)} bytes`)
  }

  return bytes
}

function valueAad({ id, purpose }: SecretBinding): Buffer {
  return Buffer.from(JSON.stringify([FORMAT_TAG, 'value', id, purpose]))
}

function dekAad({ id, purpose }: SecretBinding, keyVersion: number): Buffer {
  return Buffer.from(JSON.stringify([FORMAT_TAG, 'dek', id, purpose, keyVersion]))
}

function seal(key: Buffer, iv: Buffer, aad: Buffer, plaintext: Buffer): { ciphertext: Buffer; authTag: Buffer } {
  // The tag is 16 bytes by default, so the encrypting side needs no option: `decryptSecret` is what pins the length.
  const cipher = createCipheriv('aes-256-gcm', key, iv)

  cipher.setAAD(aad)

  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()])

  return { ciphertext, authTag: cipher.getAuthTag() }
}

/**
 * Opens one AES-256-GCM layer, or throws `SecretDecryptionError`, whatever went wrong.
 *
 * ⚠️ `authTagLength` is passed explicitly, so a truncated tag can never authenticate: GCM verifies against 8 bytes as
 * readily as against 16, at 2^64 instead of 2^128 to forge. Since Node 25 (DEP0182 end-of-life) node refuses a short
 * tag without being told the length, so on the `^26.13.1` this package requires `{}` and `{ authTagLength: 16 }` behave
 * identically: measured on 26.13.1, a 16-byte tag passes and a 12-, 8- or 4-byte tag throws at `setAuthTag` under both.
 * The option stays as the statement of intent and as the guard for a runtime that still accepts a short tag, and the
 * mutant that empties it is equivalent on every node this package can be installed on. The tag handed to this function
 * is 16 bytes in any case: `decryptSecret` rejects any other length before it gets here, and the data key's tag is cut
 * out of a 60-byte blob at a fixed offset.
 */
function open(key: Buffer, iv: Buffer, aad: Buffer, ciphertext: Buffer, authTag: Buffer): Buffer {
  // Stryker disable next-line ObjectLiteral: equivalent on node >=25, where a short GCM tag is refused without authTagLength, see above
  const decipher = createDecipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_LENGTH })

  decipher.setAAD(aad)
  decipher.setAuthTag(authTag)

  // GCM releases the plaintext before it has checked the tag, so what `update` returned is only trusted once `final`
  // returns. Whatever happens, that first buffer (a data key or a secret) is zeroed.
  const head = decipher.update(ciphertext)

  try {
    return Buffer.concat([head, decipher.final()])
  } catch {
    throw new SecretDecryptionError()
  } finally {
    head.fill(0)
  }
}

function currentKey(ring: MasterKeyRing): Buffer {
  const key = ring.keys.get(ring.current)

  if (key === undefined) {
    throw new MasterKeyError('Master key ring has no key for its current version')
  }

  return key
}

function wrapDek(kek: Buffer, dek: Buffer, binding: SecretBinding, keyVersion: number, random: RandomBytes): Buffer {
  const iv = random(IV_LENGTH)
  const sealed = seal(kek, iv, dekAad(binding, keyVersion), dek)

  return Buffer.concat([iv, sealed.ciphertext, sealed.authTag])
}

/** The data key of `row`, unwrapped with the key version the row names. The caller zeroes it. */
function unwrapDek(ring: MasterKeyRing, binding: SecretBinding, row: EncryptedSecret): Buffer {
  const kek = ring.keys.get(row.keyVersion)

  if (row.wrappedDek.length !== WRAPPED_DEK_LENGTH || kek === undefined) {
    throw new SecretDecryptionError()
  }

  const { wrappedDek } = row

  return open(
    kek,
    wrappedDek.subarray(0, IV_LENGTH),
    dekAad(binding, row.keyVersion),
    wrappedDek.subarray(IV_LENGTH, TAG_OFFSET),
    wrappedDek.subarray(TAG_OFFSET)
  )
}

/**
 * Encrypts `plaintext` for the `secret` row `id`, under the ring's current master key.
 *
 * `random` is `node:crypto`'s generator and is injectable for tests only. It is asked for the data key (32 bytes),
 * then the value's IV (12), then the wrap's IV (12), in that order. The data key is zeroed before this returns.
 */
export function encryptSecret(ring: MasterKeyRing, input: SecretToEncrypt, random: RandomBytes = randomBytes): EncryptedSecret {
  assertBinding(input)

  const plaintext = plaintextToBytes(input.plaintext)

  try {
    const keyVersion = ring.current
    const kek = currentKey(ring)
    const dek = random(DEK_LENGTH)

    try {
      const iv = random(IV_LENGTH)
      const { ciphertext, authTag } = seal(dek, iv, valueAad(input), plaintext)

      return { ciphertext, iv, authTag, wrappedDek: wrapDek(kek, dek, input, keyVersion, random), keyVersion }
    } finally {
      dek.fill(0)
    }
  } finally {
    plaintext.fill(0)
  }
}

/**
 * Decrypts `row`, which belongs to the `secret` row `binding.id` for `binding.purpose`.
 *
 * Throws `SecretInputError` for a malformed id or purpose and `SecretDecryptionError` for everything else that can go
 * wrong with the row: a wrong length, a key version the ring no longer holds, a wrong id or purpose, a ciphertext from
 * another row, a flipped byte. The data key is zeroed before this returns or throws.
 */
export function decryptSecret(ring: MasterKeyRing, binding: SecretBinding, row: EncryptedSecret): string {
  assertBinding(binding)

  if (
    row.iv.length !== IV_LENGTH ||
    row.authTag.length !== TAG_LENGTH ||
    row.ciphertext.length < 1 ||
    row.ciphertext.length > MAX_SECRET_PLAINTEXT_BYTES
  ) {
    throw new SecretDecryptionError()
  }

  const dek = unwrapDek(ring, binding, row)

  try {
    const plaintext = open(dek, row.iv, valueAad(binding), row.ciphertext, row.authTag)

    try {
      return plaintext.toString()
    } finally {
      plaintext.fill(0)
    }
  } finally {
    dek.fill(0)
  }
}

/**
 * Re-wraps the data key of `row` under the ring's current master key, for a key rotation. The ciphertext, IV and tag
 * of the value are untouched, so the caller stores only the two returned fields, and the secret does not move.
 *
 * It does not check the value layer: a rotation tool should `decryptSecret` the updated row before it commits.
 * Throws like `decryptSecret` when the data key cannot be unwrapped.
 */
export function rewrapSecret(
  ring: MasterKeyRing,
  binding: SecretBinding,
  row: EncryptedSecret,
  random: RandomBytes = randomBytes
): Pick<EncryptedSecret, 'wrappedDek' | 'keyVersion'> {
  assertBinding(binding)

  const keyVersion = ring.current
  const kek = currentKey(ring)
  const dek = unwrapDek(ring, binding, row)

  try {
    return { wrappedDek: wrapDek(kek, dek, binding, keyVersion, random), keyVersion }
  } finally {
    dek.fill(0)
  }
}
