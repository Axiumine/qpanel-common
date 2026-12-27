import * as fc from 'fast-check'
import { describe, expect, it } from 'vitest'

import {
  createSessionSigner,
  createSessionVerifier,
  SESSION_SIGNATURE_FIELD,
  sessionVerifyKeyOf
} from '../../src/session/sessionSignature.mts'
import { OTHER_SIGNER, TEST_SIGNER, TEST_VERIFIER } from '../support/sessionKeys.mts'

/** Any text, lone surrogates included: a claim is whatever the database holds, and the signature must tell every pair of them apart. */
const text = fc.string({ unit: 'binary', maxLength: 24 })

const fieldName = text.filter((name) => name !== SESSION_SIGNATURE_FIELD && name !== '__proto__')

const fields = fc.dictionary(fieldName, text, { maxKeys: 6 })

const redisKey = fc
  .tuple(fc.constantFrom('qpanel_dev:', 'qpanel_prod:'), fc.stringMatching(/^[0-9a-f]{64}$/))
  .map(([prefix, digest]) => `${prefix}${digest}`)

describe('the session signature, fuzzed', () => {
  it('opens what it signed, to the same fields, with the signer and with a verifier', async () => {
    await fc.assert(
      fc.property(redisKey, fields, (key, hash) => {
        const sealed = TEST_SIGNER.seal(key, hash)

        expect(TEST_SIGNER.open(key, sealed)).toEqual(hash)
        expect(TEST_VERIFIER.open(key, sealed)).toEqual(hash)
      })
    )
  })

  it('signs the same fields in any order the same way', async () => {
    await fc.assert(
      fc.property(redisKey, fields, (key, hash) => {
        const reversed = Object.fromEntries(Object.entries(hash).reverse())

        expect(TEST_SIGNER.seal(key, reversed)[SESSION_SIGNATURE_FIELD]).toBe(
          TEST_SIGNER.seal(key, hash)[SESSION_SIGNATURE_FIELD]
        )
      })
    )
  })

  it('refuses a hash with any one value changed', async () => {
    await fc.assert(
      fc.property(redisKey, fields, text, (key, hash, other) => {
        const sealed = TEST_SIGNER.seal(key, hash)

        for (const name of Object.keys(hash)) {
          if (hash[name] === other) continue

          expect(TEST_VERIFIER.open(key, { ...sealed, [name]: other })).toEqual({})
        }
      })
    )
  })

  it('refuses a hash with a field added, or one removed', async () => {
    await fc.assert(
      fc.property(redisKey, fields, fieldName, text, (key, hash, extra, value) => {
        fc.pre(!(extra in hash))

        const sealed = TEST_SIGNER.seal(key, hash)

        expect(TEST_VERIFIER.open(key, { ...sealed, [extra]: value })).toEqual({})

        for (const name of Object.keys(hash)) {
          expect(
            TEST_VERIFIER.open(key, Object.fromEntries(Object.entries(sealed).filter(([field]) => field !== name)))
          ).toEqual({})
        }
      })
    )
  })

  it('refuses a hash under any key but the one it was signed for', async () => {
    await fc.assert(
      fc.property(redisKey, redisKey, fields, (key, other, hash) => {
        fc.pre(key !== other)

        expect(TEST_VERIFIER.open(other, TEST_SIGNER.seal(key, hash))).toEqual({})
      })
    )
  })

  it('refuses a hash signed with another key', async () => {
    await fc.assert(
      fc.property(redisKey, fields, (key, hash) => {
        expect(TEST_VERIFIER.open(key, OTHER_SIGNER.seal(key, hash))).toEqual({})
      })
    )
  })

  it('refuses a hash whose signature is anything but the signature', async () => {
    await fc.assert(
      fc.property(redisKey, fields, text, (key, hash, guess) => {
        fc.pre(guess !== TEST_SIGNER.seal(key, hash)[SESSION_SIGNATURE_FIELD])

        expect(TEST_VERIFIER.open(key, { ...hash, [SESSION_SIGNATURE_FIELD]: guess })).toEqual({})
      })
    )
  })

  it('gives every seed of 32 bytes a public key of its own that reads what its signer writes and nothing of another signer', async () => {
    await fc.assert(
      fc.property(
        fc.uint8Array({ minLength: 32, maxLength: 32 }),
        fc.uint8Array({ minLength: 32, maxLength: 32 }),
        redisKey,
        (a, b, key) => {
          fc.pre(!Buffer.from(a).equals(Buffer.from(b)))

          const seedA = Buffer.from(a).toString('base64')
          const seedB = Buffer.from(b).toString('base64')
          const signer = createSessionSigner(seedA)
          const verifier = createSessionVerifier(sessionVerifyKeyOf(seedA))
          const other = createSessionSigner(seedB)

          expect(sessionVerifyKeyOf(seedA)).not.toBe(sessionVerifyKeyOf(seedB))
          expect(verifier.open(key, signer.seal(key, { adminId: '1' }))).toEqual({ adminId: '1' })
          expect(verifier.open(key, other.seal(key, { adminId: '1' }))).toEqual({})
        }
      )
    )
  })
})
