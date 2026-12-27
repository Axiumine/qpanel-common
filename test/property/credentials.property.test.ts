import * as fc from 'fast-check'
import { describe, expect, it } from 'vitest'

import {
  checkPassword,
  EMAIL_MAX_LENGTH,
  normalizeEmail,
  PASSWORD_MAX_BYTES,
  PASSWORD_MIN_LENGTH
} from '../../src/auth/credentials.mts'

const anyText = fc.string({ unit: 'binary', maxLength: 80 })

/** Text near an address: the characters that decide whether it is one. */
const nearEmail = fc.oneof(
  anyText,
  fc.emailAddress(),
  fc.string({ unit: fc.constantFrom('a', 'B', 'İ', 'ß', '@', '.', ' ', '\t', '\u00a0'), maxLength: 16 })
)

/** `length` characters of `alphabet`. */
const from = (alphabet: string, minLength: number, maxLength: number): fc.Arbitrary<string> =>
  fc.string({ unit: fc.constantFrom(...alphabet), minLength, maxLength })

/** A password that meets every rule: three classes, 12 to 72 ASCII characters, no `.`. */
const strong = fc
  .tuple(from('abcdefghij', 4, 24), from('KLMNOPQRST', 4, 24), from('0123456789', 4, 24))
  .map((parts) => parts.join(''))

describe('normalizeEmail, fuzzed', () => {
  it('answers null, or an address in normal form that normalising again leaves alone', async () => {
    await fc.assert(
      fc.property(nearEmail, (raw) => {
        const email = normalizeEmail(raw)

        fc.pre(email !== null)

        const [name, domain, ...more] = email.split('@')

        expect(normalizeEmail(email)).toBe(email)
        expect(email).toBe(email.toLowerCase())
        expect(email).not.toMatch(/\s/)
        expect(email.length).toBeLessThanOrEqual(EMAIL_MAX_LENGTH)
        expect([name !== '', domain?.includes('.'), more.length]).toEqual([true, true, 0])
      })
    )
  })

  it('reads an address the same whatever its case and the whitespace around it', async () => {
    const space = from(' \t\r\n', 0, 3)

    await fc.assert(
      fc.property(fc.emailAddress(), space, space, (address, before, after) => {
        fc.pre(address.length <= EMAIL_MAX_LENGTH)

        expect(normalizeEmail(`${before}${address.toUpperCase()}${after}`)).toBe(address.toLowerCase())
      })
    )
  })
})

describe('checkPassword, fuzzed', () => {
  it('never accepts a password bcrypt would cut, or one shorter than the minimum', async () => {
    const password = fc.string({ unit: fc.constantFrom('a', 'Z', '9', '!', 'é', '€', '😀', '\ud800'), maxLength: 80 })

    await fc.assert(
      fc.property(password, (value) => {
        // Node's byte count is the oracle: the service and the form must agree on every string, lone surrogates included.
        const long = Buffer.byteLength(value) > PASSWORD_MAX_BYTES
        const short = [...value].length < PASSWORD_MIN_LENGTH
        const verdict = checkPassword(value, 'admin@example.test')

        if (long || short) expect(verdict).not.toBeNull()
        if (!short) expect(verdict?.includes('bytes') ?? false).toBe(long)
      })
    )
  })

  it('answers any input with one of four fixed sentences or null, so nothing typed is ever echoed', async () => {
    const sentences = new Set<string>()

    await fc.assert(
      fc.property(fc.oneof(anyText, strong), nearEmail, (password, email) => {
        const verdict = checkPassword(password, email)

        if (verdict !== null) sentences.add(verdict)

        expect(sentences.size).toBeLessThanOrEqual(4)
      })
    )
  })

  it('accepts any strong password', async () => {
    await fc.assert(
      fc.property(strong, (password) => {
        expect(checkPassword(password, 'first.last@example.test')).toBeNull()
      })
    )
  })

  it('refuses a strong password that holds the name of the address, in any case', async () => {
    // ASCII names: the normal form of an address is lower case.
    const name = from('uvwxyz', 4, 8)

    await fc.assert(
      fc.property(
        strong,
        name,
        fc.array(fc.boolean(), { minLength: 8, maxLength: 8 }),
        fc.nat(),
        (password, part, upper, at) => {
          const cased = [...part].map((letter, index) => (upper[index] === true ? letter.toUpperCase() : letter)).join('')
          const cut = at % (password.length + 1)
          const holding = `${password.slice(0, cut)}${cased}${password.slice(cut)}`

          fc.pre(Buffer.byteLength(holding) <= PASSWORD_MAX_BYTES)

          expect(checkPassword(holding, `${part}@example.test`)).toContain('name part')
        }
      )
    )
  })
})
