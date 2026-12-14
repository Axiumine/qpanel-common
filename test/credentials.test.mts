import { describe, expect, it } from 'vitest'

import {
  checkPassword,
  EMAIL_MAX_LENGTH,
  normalizeEmail,
  PASSWORD_MAX_BYTES,
  PASSWORD_MIN_CLASSES,
  PASSWORD_MIN_LENGTH
} from '../src/auth/credentials.mts'

const TOO_SHORT = 'The password must be at least 12 characters long.'
const TOO_LONG = 'The password must be at most 72 bytes long (about 72 letters and digits).'
const TOO_FEW_CLASSES = 'The password must mix at least three of: lower-case letters, upper-case letters, digits and symbols.'
const HAS_NAME = 'The password must not contain the name part of your email address.'

describe('normalizeEmail', () => {
  it.each([
    ['an ordinary address', 'owner@example.com', 'owner@example.com'],
    ['capitals', 'Owner@Example.COM', 'owner@example.com'],
    ['surrounding whitespace', '  owner@example.com \n', 'owner@example.com'],
    ['a tab and a line break around it, and capitals', ' \tOWNER@EXAMPLE.COM\r\n', 'owner@example.com'],
    ['a plus tag and a subdomain', 'first.last+tag@mail.example.co.uk', 'first.last+tag@mail.example.co.uk'],
    ['the shortest shape there is', 'a@b.c', 'a@b.c'],
    ['a name of one character and a domain of one', 'A@B.CO', 'a@b.co']
  ])('accepts %s', (_label, raw, expected) => {
    expect(normalizeEmail(raw)).toBe(expected)
  })

  it.each([
    ['an empty string', ''],
    ['only whitespace', ' \t\n'],
    ['no @', 'owner.example.com'],
    ['two @', 'a@b@example.com'],
    ['an empty name', '@example.com'],
    ['an empty domain', 'owner@'],
    ['a domain with no dot', 'owner@localhost'],
    ['a domain starting with a dot', 'owner@.com'],
    ['a domain ending with a dot', 'owner@example.'],
    ['whitespace inside the name', 'own er@example.com'],
    ['a tab inside the domain', 'owner@exam\tple.com'],
    ['whitespace after the domain', 'owner@example.com x'],
    ['a line break inside the name', 'own\ner@example.com'],
    ['a no-break space inside the name', 'own er@example.com'],
    ['a no-break space inside the domain', 'owner@exam ple.com'],
    ['an @ after the domain', 'owner@example.com@'],
    ['an @ before the name', '@owner@example.com'],
    ['an @ inside the top-level domain', 'owner@example.c@m'],
    ['a second address after the first', 'owner@example.com,other@example.com'],
    ['a NUL, which PostgreSQL refuses in a text', 'own\u0000er@example.com'],
    ['a NUL in the domain', 'owner@exam\u0000ple.com'],
    ['a NUL at the end, which trim leaves', 'owner@example.com\u0000'],
    ['an escape character', 'own\u001ber@example.com'],
    ['a C0 control character', 'owner@example.com\u0001'],
    ['a delete character', 'own\u007fer@example.com'],
    ['a C1 control character', 'own\u0085er@example.com'],
    ['a C1 control character in the domain', 'owner@exam\u009fple.com']
  ])('refuses %s', (_label, raw) => {
    expect(normalizeEmail(raw)).toBeNull()
  })

  it('accepts an address of exactly 254 characters and refuses 255', () => {
    const domain = '@example.com'
    const longest = `${'a'.repeat(EMAIL_MAX_LENGTH - domain.length)}${domain}`

    expect(EMAIL_MAX_LENGTH).toBe(254)
    expect(longest).toHaveLength(EMAIL_MAX_LENGTH)
    expect(normalizeEmail(longest)).toBe(longest)
    expect(normalizeEmail(`a${longest}`)).toBeNull()
  })

  it('measures the length after the whitespace is trimmed and the case is folded', () => {
    const domain = '@EXAMPLE.com'
    const longest = `${'A'.repeat(EMAIL_MAX_LENGTH - domain.length)}${domain}`

    expect(normalizeEmail(` \t${longest}\n `)).toBe(longest.toLowerCase())
    expect(normalizeEmail(` \t${longest}x\n `)).toBeNull()
  })
})

describe('the password policy', () => {
  const email = 'owner@example.com'
  const GOOD = 'Tr0ub4dor&3xyz'

  it('states its numbers', () => {
    expect([PASSWORD_MIN_LENGTH, PASSWORD_MAX_BYTES, PASSWORD_MIN_CLASSES]).toEqual([12, 72, 3])
  })

  it('accepts a password that follows every rule', () => {
    expect(checkPassword(GOOD, email)).toBeNull()
  })

  describe('the length, in characters', () => {
    it('wants at least 12 characters: 11 are refused and 12 accepted', () => {
      expect(checkPassword('Abcdefgh1!x', email)).toBe(TOO_SHORT)
      expect(checkPassword('Abcdefgh1!xy', email)).toBeNull()
    })

    it('counts a character, not a byte: a two-byte one is one', () => {
      expect(checkPassword('Abcdefgh1éé', email)).toBe(TOO_SHORT)
      expect(checkPassword('Abcdefgh1ééé', email)).toBeNull()
    })

    it('counts a character, not a UTF-16 unit: an astral one is one', () => {
      // Eleven characters, thirty-four bytes, twelve UTF-16 units: the emoji is one character.
      expect(checkPassword('Abcdefgh1!😀', email)).toBe(TOO_SHORT)
      expect(checkPassword('Abcdefgh1!😀😀', email)).toBeNull()
    })

    it('counts a lone surrogate as one character', () => {
      expect(checkPassword('Abcdefgh1!\ud800', email)).toBe(TOO_SHORT)
      expect(checkPassword('Abcdefgh1!\ud800\ud800', email)).toBeNull()
    })

    it('refuses an empty password with the length sentence, whatever the email', () => {
      expect(checkPassword('', email)).toBe(TOO_SHORT)
      expect(checkPassword('', 'someone.else@example.com')).toBe(TOO_SHORT)
    })
  })

  describe('the length, in bytes (bcrypt reads no further)', () => {
    const base = 'Abc1!'

    it('wants at most 72 bytes of ASCII: 72 are accepted and 73 refused', () => {
      const atTheLimit = base + 'x'.repeat(PASSWORD_MAX_BYTES - base.length)

      expect(Buffer.byteLength(atTheLimit)).toBe(72)
      expect(checkPassword(atTheLimit, email)).toBeNull()
      expect(checkPassword(`${atTheLimit}x`, email)).toBe(TOO_LONG)
    })

    it('counts two-byte characters twice: 72 bytes are accepted and 73 refused, with 39 characters', () => {
      const atTheLimit = `${base}${'é'.repeat(33)}x`
      const over = `${base}${'é'.repeat(34)}`

      expect([Buffer.byteLength(atTheLimit), Buffer.byteLength(over)]).toEqual([72, 73])
      expect(checkPassword(atTheLimit, email)).toBeNull()
      expect(checkPassword(over, email)).toBe(TOO_LONG)
    })

    it('counts three-byte characters three times: 72 bytes are accepted and 73 refused', () => {
      const atTheLimit = `${base}${'€'.repeat(22)}x`
      const over = `${base}${'€'.repeat(22)}xx`

      expect([Buffer.byteLength(atTheLimit), Buffer.byteLength(over)]).toEqual([72, 73])
      expect(checkPassword(atTheLimit, email)).toBeNull()
      expect(checkPassword(over, email)).toBe(TOO_LONG)
    })

    it('counts four-byte characters four times: 72 bytes are accepted and 76 refused', () => {
      expect(checkPassword(`Abc1${'😀'.repeat(17)}`, email)).toBeNull()
      expect(checkPassword(`Abc1${'😀'.repeat(18)}`, email)).toBe(TOO_LONG)
      expect(checkPassword(`Abc1!${'😀'.repeat(17)}`, email)).toBe(TOO_LONG)
    })

    it('counts a lone surrogate as the three bytes of U+FFFD, the way Buffer and bcrypt see it', () => {
      const atTheLimit = `${base}${'\ud800'.repeat(22)}x`
      const over = `${base}${'\udfff'.repeat(23)}`

      expect([Buffer.byteLength(atTheLimit), Buffer.byteLength(over)]).toEqual([72, 74])
      expect(checkPassword(atTheLimit, email)).toBeNull()
      expect(checkPassword(over, email)).toBe(TOO_LONG)
    })

    it('reports the bytes before the classes and the name, and the length before the bytes', () => {
      expect(checkPassword('x'.repeat(73), email)).toBe(TOO_LONG)
      expect(checkPassword(`owner${'x'.repeat(68)}`, email)).toBe(TOO_LONG)
      expect(checkPassword('', email)).toBe(TOO_SHORT)
    })
  })

  describe('the classes', () => {
    it.each([
      ['only lower-case letters', 'abcdefghijklmn'],
      ['only upper-case letters', 'ABCDEFGHIJKLMN'],
      ['only digits', '12345678901234'],
      ['only symbols', '!@#$%^&*()_+-='],
      ['only spaces', ' '.repeat(14)],
      ['lower-case and upper-case letters', 'abcdefGHIJKLMN'],
      ['lower-case letters and digits', 'abcdefghij12345'],
      ['upper-case letters and digits', 'ABCDEFGHIJ12345'],
      ['lower-case letters and symbols', 'abcdefghij!@#$%'],
      ['upper-case letters and symbols', 'ABCDEFGHIJ!@#$%'],
      ['digits and symbols', '12345678!@#$%^'],
      ['letters with no case beside lower-case ones', 'abcdef世世世世世世'],
      ['lower-case letters and digits that are not ASCII', 'abcdef٣٣٣٣٣٣'],
      ['an emoji beside lower-case letters', 'abcdefghij😀😀']
    ])('refuses a password of %s: two classes at most', (_label, password) => {
      expect(checkPassword(password, email)).toBe(TOO_FEW_CLASSES)
    })

    it.each([
      ['lower-case, upper-case and digits', 'abcdefGHIJ1234'],
      ['lower-case, upper-case and symbols', 'abcdefGHIJ!@#$'],
      ['lower-case, digits and symbols', 'abcdefghij12!@'],
      ['upper-case, digits and symbols', 'ABCDEFGHIJ12!@'],
      ['all four', 'abCD12!@abCD12'],
      ['letters beyond ASCII, a space and digits', 'éèà ÉÈÀ 1234 '],
      ['lower-case, upper-case and digits that are not ASCII', 'abcDEF٣٣٣٣٣٣'],
      ['lower-case, digits and an emoji', 'abcdefghi12😀😀'],
      ['lower-case letters, upper-case ones and spaces', 'abcdef GHIJKL ']
    ])('accepts a password of %s: three classes', (_label, password) => {
      expect(checkPassword(password, email)).toBeNull()
    })

    it('reports the classes before the name', () => {
      expect(checkPassword('xxownerxxxxxx', email)).toBe(TOO_FEW_CLASSES)
    })
  })

  describe('the name part of the email', () => {
    it('refuses a password that contains it, whatever its case and wherever it stands', () => {
      expect(checkPassword('xxOWNERxx-Pass1', email)).toBe(HAS_NAME)
      expect(checkPassword('xxownerxx-Pass1', email)).toBe(HAS_NAME)
      expect(checkPassword('owner-Passw0rd!', email)).toBe(HAS_NAME)
      expect(checkPassword('Passw0rd!-OWNER', email)).toBe(HAS_NAME)
    })

    it('ignores a name part of three characters and refuses one of four', () => {
      expect(checkPassword('xxabcxx-Pass1234', 'abc@example.com')).toBeNull()
      expect(checkPassword('xxabcdxx-Pass1234', 'abcd@example.com')).toBe(HAS_NAME)
      expect(checkPassword('xxabcdexx-Pass1234', 'abcde@example.com')).toBe(HAS_NAME)
    })

    it('takes the whole part before the @, a plus tag included, and nothing of what follows it', () => {
      expect(checkPassword('xxfirst.last+tagxx-P1', 'first.last+tag@example.com')).toBe(HAS_NAME)
      expect(checkPassword('xxfirst.lastxx-Pass1', 'first.last+tag@example.com')).toBeNull()
    })

    // `toLowerCase` writes a Greek capital sigma as `ς` at the end of a word and `σ` elsewhere: found by the property test below.
    it('finds a name that ends in a Greek sigma, whether or not more letters follow it', () => {
      const greek = normalizeEmail('ΝΙΚΟΣ@example.com') as string

      expect(greek).toBe('νικος@example.com')
      expect(checkPassword('ΝΙΚΟΣabcdef12', greek)).toBe(HAS_NAME)
      expect(checkPassword('ΝΙΚΟΣ-abcdef12', greek)).toBe(HAS_NAME)
      expect(checkPassword('xxνικοσxx-Pass1', greek)).toBe(HAS_NAME)
      expect(checkPassword('xxνικοςxx-Pass1', greek)).toBe(HAS_NAME)
      expect(checkPassword('xxΝΙΚΟxx-Pass1', greek)).toBeNull()
    })

    // The fold is for case, and for the one letter whose lower case depends on its place. It does not equate spellings: the eszett
    // is not `ss`, so a name written one way is not found in a password written the other.
    it('does not take the eszett for ss, nor any other spelling for another', () => {
      expect(checkPassword('xxStraße-Pass1', 'strasse@example.com')).toBeNull()
      expect(checkPassword('xxSTRASSE-Pass1', 'strasse@example.com')).toBe(HAS_NAME)
      expect(checkPassword('xxSTRASSE-Pass1', 'straße@example.com')).toBeNull()
      expect(checkPassword('xxStraße-Pass1', 'straße@example.com')).toBe(HAS_NAME)
    })

    it('does not look at the domain, and reports the length before the other rules', () => {
      expect(checkPassword('Example.com-Pass1', email)).toBeNull()
      expect(checkPassword('owner', email)).toBe(TOO_SHORT)
    })
  })
})
