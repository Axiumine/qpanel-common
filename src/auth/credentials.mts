/*
 * The email and password rules of the admin account, shared by the services that write them and the SPA that checks them
 * before it asks. Browser-safe (ADR-010): no `node:` import, no Node global. The byte length of a password is read with
 * `TextEncoder`, which the browser and Node both have, and which counts a lone surrogate as the three bytes of U+FFFD, as
 * `Buffer.byteLength` does: the service and the form agree on every string.
 */

/** The longest email address there is (RFC 5321). */
export const EMAIL_MAX_LENGTH = 254

/** An email address as the admin table keeps it: trimmed, lower-case, one `@`, a dot in the domain, no whitespace. */
const EMAIL_SHAPE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/

/**
 * A control character (U+0000 to U+001F, U+007F to U+009F). `\s` covers the whitespace ones; the rest, NUL first, are no part of an
 * address, and PostgreSQL refuses NUL in a `text`: the lookup would fail with a 500 instead of the 401 of an unknown address.
 */
const CONTROL_CHARACTER = /\p{Cc}/u

/** `null` when `raw` is not an email address. The same normal form is the rate-limit identity and the database lookup. */
export function normalizeEmail(raw: string): string | null {
  const email = raw.trim().toLowerCase()

  return email.length <= EMAIL_MAX_LENGTH && EMAIL_SHAPE.test(email) && !CONTROL_CHARACTER.test(email) ? email : null
}

/**
 * The password policy of the admin account, which guards a credential vault and has exactly one user:
 *
 * - at least 12 characters (code points),
 * - at most 72 bytes of UTF-8, because bcrypt reads no further: a longer password would be silently cut, and two passwords that
 *   differ only after byte 72 would be the same password,
 * - at least three of the four classes: lower-case letters, upper-case letters, digits, anything else,
 * - not containing the part of the email before the `@` (when it has at least four characters).
 */
export const PASSWORD_MIN_LENGTH = 12
export const PASSWORD_MAX_BYTES = 72
export const PASSWORD_MIN_CLASSES = 3
const EMAIL_NAME_MIN_LENGTH = 4

const CLASSES = [/\p{Ll}/u, /\p{Lu}/u, /\p{Nd}/u, /[^\p{L}\p{Nd}]/u]

const UTF8 = new TextEncoder()

/**
 * Lower case that gives the same answer for the same letters wherever they stand. `toLowerCase` writes the Greek capital sigma as
 * `ς` at the end of a word and as `σ` anywhere else, so `ΝΙΚΟΣ` before an `@` and `ΝΙΚΟΣ` before more letters would not match.
 */
const fold = (text: string): string => text.toLowerCase().replaceAll('ς', 'σ')

/**
 * The first rule `password` breaks, as a sentence for the person choosing it, or `null` when it passes. `email` is the
 * normalized address (`normalizeEmail`).
 */
export function checkPassword(password: string, email: string): string | null {
  if ([...password].length < PASSWORD_MIN_LENGTH) {
    return `The password must be at least ${String(PASSWORD_MIN_LENGTH)} characters long.`
  }
  if (UTF8.encode(password).length > PASSWORD_MAX_BYTES) {
    return `The password must be at most ${String(PASSWORD_MAX_BYTES)} bytes long (about ${String(PASSWORD_MAX_BYTES)} letters and digits).`
  }
  if (CLASSES.filter((characterClass) => characterClass.test(password)).length < PASSWORD_MIN_CLASSES) {
    return 'The password must mix at least three of: lower-case letters, upper-case letters, digits and symbols.'
  }
  const name = email.slice(0, email.indexOf('@'))
  if (name.length >= EMAIL_NAME_MIN_LENGTH && fold(password).includes(fold(name))) {
    return 'The password must not contain the name part of your email address.'
  }

  return null
}
