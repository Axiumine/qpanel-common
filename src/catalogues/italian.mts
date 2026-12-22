/**
 * The shape rules of the Italian identifiers a client record holds: partita IVA (`vatNumber`), codice fiscale (`taxCode`) and
 * codice destinatario SDI (`sdiCode`). Each answers whether the text is well formed, check digit or check character included
 * where the identifier has one. None says the identifier exists or belongs to anybody.
 *
 * The text is taken as it is: no spaces, no `IT` prefix, no separators. Letters are read in either case.
 *
 * ⚠️ Browser-safe, like everything under `src/catalogues/` (ADR-010).
 */

const ELEVEN_DIGITS = /^\d{11}$/

// Fifteen letters or digits and the check letter. The positions that hold a digit may hold a letter instead (omocodia), so the
// shape is left to the check character.
// `i` without `u` folds ASCII only, so no other letter passes and then changes length in `toUpperCase`.
const TAX_CODE = /^[A-Z0-9]{15}[A-Z]$/i

const SDI_CODE = /^[A-Z0-9]{7}$/i

const LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'

// What a character weighs in an odd position (first, third, …), by its value: a digit is itself, a letter its place from 0.
const ODD_WEIGHTS = [1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23]

function taxCharacterValue(character: string): number {
  const letter = LETTERS.indexOf(character)

  return letter === -1 ? Number(character) : letter
}

/**
 * `true` for a partita IVA: 11 digits, the last one the check digit of the other ten (every second digit of those doubled, less
 * 9 when over 9, and the check digit what their sum lacks to a multiple of 10).
 */
export function isValidPartitaIva(value: string): boolean {
  if (!ELEVEN_DIGITS.test(value)) return false

  const sum = [...value.slice(0, 10)].reduce((total, digit, index) => {
    const weighted = Number(digit) * (1 + (index % 2))

    return total + (weighted > 9 ? weighted - 9 : weighted)
  }, 0)

  return (10 - (sum % 10)) % 10 === Number(value[10])
}

/**
 * `true` for a codice fiscale: 16 characters of which the last is the check letter of the other fifteen, or the 11 digits of a
 * company's (or a provisional) one, with the check digit of a partita IVA.
 */
export function isValidCodiceFiscale(value: string): boolean {
  if (isValidPartitaIva(value)) return true

  if (!TAX_CODE.test(value)) return false

  const code = value.toUpperCase()
  const sum = [...code.slice(0, 15)].reduce((total, character, index) => {
    const worth = taxCharacterValue(character)

    return total + (index % 2 === 0 ? (ODD_WEIGHTS[worth] as number) : worth)
  }, 0)

  return code[15] === LETTERS[sum % 26]
}

/** `true` for a codice destinatario SDI: 7 letters or digits. */
export function isValidSdiCode(value: string): boolean {
  return SDI_CODE.test(value)
}
