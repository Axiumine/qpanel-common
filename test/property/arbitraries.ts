import * as fc from 'fast-check'

/** What is syntax in some place a builder writes to: a shell, SQL, a URI, an env file, JavaScript, `redis-cli`, a glob. */
const SYNTAX = [
  ...`'"\`\\$(){}[]<>|&;:@/?#%=!*~^+,.-_ aE0`,
  ...['\u00a0', '\u2028', '\u2029', '\ufeff', '$(', '${', "'\\''"],
  ...['--', '/*', '*/', "E'", '%41', 'é', 'ユ', '😀']
]

/** A control character (C0, DEL, C1): `resolveConnection` refuses it in every field. */
const CONTROL = /\p{Cc}/u

/** One piece of hostile text: syntax half the time, any code point otherwise. Never a control character, never a lone surrogate. */
const piece = fc.oneof(
  fc.constantFrom(...SYNTAX),
  fc.string({ unit: 'binary', minLength: 1, maxLength: 1 }).filter((c) => !CONTROL.test(c) && c.isWellFormed())
)

/** Well-formed text with no control character, which is all the builders accept, thick with quoting hazards. */
export function hostileText(minLength = 0, maxLength = 16): fc.Arbitrary<string> {
  return fc.string({ unit: piece, minLength, maxLength })
}

/** One control character: C0 (a tab, a line break, NUL and the escape character among them), DEL or C1. */
export const controlCharacter: fc.Arbitrary<string> = fc
  .oneof(fc.integer({ min: 0x00, max: 0x1f }), fc.integer({ min: 0x7f, max: 0x9f }))
  .map((code) => String.fromCodePoint(code))
