import fc from 'fast-check'

/** What is syntax in some place a builder writes to: a shell, SQL, a URI, an env file, JavaScript, `redis-cli`, a glob. */
const SYNTAX = [
  ...`'"\`\\$(){}[]<>|&;:@/?#%=!*~^+,.-_ aE0`,
  ...['\t', '\n', '\r', '\u0001', '\u007f', '\u00a0', '\u2028', '\u2029', '\ufeff', '$(', '${', "'\\''"],
  ...['--', '/*', '*/', "E'", '%41', 'é', 'ユ', '😀']
]

/** One piece of hostile text: syntax half the time, any code point otherwise. Never NUL, never a lone surrogate. */
const piece = fc.oneof(
  fc.constantFrom(...SYNTAX),
  fc.string({ unit: 'binary', minLength: 1, maxLength: 1 }).filter((c) => c !== '\0' && c.isWellFormed())
)

/** Well-formed text with no NUL, which is all the builders accept, thick with quoting hazards. */
export function hostileText(minLength = 0, maxLength = 16): fc.Arbitrary<string> {
  return fc.string({ unit: piece, minLength, maxLength })
}
