/**
 * The shape rules of what a service record says about the software it runs: the address it is reached at (`url`), its version
 * (`version`) and where its source is (`repositoryUrl`). The CHECK constraints of `qpanel-db-setup` take everything these
 * take.
 *
 * The text is taken as it is, never trimmed. No answer says that the address or the repository exists.
 *
 * ⚠️ Browser-safe, like everything under `src/catalogues/` (ADR-010).
 */

/** The longest address of a service, or of its repository, in characters. */
export const SERVICE_URL_MAX_LENGTH = 2048

/** The longest version of a service, in characters. */
export const SERVICE_VERSION_MAX_LENGTH = 100

const CONTROL_CHARACTER = /\p{Cc}/u

// What a URL parser strips or rewrites before it reads an address (a space, a control character, `\` read as `/`), so that
// what it checked would not be what is stored.
const REWRITTEN = /[\s\p{Cc}\\]/u

// `http` or `https`, then a host with no user in front of it: a user name there is as often a token, which is a secret.
const WEB_URL = /^https?:\/\/[^/?#@]+(?:[/?#]|$)/i

// An SSH address may name its user, never a password.
const SSH_URL = /^ssh:\/\/(?:[^/?#@:]+@)?[^/?#@]+(?:[/?#]|$)/i

// The short form `git` writes: no scheme, and the path after a colon.
const SCP_ADDRESS = /^git@(?:[A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\]):./

// The length in characters, as PostgreSQL counts them.
function lengthOf(value: string): number {
  return [...value].length
}

function isWritableAddress(value: string): boolean {
  return value.isWellFormed() && !REWRITTEN.test(value) && lengthOf(value) <= SERVICE_URL_MAX_LENGTH
}

/** `true` for an `http` or `https` address with a host, without a user name or a password, of at most 2048 characters. */
export function isServiceUrl(value: string): boolean {
  return isWritableAddress(value) && WEB_URL.test(value) && URL.canParse(value)
}

/**
 * `true` for the address of a repository, of at most 2048 characters: `http`, `https`, `ssh` or `git@host:path`. It holds no
 * password, and an `http` or `https` one no user name either.
 */
export function isRepositoryUrl(value: string): boolean {
  return (
    isWritableAddress(value) &&
    (SCP_ADDRESS.test(value) || ((WEB_URL.test(value) || SSH_URL.test(value)) && URL.canParse(value)))
  )
}

/** `true` for a version: 1 to 100 characters, none of them a control character. */
export function isServiceVersion(value: string): boolean {
  return value !== '' && value.isWellFormed() && !CONTROL_CHARACTER.test(value) && lengthOf(value) <= SERVICE_VERSION_MAX_LENGTH
}
