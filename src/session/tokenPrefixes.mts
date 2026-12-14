/**
 * The two prefixes a session token carries in a key and in what a client sends. A module of their own, not exported from the
 * package (`lifecycle` re-exports them): `sessionData` needs the access one to refuse a token that is not an access token, and
 * `lifecycle` imports `sessionData`.
 */

/** The prefix an access token carries in a key and in `Authorization: Bearer access:<uuid>`. */
export const ACCESS_TOKEN_PREFIX = 'access:'

/** The prefix a refresh token carries in a key. The cookie holds the bare uuid; `verifySignedRefreshToken` returns the prefixed one. */
export const REFRESH_TOKEN_PREFIX = 'refresh:'
