import * as fc from 'fast-check'
import { describe, expect, it } from 'vitest'

import { constantTimeEquals, hashSessionToken, sha256Hex } from '../../src/session/digest.mts'
import { SessionInputError } from '../../src/session/errors.mts'
import { assertRedisPrefix, createKeyspace } from '../../src/session/keyspace.mts'
import { TEST_SIGNER } from '../support/sessionKeys.mts'

/** Well-formed text: a lone surrogate has no UTF-8 of its own and is not something a token can hold. */
const text = fc.string({ unit: 'binary', maxLength: 64 }).filter((value) => value.isWellFormed())

/** Any token, and the shapes the services pass. */
const token = fc.oneof(
  text,
  fc.tuple(fc.constantFrom('access:', 'refresh:', ''), fc.uuid()).map((parts) => parts.join(''))
)

const prefix = fc
  .tuple(
    fc.constantFrom('dev', 'staging', 'prod'),
    fc.oneof(
      fc.constant(''),
      fc.array(fc.stringMatching(/^[A-Za-z0-9_-]{1,8}$/), { maxLength: 2 }).map((parts) => ['test', ...parts, ''].join(':'))
    )
  )
  .map(([environment, rest]) => `qpanel_${environment}:${rest}`)

describe('digests, fuzzed', () => {
  it('sha256Hex is the SHA-256 that Web Crypto computes, as 64 lower-case hex digits', async () => {
    await fc.assert(
      fc.property(text, async (value) => {
        const digest = await globalThis.crypto.subtle.digest('SHA-256', new TextEncoder().encode(value))

        expect(sha256Hex(value)).toBe(Buffer.from(digest).toString('hex'))
        expect(sha256Hex(value)).toMatch(/^[0-9a-f]{64}$/)
      })
    )
  })

  it('constantTimeEquals agrees with ===', async () => {
    // A tiny alphabet, so that equal pairs and near misses both turn up.
    const near = fc.string({
      unit: fc.constantFrom('a', 'A', 'é', 'e\u0301', ' ', '\0', '\ud800', '\udfff', '\ufffd', '😀'),
      maxLength: 3
    })

    await fc.assert(
      fc.property(fc.oneof(near, text), fc.oneof(near, text), (a, b) => {
        expect(constantTimeEquals(a, b)).toBe(a === b)
        expect(constantTimeEquals(a, a)).toBe(true)
      })
    )
  })
})

describe('the keyspace, fuzzed', () => {
  it('a token key is the prefix, a fixed namespace and a digest: never the token, never a hash tag', async () => {
    await fc.assert(
      fc.property(prefix, token, text, (base, value, identity) => {
        const keys = createKeyspace(base, TEST_SIGNER)
        const built: [string, string][] = [
          ['', keys.session(value)],
          ['used:', keys.tombstone(value)],
          ['claim:', keys.refreshClaim(value)],
          ['rl:login:', keys.rateLimit('login', identity)]
        ]

        for (const [namespace, key] of built) {
          expect(key.startsWith(`${base}${namespace}`)).toBe(true)
          expect(key.slice(base.length + namespace.length)).toMatch(/^[0-9a-f]{64}$/)
        }

        expect(new Set(built.map(([, key]) => key)).size).toBe(built.length)
        // The index field is the session's digest: revocation through the index must name the session's own key.
        expect(keys.sessionFromIndexField(hashSessionToken(value))).toBe(keys.session(value))
      })
    )
  })

  it('two tokens never share a key', async () => {
    await fc.assert(
      fc.property(token, token, (first, second) => {
        fc.pre(first !== second)

        const keys = createKeyspace('qpanel_dev:', TEST_SIGNER)

        expect(keys.session(first)).not.toBe(keys.session(second))
      })
    )
  })

  it('an account or family id is refused, or is exactly one segment of its key', async () => {
    const id = fc.oneof(
      text,
      fc.string({ unit: fc.constantFrom('a', '1', '_', '-', ':', '{', '}', '*', ' ', '\n'), maxLength: 70 })
    )

    await fc.assert(
      fc.property(id, (value) => {
        const keys = createKeyspace('qpanel_dev:', TEST_SIGNER)

        for (const [namespace, build] of [
          ['family', keys.family],
          ['idx', keys.sessionIndex]
        ] as const) {
          let key: string

          try {
            key = build(value)
          } catch (error) {
            expect(error).toBeInstanceOf(SessionInputError)
            continue
          }

          expect(key.split(':')).toEqual(['qpanel_dev', namespace, value])
          expect(value).toMatch(/^[^{}*?[\]\s]+$/)
        }
      })
    )
  })

  it('a prefix is refused, or stays inside one environment and its test namespace', async () => {
    const near = fc
      .array(fc.constantFrom('qpanel_', 'dev', 'prod', 'staging', 'test', ':', 'a', '{', '}', '*', ' ', '\n'), { maxLength: 8 })
      .map((parts) => parts.join(''))

    await fc.assert(
      fc.property(
        fc.oneof(
          near,
          prefix,
          near.map((rest) => `qpanel_dev:${rest}`)
        ),
        (value) => {
          try {
            assertRedisPrefix(value)
          } catch (error) {
            expect(error).toBeInstanceOf(SessionInputError)

            return
          }

          const [environment, namespace, ...rest] = value.split(':')

          expect(value).toMatch(/^[A-Za-z0-9_:-]+:$/)
          expect(['qpanel_dev', 'qpanel_staging', 'qpanel_prod']).toContain(environment)
          expect(namespace === 'test' || (namespace === '' && rest.length === 0)).toBe(true)
        }
      )
    )
  })
})
