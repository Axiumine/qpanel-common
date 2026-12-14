import { createHash } from 'node:crypto'

import { describe, expect, it } from 'vitest'

import { constantTimeEquals, hashSessionToken, sha256Hex } from '../src/session/digest.mts'

const sha = (value: string): string => createHash('sha256').update(value).digest('hex')

describe('sha256Hex', () => {
  it('matches the published SHA-256 vectors', () => {
    expect(sha256Hex('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
    expect(sha256Hex('')).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')
  })

  it('does not normalise: case and whitespace change the digest', () => {
    expect(sha256Hex('A@x.it')).not.toBe(sha256Hex('a@x.it'))
    expect(sha256Hex(' a')).not.toBe(sha256Hex('a'))
  })

  it('is lower-case hex of 64 characters', () => {
    expect(sha256Hex('anything')).toMatch(/^[0-9a-f]{64}$/)
  })
})

describe('hashSessionToken', () => {
  it('digests the prefixed token, so the prefix is part of the key', () => {
    expect(hashSessionToken('access:abc')).toBe(sha('access:abc'))
    expect(hashSessionToken('access:abc')).not.toBe(hashSessionToken('refresh:abc'))
    expect(hashSessionToken('access:abc')).not.toBe(sha('abc'))
  })
})

describe('constantTimeEquals', () => {
  it('is true for equal strings', () => {
    expect(constantTimeEquals('same', 'same')).toBe(true)
    expect(constantTimeEquals('', '')).toBe(true)
  })

  it('is false for different strings, whatever their length', () => {
    expect(constantTimeEquals('same', 'sama')).toBe(false)
    expect(constantTimeEquals('same', 'sam')).toBe(false)
    expect(constantTimeEquals('same', 'same-and-more')).toBe(false)
    expect(constantTimeEquals('', 'x')).toBe(false)
  })

  // UTF-8 writes every lone surrogate as U+FFFD, so a comparison that digests UTF-8 calls these equal: found by a property test.
  it('tells a lone surrogate from the replacement character and from another lone surrogate', () => {
    expect(constantTimeEquals('\ud800', '\ufffd')).toBe(false)
    expect(constantTimeEquals('\ud800', '\udfff')).toBe(false)
    expect(constantTimeEquals('a\ud800', 'a\ud801')).toBe(false)
    expect(constantTimeEquals('\ud800', '\ud800')).toBe(true)
    expect(constantTimeEquals('😀', '😀')).toBe(true)
    expect(constantTimeEquals('😀', '\ud83d')).toBe(false)
  })
})
