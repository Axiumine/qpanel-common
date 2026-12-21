import { describe, expect, it } from 'vitest'

import {
  KEYGRIP_ERROR_MESSAGES,
  KeygripError,
  type KeygripErrorCode,
  RateLimitError,
  REFRESH_RACE_RETRY_CODE,
  RefreshRaceRetryError,
  RefreshRefusedError,
  SessionInputError
} from '../src/session/errors.mts'

describe('RateLimitError', () => {
  it('is an Error with a fixed message', () => {
    const error = new RateLimitError()

    expect(error).toBeInstanceOf(Error)
    expect(error.name).toBe('RateLimitError')
    expect(error.message).toBe('Too many requests')
  })
})

describe('RefreshRaceRetryError', () => {
  it('carries the code the client branches on', () => {
    const error = new RefreshRaceRetryError()

    expect(REFRESH_RACE_RETRY_CODE).toBe('REFRESH_RACE_RETRY')
    expect(error).toBeInstanceOf(Error)
    expect(error.name).toBe('RefreshRaceRetryError')
    expect(error.message).toBe('Refresh in progress')
    expect(error.code).toBe('REFRESH_RACE_RETRY')
  })
})

describe('RefreshRefusedError', () => {
  it('carries the reason and, when a lineage was revoked, its ids', () => {
    const error = new RefreshRefusedError('replayed', 'fam-1', 'admin-1')

    expect(error).toBeInstanceOf(Error)
    expect(error.name).toBe('RefreshRefusedError')
    expect(error.message).toBe('Refresh token expired or deleted')
    expect(error.reason).toBe('replayed')
    expect(error.familyId).toBe('fam-1')
    expect(error.adminId).toBe('admin-1')
    expect(error.revoked).toBe(false)
  })

  it('says whether the walk of the lineage removed a session', () => {
    expect(new RefreshRefusedError('replayed', 'fam-1', 'admin-1', true).revoked).toBe(true)
    expect(new RefreshRefusedError('replayed', 'fam-1', 'admin-1', false).revoked).toBe(false)
  })

  it('has no ids when nothing was revoked', () => {
    const error = new RefreshRefusedError('missing')

    expect(error.reason).toBe('missing')
    expect(error.familyId).toBeUndefined()
    expect(error.adminId).toBeUndefined()
  })
})

describe('SessionInputError', () => {
  it('keeps the message it is given', () => {
    const error = new SessionInputError('bad input')

    expect(error).toBeInstanceOf(Error)
    expect(error.name).toBe('SessionInputError')
    expect(error.message).toBe('bad input')
  })
})

describe('KeygripError', () => {
  const expectations: [KeygripErrorCode, RegExp][] = [
    ['KEYGRIP_RECORD_MISSING', /No Keygrip key set in Redis/],
    ['KEYGRIP_RECORD_EXISTS', /already exists/],
    ['KEYGRIP_KEK_MISMATCH', /KEYGRIP_KEK is not base64 of 32 bytes/],
    ['KEYGRIP_ROTATE_CAP', /key set is full/],
    ['KEYGRIP_RETIRE_CURRENT', /cannot be retired on its own/],
    ['KEYGRIP_RETIRE_UNKNOWN', /No key in the current set/],
    ['KEYGRIP_CONFLICT', /Another command is changing the Keygrip key set/],
    ['KEYGRIP_NOTHING_TO_UNDO', /holds a single key/]
  ]

  it.each(expectations)('%s has its own fixed message', (code, pattern) => {
    const error = new KeygripError(code)

    expect(error).toBeInstanceOf(Error)
    expect(error.name).toBe('KeygripError')
    expect(error.code).toBe(code)
    expect(error.message).toMatch(pattern)
    expect(error.message).toBe(KEYGRIP_ERROR_MESSAGES[code])
  })

  it('has exactly eight codes, each with a distinct message', () => {
    expect(Object.keys(KEYGRIP_ERROR_MESSAGES)).toHaveLength(8)
    expect(new Set(Object.values(KEYGRIP_ERROR_MESSAGES)).size).toBe(8)
  })
})
