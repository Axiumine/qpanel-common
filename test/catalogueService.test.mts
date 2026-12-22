import { describe, expect, it } from 'vitest'

import {
  isRepositoryUrl,
  isServiceUrl,
  isServiceVersion,
  SERVICE_URL_MAX_LENGTH,
  SERVICE_VERSION_MAX_LENGTH
} from '../src/catalogues/service.mts'

// An address of `length` characters.
const padded = (start: string, length: number, character = 'a'): string => `${start}${character.repeat(length - start.length)}`

const WEB = [
  'https://shop.example.com',
  'http://localhost:8080/health?probe=1#top',
  'HTTPS://Shop.Example.COM/a',
  'https://[2001:db8::1]:8443/x',
  'http://192.0.2.10',
  'https://caffè.example/menu',
  'https://example.com/@handle?mail=a@b#c@d',
  'https://example.com?x=1',
  'https://example.com#x'
]

const NEVER: [string, string][] = [
  ['nothing', ''],
  ['a host with no scheme', 'shop.example.com'],
  ['another scheme', 'ftp://example.com'],
  ['a script', 'javascript:alert(1)'],
  ['one slash', 'https:/example.com'],
  ['no host', 'https://'],
  ['no host before a path', 'https:///path'],
  ['a user name', 'https://admin@example.com'],
  ['a user name and a password', 'https://admin:hunter2@example.com/'],
  ['a second at sign', 'http://a@b@example.com'],
  ['a space before', ' https://example.com'],
  ['a space inside', 'https://example.com/a b'],
  ['a line break after', 'https://example.com\n'],
  ['a control character', 'https://example.com/\u0001'],
  ['a backslash', 'https://example.com\\@other.example'],
  ['a lone surrogate', 'https://example.com/\ud800'],
  ['a port out of range', 'https://example.com:70000'],
  ['a host no parser takes', 'https://[zz]/'],
  ['text before the scheme', 'see:https://example.com']
]

describe('isServiceUrl', () => {
  it.each(WEB)('takes %s', (value) => {
    expect(isServiceUrl(value)).toBe(true)
  })

  it.each(NEVER)('refuses %s', (_label, value) => {
    expect(isServiceUrl(value)).toBe(false)
  })

  it.each(['ssh://git@example.com/repo.git', 'git@example.com:team/repo.git'])('refuses the repository address %s', (value) => {
    expect(isServiceUrl(value)).toBe(false)
  })

  it('takes 2048 characters and no more, counting a character of two units once', () => {
    expect(SERVICE_URL_MAX_LENGTH).toBe(2048)
    expect(isServiceUrl(padded('https://example.com/', 2048))).toBe(true)
    expect(isServiceUrl(padded('https://example.com/', 2049))).toBe(false)
    expect(isServiceUrl(`https://example.com/${'😀'.repeat(2028)}`)).toBe(true)
    expect(isServiceUrl(`https://example.com/${'😀'.repeat(2029)}`)).toBe(false)
  })
})

describe('isRepositoryUrl', () => {
  it.each([
    ...WEB,
    'ssh://example.com/team/repo.git',
    'SSH://git@example.com:2222/repo',
    'ssh://deploy@[2001:db8::1]/repo',
    'ssh://example.com',
    'git@github.com:team/repo.git',
    'git@git.internal_host:repo',
    'git@192.0.2.4:/srv/repo.git',
    'git@[2001:db8::1]:repo.git'
  ])('takes %s', (value) => {
    expect(isRepositoryUrl(value)).toBe(true)
  })

  it.each<[string, string]>([
    ...NEVER,
    ['a password in an SSH address', 'ssh://git:hunter2@example.com/repo'],
    ['an empty password', 'ssh://git:@example.com/repo'],
    ['an empty user name', 'ssh://@example.com/repo'],
    ['an SSH address with no host', 'ssh:///repo'],
    ['an SSH address with one slash', 'ssh:/example.com/repo'],
    ['an SSH port out of range', 'ssh://example.com:70000/repo'],
    ['the git protocol', 'git://example.com/repo'],
    ['text before an SSH scheme', 'see:ssh://example.com/repo'],
    ['the short form of another user', 'deploy@example.com:repo'],
    ['the short form in capitals', 'GIT@example.com:repo'],
    ['the short form with no path', 'git@example.com:'],
    ['the short form with no colon', 'git@example.com/repo'],
    ['the short form with no host', 'git@:repo'],
    ['the short form with a second user', 'git@a@example.com:repo'],
    ['the short form with a space', 'git@example.com:a repo'],
    ['an unclosed address in brackets', 'git@[2001:db8::1:repo'],
    ['text before the short form', 'x-git@example.com:repo']
  ])('refuses %s', (_label, value) => {
    expect(isRepositoryUrl(value)).toBe(false)
  })

  it('takes 2048 characters and no more', () => {
    expect(isRepositoryUrl(padded('git@example.com:', 2048))).toBe(true)
    expect(isRepositoryUrl(padded('git@example.com:', 2049))).toBe(false)
  })
})

describe('isServiceVersion', () => {
  it.each(['1', '22.04 LTS', 'v5.6.0-rc.1+build', ' padded ', 'caffè'])('takes %j', (value) => {
    expect(isServiceVersion(value)).toBe(true)
  })

  it.each([
    ['nothing', ''],
    ['a line break', '1\n2'],
    ['a tab', '1\t'],
    ['a control character of C1', '1\u0085'],
    ['a lone surrogate', '1\ud800']
  ])('refuses %s', (_label, value) => {
    expect(isServiceVersion(value)).toBe(false)
  })

  it('takes 100 characters and no more, counting a character of two units once', () => {
    expect(SERVICE_VERSION_MAX_LENGTH).toBe(100)
    expect(isServiceVersion('😀'.repeat(100))).toBe(true)
    expect(isServiceVersion('1'.repeat(101))).toBe(false)
  })
})
