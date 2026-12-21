import { describe, expect, expectTypeOf, it } from 'vitest'

import {
  checkSshLogins,
  formatKnockPort,
  formatSshLogin,
  isKnockPort,
  isSshUsername,
  KNOCK_MAX_DELAY_MS,
  KNOCK_MAX_OPEN_SECONDS,
  KNOCK_MAX_PORTS,
  KNOCK_PROTOCOLS,
  type KnockPort,
  type KnockProtocol,
  parseKnockPort,
  parseSshLogin,
  SSH_AUTH_METHOD_LABELS,
  SSH_AUTH_METHODS,
  SSH_LOGIN_MAX_ALTERNATIVES,
  SSH_LOGIN_MAX_STEPS,
  SSH_USERNAME_MAX,
  type SshAuthMethod
} from '../src/catalogues/ssh.mts'

describe('the values of SSH access', () => {
  it('lists the methods as sshd spells them', () => {
    expect(SSH_AUTH_METHODS).toEqual(['publickey', 'password', 'keyboard-interactive', 'gssapi-with-mic', 'hostbased'])
    expectTypeOf<SshAuthMethod>().toEqualTypeOf<
      'publickey' | 'password' | 'keyboard-interactive' | 'gssapi-with-mic' | 'hostbased'
    >()
  })

  it('names each method for the screen', () => {
    expect(SSH_AUTH_METHOD_LABELS).toEqual({
      publickey: 'Public key',
      password: 'Password',
      'keyboard-interactive': 'One-time code',
      'gssapi-with-mic': 'Kerberos (GSSAPI)',
      hostbased: 'Host-based'
    })
  })

  it('caps the ways to log in, the user names and the knocks', () => {
    expect([SSH_LOGIN_MAX_ALTERNATIVES, SSH_LOGIN_MAX_STEPS, SSH_USERNAME_MAX]).toEqual([8, 4, 128])
    expect([KNOCK_MAX_PORTS, KNOCK_MAX_DELAY_MS, KNOCK_MAX_OPEN_SECONDS]).toEqual([16, 60_000, 86_400])
  })

  it('knocks over TCP or UDP', () => {
    expect(KNOCK_PROTOCOLS).toEqual(['tcp', 'udp'])
    expectTypeOf<KnockProtocol>().toEqualTypeOf<'tcp' | 'udp'>()
  })
})

describe('isSshUsername', () => {
  it.each([
    ['one letter', 'a'],
    ['a digit first', '1admin'],
    ['an underscore first', '_apt'],
    ['upper case', 'Administrator'],
    ['dots, hyphens and underscores', 'web.deploy-user_2'],
    ['a directory user with a backslash', 'CORP\\ada'],
    ['a directory user with a domain', 'ada@corp.example'],
    ['a machine account', 'host$'],
    ['the longest one', 'a'.repeat(128)]
  ])('takes %s', (_label, name) => {
    expect(isSshUsername(name)).toBe(true)
  })

  it.each([
    ['nothing', ''],
    ['one too long', 'a'.repeat(129)],
    ['a hyphen first', '-oProxyCommand=id'],
    ['a dot first', '.hidden'],
    ['an at sign first', '@host'],
    ['a dollar first', '$HOME'],
    ['a space', 'a b'],
    ['a leading space', ' root'],
    ['a trailing newline', 'root\n'],
    ['a first line that looks right', 'root\nHost *'],
    ['a colon', 'a:b'],
    ['a comma', 'a,b'],
    ['a quote', "o'hara"],
    ['a double quote', 'a"b'],
    ['a semicolon', 'a;id'],
    ['a brace', '${HOME}'],
    ['a percent sign', 'a%h'],
    ['a slash', 'a/b'],
    ['a letter outside ASCII', 'josé']
  ])('refuses %s', (_label, name) => {
    expect(isSshUsername(name)).toBe(false)
  })
})

describe('the stored form of a way to log in', () => {
  it('joins the methods in their order with commas', () => {
    expect(formatSshLogin(['publickey'])).toBe('publickey')
    expect(formatSshLogin(['password', 'publickey', 'keyboard-interactive'])).toBe('password,publickey,keyboard-interactive')
  })

  it('reads the methods back in their order', () => {
    expect(parseSshLogin('keyboard-interactive')).toEqual(['keyboard-interactive'])
    expect(parseSshLogin('publickey,publickey,password')).toEqual(['publickey', 'publickey', 'password'])
  })

  it.each([
    ['nothing', ''],
    ['an unknown method', 'gssapi-keyex'],
    ['an unknown second step', 'publickey,telepathy'],
    ['an unknown first step', 'telepathy,publickey'],
    ['an empty step', 'publickey,'],
    ['a space', 'publickey, password'],
    ['two alternatives in one text', 'publickey password']
  ])('refuses %s', (_label, text) => {
    expect(parseSshLogin(text)).toBeNull()
  })
})

const steps = (count: number): SshAuthMethod[] => Array.from({ length: count }, () => 'publickey')

describe('checkSshLogins', () => {
  it.each([
    ['a key alone', [['publickey']]],
    ['a password alone', [['password']]],
    ['a one-time code alone', [['keyboard-interactive']]],
    ['a key then a password', [['publickey', 'password']]],
    [
      'both orders as two ways',
      [
        ['publickey', 'password'],
        ['password', 'publickey']
      ]
    ],
    ['two keys', [['publickey', 'publickey']]],
    ['all three', [['publickey', 'password', 'keyboard-interactive']]],
    ['four steps', [['publickey', 'publickey', 'publickey', 'password']]],
    ['a way and a longer one that starts the same', [['publickey'], ['publickey', 'publickey']]],
    [
      'eight ways',
      [
        ['publickey'],
        ['password'],
        ['keyboard-interactive'],
        ['publickey', 'password'],
        ['password', 'publickey'],
        ['publickey', 'keyboard-interactive'],
        ['keyboard-interactive', 'publickey'],
        ['password', 'keyboard-interactive']
      ]
    ]
  ] satisfies [string, SshAuthMethod[][]][])('takes %s', (_label, logins) => {
    expect(checkSshLogins(logins)).toBeNull()
  })

  it('refuses a list with no way', () => {
    expect(checkSshLogins([])).toBe('noAlternative')
  })

  it('refuses nine ways', () => {
    expect(checkSshLogins(Array.from({ length: 9 }, () => steps(1)))).toBe('tooManyAlternatives')
  })

  it('refuses a way with no step, wherever it is', () => {
    expect(checkSshLogins([['password'], []])).toBe('emptyAlternative')
  })

  it('refuses a way with five steps, wherever it is', () => {
    expect(checkSshLogins([['password'], steps(5)])).toBe('tooManySteps')
  })

  it.each([
    ['a password twice', [['password', 'password']]],
    ['a one-time code twice around a key', [['keyboard-interactive', 'publickey', 'keyboard-interactive']]],
    ['a repeat in the second way', [['publickey'], ['password', 'password']]]
  ] satisfies [string, SshAuthMethod[][]][])('refuses %s', (_label, logins) => {
    expect(checkSshLogins(logins)).toBe('repeatedMethod')
  })

  it('refuses the same way twice', () => {
    expect(checkSshLogins([['publickey', 'password'], ['password'], ['publickey', 'password']])).toBe('repeatedAlternative')
  })
})

describe('knock ports', () => {
  it.each([
    ['the first port', { port: 1, protocol: 'tcp' }],
    ['the last port', { port: 65_535, protocol: 'udp' }]
  ] satisfies [string, KnockPort][])('takes %s', (_label, knock) => {
    expect(isKnockPort(knock)).toBe(true)
  })

  it.each([
    ['port 0', { port: 0, protocol: 'tcp' }],
    ['port 65536', { port: 65_536, protocol: 'tcp' }],
    ['a negative port', { port: -1, protocol: 'tcp' }],
    ['a fraction', { port: 22.5, protocol: 'tcp' }],
    ['no number', { port: Number.NaN, protocol: 'tcp' }],
    ['text for a number', { port: '22' as unknown as number, protocol: 'tcp' }],
    ['another protocol', { port: 22, protocol: 'icmp' as KnockProtocol }]
  ] satisfies [string, KnockPort][])('refuses %s', (_label, knock) => {
    expect(isKnockPort(knock)).toBe(false)
  })

  it('writes a knock as its port and protocol', () => {
    expect(formatKnockPort({ port: 7000, protocol: 'udp' })).toBe('7000/udp')
  })

  it.each([
    ['7000/tcp', { port: 7000, protocol: 'tcp' }],
    ['1/udp', { port: 1, protocol: 'udp' }],
    ['65535/tcp', { port: 65_535, protocol: 'tcp' }]
  ] satisfies [string, KnockPort][])('reads %s back', (text, knock) => {
    expect(parseKnockPort(text)).toEqual(knock)
  })

  it.each([
    ['nothing', ''],
    ['a port alone', '7000'],
    ['a protocol alone', '/tcp'],
    ['a leading zero', '07000/tcp'],
    ['port 0', '0/tcp'],
    ['a port too high', '65536/tcp'],
    ['another protocol', '7000/sctp'],
    ['upper case', '7000/TCP'],
    ['text before', 'x7000/tcp'],
    ['text after', '7000/tcpx'],
    ['a colon', '7000:tcp']
  ])('refuses %s', (_label, text) => {
    expect(parseKnockPort(text)).toBeNull()
  })
})
