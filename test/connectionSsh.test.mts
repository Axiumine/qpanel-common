import { describe, expect, it } from 'vitest'

import type { SshAuthMethod } from '../src/catalogues/ssh.mts'
import { buildSshOutputs, type SshHostDescription, type SshInput } from '../src/connection/ssh.mts'
import { ConnectionInputError, type ConnectionOutput } from '../src/connection/types.mts'
import { HOSTILE_TEXTS, shellCall } from './support/connection.mts'

function host(overrides: Partial<SshHostDescription> = {}): SshHostDescription {
  return {
    name: 'Web 1',
    host: 'web1.example.net',
    port: 22,
    username: 'deploy',
    keyLocations: [],
    knockSequence: [],
    knockCloseSequence: [],
    knockDelayMs: null,
    ...overrides
  }
}

function input(overrides: Partial<SshInput> = {}): SshInput {
  return { target: host(), logins: [['publickey']], jumps: [], ...overrides }
}

function outputs(overrides: Partial<SshInput> = {}): Map<string, ConnectionOutput> {
  return new Map(buildSshOutputs(input(overrides)).map((output) => [output.id, output]))
}

function text(found: Map<string, ConnectionOutput>, id: string): string | undefined {
  return found.get(id)?.text
}

describe('the ssh command of each way to log in', () => {
  it('is the plain command for a key held by the agent, on the default port', () => {
    expect(outputs().get('ssh.command.0')).toEqual({
      id: 'ssh.command.0',
      kind: 'command',
      language: 'shell',
      label: 'Log in with public key',
      text: "ssh -o PreferredAuthentications=publickey 'deploy@web1.example.net'",
      secret: false
    })
  })

  it('names another port, and each key file with IdentitiesOnly', () => {
    const found = outputs({ target: host({ port: 13000, keyLocations: ['~/keys/first', '/srv/spare keys/second'] }) })

    expect(text(found, 'ssh.command.0')).toBe(
      "ssh -p 13000 -i '~/keys/first' -i '/srv/spare keys/second' -o IdentitiesOnly=yes " +
        "-o PreferredAuthentications=publickey 'deploy@web1.example.net'"
    )
  })

  it('turns public keys off for a way without one, whatever keys the user has', () => {
    const found = outputs({ target: host({ keyLocations: ['~/keys/first'] }), logins: [['password']] })

    expect(text(found, 'ssh.command.0')).toBe(
      "ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password 'deploy@web1.example.net'"
    )
  })

  it('gives each way its own command, in order, with its steps in order and each method once', () => {
    const logins: SshAuthMethod[][] = [
      ['password', 'publickey', 'publickey', 'keyboard-interactive'],
      ['keyboard-interactive', 'password']
    ]
    const found = outputs({ logins })

    expect(found.get('ssh.command.0')?.label).toBe('Log in with password, then public key, then public key, then one-time code')
    expect(text(found, 'ssh.command.0')).toBe(
      "ssh -o PreferredAuthentications=password,publickey,keyboard-interactive 'deploy@web1.example.net'"
    )
    expect(found.get('ssh.command.1')?.label).toBe('Log in with one-time code, then password')
    expect(text(found, 'ssh.command.1')).toBe(
      "ssh -o PubkeyAuthentication=no -o PreferredAuthentications=keyboard-interactive,password 'deploy@web1.example.net'"
    )
    expect([...found.keys()]).toEqual(['ssh.command.0', 'ssh.command.1', 'ssh.config'])
  })

  it('doubles a percent sign in a key path, which ssh would expand', () => {
    const found = outputs({ target: host({ keyLocations: ['/spare/100%h'] }) })

    expect(text(found, 'ssh.command.0')).toContain("-i '/spare/100%%h' ")
    expect(text(found, 'ssh.config')).toContain('IdentityFile "/spare/100%%h"')
  })

  it.each([
    ['bare', '2001:db8::1'],
    ['in brackets', '[2001:db8::1]']
  ])('writes an IPv6 target without brackets, given %s', (_label, address) => {
    const found = outputs({ target: host({ host: address }) })

    expect(text(found, 'ssh.command.0')).toBe("ssh -o PreferredAuthentications=publickey 'deploy@2001:db8::1'")
    expect(text(found, 'ssh.config')).toContain('  HostName 2001:db8::1\n')
  })

  it.each(HOSTILE_TEXTS.filter((value) => !/[\u0000-\u001f\u007f"]/.test(value) && !value.startsWith('-')).map((v) => [v]))(
    'passes a key path of %j to ssh as one argument',
    (path) => {
      const command = text(outputs({ target: host({ keyLocations: [path] }) }), 'ssh.command.0') as string

      expect(shellCall(command, 'ssh').args).toEqual([
        '-i',
        path.replaceAll('%', '%%'),
        '-o',
        'IdentitiesOnly=yes',
        '-o',
        'PreferredAuthentications=publickey',
        'deploy@web1.example.net'
      ])
    }
  )

  it('passes a directory user name with a backslash and a dollar to ssh as it is', () => {
    const command = text(outputs({ target: host({ username: 'CORP\\svc$' }) }), 'ssh.command.0') as string

    expect(shellCall(command, 'ssh').args.at(-1)).toBe('CORP\\svc$@web1.example.net')
  })
})

describe('port knocking', () => {
  const knocked = host({
    host: '192.0.2.10',
    knockSequence: [
      { port: 7000, protocol: 'tcp' },
      { port: 8000, protocol: 'udp' }
    ],
    knockCloseSequence: [{ port: 9000, protocol: 'tcp' }],
    knockDelayMs: 150
  })

  it('knocks the ports in order, with the pause between them, and the closing ones apart', () => {
    const found = outputs({ target: knocked })

    expect(found.get('ssh.knock.0')).toEqual({
      id: 'ssh.knock.0',
      kind: 'command',
      language: 'shell',
      label: 'Knock Web 1',
      text: 'knock -d 150 192.0.2.10 7000:tcp 8000:udp',
      secret: false
    })
    expect(found.get('ssh.knockClose.0')).toEqual({
      id: 'ssh.knockClose.0',
      kind: 'command',
      language: 'shell',
      label: 'Close after the session: Web 1',
      text: 'knock -d 150 192.0.2.10 9000:tcp',
      secret: false
    })
    expect([...found.keys()]).toEqual(['ssh.knock.0', 'ssh.knockClose.0', 'ssh.command.0', 'ssh.config'])
  })

  it('knocks before ssh connects, in the command and in the config', () => {
    const found = outputs({ target: knocked })

    expect(text(found, 'ssh.command.0')).toBe(
      "knock -d 150 192.0.2.10 7000:tcp 8000:udp && sleep 1 && ssh -o PreferredAuthentications=publickey 'deploy@192.0.2.10'"
    )
    expect(text(found, 'ssh.config')).toBe(
      [
        'Match originalhost web-1-deploy exec "knock -d 150 192.0.2.10 7000:tcp 8000:udp && sleep 1"',
        '',
        'Host web-1-deploy',
        '  HostName 192.0.2.10',
        '  User deploy',
        '  Port 22',
        '  PreferredAuthentications publickey'
      ].join('\n')
    )
  })

  it('names no pause when none is recorded, and writes an IPv6 host bare', () => {
    const found = outputs({ target: host({ host: '2001:db8::1', knockSequence: [{ port: 1, protocol: 'tcp' }] }) })

    expect(text(found, 'ssh.knock.0')).toBe('knock 2001:db8::1 1:tcp')
  })

  it('names a pause of zero', () => {
    const found = outputs({ target: host({ knockSequence: [{ port: 1, protocol: 'tcp' }], knockDelayMs: 0 }) })

    expect(text(found, 'ssh.knock.0')).toBe('knock -d 0 web1.example.net 1:tcp')
  })

  it('does not knock a server that needs none', () => {
    const found = outputs()

    expect([...found.keys()]).toEqual(['ssh.command.0', 'ssh.config'])
    expect(text(found, 'ssh.config')).not.toContain('knock')
  })
})

describe('a route through jump hosts', () => {
  const first = host({
    name: 'Bastion',
    host: '203.0.113.5',
    port: 2222,
    username: 'jump',
    keyLocations: ['~/keys/bastion'],
    knockSequence: [{ port: 4000, protocol: 'udp' }]
  })
  const second = host({
    name: 'Inner',
    host: 'fd00::2',
    username: 'relay',
    knockSequence: [{ port: 5000, protocol: 'tcp' }],
    knockCloseSequence: [{ port: 5001, protocol: 'tcp' }]
  })
  const route = { jumps: [first, second], target: host({ host: 'db.internal', username: 'dba' }) }

  it('jumps through each in order, knocking the first one before connecting', () => {
    expect(text(outputs(route), 'ssh.command.0')).toBe(
      'knock 203.0.113.5 4000:udp && sleep 1 && ssh -o PreferredAuthentications=publickey ' +
        "-J 'jump@203.0.113.5:2222,relay@[fd00::2]:22' 'dba@db.internal'"
    )
  })

  it('says from where each later host is knocked, and counts the hops from the first', () => {
    const found = outputs(route)

    expect(found.get('ssh.knock.0')?.label).toBe('Knock Bastion')
    expect(found.get('ssh.knock.1')?.label).toBe('Knock Inner, from Bastion')
    expect(found.get('ssh.knockClose.1')?.label).toBe('Close after the session: Inner, from Bastion')
    expect([...found.keys()]).toEqual(['ssh.knock.0', 'ssh.knock.1', 'ssh.knockClose.1', 'ssh.command.0', 'ssh.config'])
  })

  it('writes a config block per host, each through the one before, and the way to log in on the target alone', () => {
    expect(text(outputs(route), 'ssh.config')).toBe(
      [
        'Match originalhost bastion-jump exec "knock 203.0.113.5 4000:udp && sleep 1"',
        '',
        'Host bastion-jump',
        '  HostName 203.0.113.5',
        '  User jump',
        '  Port 2222',
        '  IdentityFile "~/keys/bastion"',
        '  IdentitiesOnly yes',
        '',
        '# Knock from bastion-jump first: knock fd00::2 5000:tcp',
        'Host inner-relay',
        '  HostName fd00::2',
        '  User relay',
        '  Port 22',
        '  ProxyJump bastion-jump',
        '',
        'Host web-1-dba',
        '  HostName db.internal',
        '  User dba',
        '  Port 22',
        '  PreferredAuthentications publickey',
        '  ProxyJump inner-relay'
      ].join('\n')
    )
  })

  it('connects through a jump that needs no knock without one', () => {
    const found = outputs({ jumps: [host({ name: 'gate', host: 'gate.example.net' })] })

    expect(text(found, 'ssh.command.0')).toBe(
      "ssh -o PreferredAuthentications=publickey -J 'deploy@gate.example.net:22' 'deploy@web1.example.net'"
    )
    expect(text(found, 'ssh.config')?.startsWith('Host gate-deploy\n')).toBe(true)
    expect(text(found, 'ssh.config')).not.toContain('#')
  })

  it('does not knock before connecting when only the target, behind a jump, needs it', () => {
    const found = outputs({
      jumps: [host({ name: 'gate', host: 'gate.example.net' })],
      target: host({ knockSequence: [{ port: 7, protocol: 'tcp' }] })
    })

    expect(text(found, 'ssh.command.0')?.startsWith('ssh ')).toBe(true)
    expect(text(found, 'ssh.config')).toContain(
      '# Knock from gate-deploy first: knock web1.example.net 7:tcp\nHost web-1-deploy'
    )
    expect(text(found, 'ssh.config')).not.toContain('Match')
  })
})

describe('the config alias and values', () => {
  it('is a snippet of the ssh config file, with the steps of the first way, each method once and no secret', () => {
    const found = outputs({
      logins: [['publickey', 'publickey', 'password'], ['keyboard-interactive']]
    })

    expect(found.get('ssh.config')).toStrictEqual({
      id: 'ssh.config',
      kind: 'snippet',
      language: 'text',
      label: '~/.ssh/config',
      text: [
        'Host web-1-deploy',
        '  HostName web1.example.net',
        '  User deploy',
        '  Port 22',
        '  PreferredAuthentications publickey,password'
      ].join('\n'),
      secret: false
    })
  })

  it.each([
    ['spaces and capitals', 'Main DB Server', 'ada', 'main-db-server-ada'],
    ['a run of other characters', 'db (old) #2', 'ada', 'db-old-2-ada'],
    ['a name with nothing a config takes', 'ユーザー', 'ada', 'ada'],
    ['leading punctuation', '*prod*', 'ada', 'prod-ada'],
    ['dots and underscores', 'web_1.lan', 'CORP\\Ada$', 'web_1.lan-corp-ada-']
  ])('makes the alias of %s', (_label, name, username, alias) => {
    expect(text(outputs({ target: host({ name, username }) }), 'ssh.config')?.split('\n')[0]).toBe(`Host ${alias}`)
  })

  // `ssh` uses the first block of a name it finds: two hosts that give one alias must not give one name.
  describe('when two hosts of the route give the same alias', () => {
    const configLines = (route: Partial<SshInput>): string[] => (text(outputs(route), 'ssh.config') ?? '').split('\n')

    it('numbers the second, so each block and each ProxyJump names one host', () => {
      const lines = configLines({
        jumps: [host({ name: 'Web 1', host: 'jump.example.net' })],
        target: host({ name: 'web-1', host: 'target.example.net' })
      })

      expect(lines.filter((line) => line.startsWith('Host '))).toEqual(['Host web-1-deploy', 'Host web-1-deploy-2'])
      expect(lines).toContain('  HostName jump.example.net')
      expect(lines.at(-1)).toBe('  ProxyJump web-1-deploy')
      expect(lines[lines.indexOf('Host web-1-deploy-2') + 1]).toBe('  HostName target.example.net')
    })

    it('numbers the third as well, counting on from the second', () => {
      const lines = configLines({
        jumps: [host({ name: 'Web 1' }), host({ name: 'web 1' })],
        target: host({ name: 'WEB.1'.replace('.', '-') })
      })

      expect(lines.filter((line) => line.startsWith('Host '))).toEqual([
        'Host web-1-deploy',
        'Host web-1-deploy-2',
        'Host web-1-deploy-3'
      ])
    })

    it('does not give a host the number that another host has as its own alias', () => {
      const lines = configLines({
        jumps: [host({ name: 'web-1' }), host({ name: 'Web 1' })],
        target: host({ name: 'web-1', username: 'deploy-2' })
      })

      expect(lines.filter((line) => line.startsWith('Host '))).toEqual([
        'Host web-1-deploy',
        'Host web-1-deploy-2',
        'Host web-1-deploy-2-2'
      ])
    })

    it('names the knocked host and the jump it comes from by their own aliases', () => {
      const first = host({ name: 'Gate', host: 'gate.example.net', knockSequence: [{ port: 4000, protocol: 'udp' }] })
      const second = host({
        name: 'gate',
        host: 'inner.example.net',
        knockSequence: [{ port: 5000, protocol: 'tcp' }]
      })
      const lines = configLines({ jumps: [first, second], target: host() })

      expect(lines[0]).toBe('Match originalhost gate-deploy exec "knock gate.example.net 4000:udp && sleep 1"')
      expect(lines).toContain('# Knock from gate-deploy first: knock inner.example.net 5000:tcp')
      expect(lines).toContain('Host gate-deploy-2')
      expect(lines).toContain('  ProxyJump gate-deploy-2')
    })

    it('leaves every alias alone when there is no clash', () => {
      const lines = configLines({ jumps: [host({ name: 'Gate', host: 'gate.example.net' })] })

      expect(lines.filter((line) => line.startsWith('Host '))).toEqual(['Host gate-deploy', 'Host web-1-deploy'])
    })
  })

  it('doubles each backslash of a user name and of a key path, which ssh would read as an escape', () => {
    const found = outputs({ target: host({ username: 'CORP\\ada', keyLocations: ['C:\\spare\\first'] }) })

    expect(text(found, 'ssh.config')).toContain('  User CORP\\\\ada\n')
    expect(text(found, 'ssh.config')).toContain('  IdentityFile "C:\\\\spare\\\\first"\n')
  })
})

describe('input the commands cannot carry', () => {
  const refused = (overrides: Partial<SshInput>, message: string): void => {
    expect(() => buildSshOutputs(input(overrides))).toThrow(new ConnectionInputError(message))
  }

  it.each([
    ['an empty name', { name: '' }, 'Server name must be one line of text'],
    ['a name of two lines', { name: 'a\nHost *' }, 'Server name must be one line of text'],
    ['a name with a delete character', { name: 'a\u007f' }, 'Server name must be one line of text'],
    ['a name with a lone surrogate', { name: 'a\ud800' }, 'Server name must be one line of text'],
    ['an empty host', { host: '' }, 'SSH host is not a valid host name or address'],
    ['a host that reads as an option', { host: '-oProxyCommand=id' }, 'SSH host is not a valid host name or address'],
    ['a host with a shell character', { host: 'a;id' }, 'SSH host is not a valid host name or address'],
    ['a host with a port', { host: 'web1:22' }, 'SSH host is not a valid host name or address'],
    ['port 0', { port: 0 }, 'SSH port must be an integer from 1 to 65535'],
    ['a port too high', { port: 65_536 }, 'SSH port must be an integer from 1 to 65535'],
    ['a user name with a space', { username: 'a b' }, 'SSH user name is not valid'],
    ['an empty key location', { keyLocations: ['ok', ''] }, 'SSH key location is not valid'],
    ['a key location of two lines', { keyLocations: ['a\nb'] }, 'SSH key location is not valid'],
    ['a key location that reads as an option', { keyLocations: ['-F/spare/x'] }, 'SSH key location is not valid'],
    ['a key location with a double quote', { keyLocations: ['a"b'] }, 'SSH key location is not valid'],
    ['a knock port that is none', { knockSequence: [{ port: 0, protocol: 'tcp' }] }, 'Knock port is not valid'],
    ['a closing port that is none', { knockCloseSequence: [{ port: 70_000, protocol: 'tcp' }] }, 'Knock port is not valid'],
    ['a negative pause', { knockDelayMs: -1 }, 'Knock delay is not valid'],
    ['a pause too long', { knockDelayMs: 60_001 }, 'Knock delay is not valid'],
    ['a pause that is a fraction', { knockDelayMs: 1.5 }, 'Knock delay is not valid']
  ] satisfies [string, Partial<SshHostDescription>, string][])(
    'refuses %s, on the target and on a jump',
    (_label, bad, message) => {
      refused({ target: host(bad) }, message)
      refused({ jumps: [host(), host(bad)] }, message)
    }
  )

  it.each([[0], [60_000]])('takes a pause of %i', (knockDelayMs) => {
    expect(() => buildSshOutputs(input({ target: host({ knockDelayMs }) }))).not.toThrow()
  })

  it('takes a key location that holds a hyphen inside', () => {
    expect(() => buildSshOutputs(input({ target: host({ keyLocations: ['a-b'] }) }))).not.toThrow()
  })

  it.each([
    ['no way to log in', []],
    ['an empty way', [[]]]
  ] satisfies [string, SshAuthMethod[][]][])('refuses %s', (_label, logins) => {
    refused({ logins }, 'SSH login methods are not valid')
  })
})
