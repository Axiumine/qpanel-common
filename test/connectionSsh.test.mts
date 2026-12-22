import { userInfo } from 'node:os'

import { describe, expect, it } from 'vitest'

import type { SshAuthMethod } from '../src/catalogues/ssh.mts'
import { buildSshOutputs, knownHostsLines, type SshHostDescription, type SshInput } from '../src/connection/ssh.mts'
import { ConnectionInputError, type ConnectionOutput } from '../src/connection/types.mts'
import { HOSTILE_TEXTS, identityFiles, shellCall } from './support/connection.mts'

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

    expect(text(found, 'ssh.command.0')).toContain(`-o 'IdentityFile="/spare/100%%h"' -o IdentitiesOnly=yes `)
    expect(text(found, 'ssh.config')).toContain('IdentityFile "/spare/100%%h"')
  })

  it('writes by -i the key paths with no percent sign, and by IdentityFile the others, in their order', () => {
    const found = outputs({ target: host({ keyLocations: ['/a', '/b%', '/c'] }) })

    expect(text(found, 'ssh.command.0')).toContain(`-i '/a' -o 'IdentityFile="/b%%"' -i '/c' -o IdentitiesOnly=yes `)
  })

  // What the real client makes of the command and of the config: nothing is resolved or connected to, the proxy command ends
  // at once, and `-v` names every key file `ssh` is about to open, whether it is there or not. A `-i` for any of these would
  // fail this: `ssh` drops the doubled name as a file that does not exist.
  it.each(['/spare/100%h', '/spare/a%%b c', "/spare/it's #1 %d", 'C:\\spare\\100%x', '~/keys/%'])(
    'gives the real ssh the key file %j, by the command and by the config block',
    (path) => {
      const found = outputs({ target: host({ keyLocations: [path] }) })
      const offline = '-F "$config" -v -o BatchMode=yes -o ProxyCommand=/bin/true'
      const command = `ssh() { command ssh ${offline} "$@"; }\n${text(found, 'ssh.command.0') as string}`
      const block = `command ssh ${offline} web-1-deploy`
      const opened = path.replace('~', userInfo().homedir)

      expect(identityFiles(command, '')).toEqual([opened])
      expect(identityFiles(block, `${text(found, 'ssh.config') as string}\n`)).toEqual([opened])
    }
  )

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

      const identity = path.includes('%')
        ? ['-o', `IdentityFile="${path.replaceAll('%', '%%').replaceAll('\\', '\\\\')}"`]
        : ['-i', path]

      expect(shellCall(command, 'ssh').args).toEqual([
        ...identity,
        '-o',
        'IdentitiesOnly=yes',
        '-o',
        'PreferredAuthentications=publickey',
        'deploy@web1.example.net'
      ])
    }
  )

  it('doubles in a User line only a backslash that another follows', () => {
    const found = outputs({ target: host({ username: 'a\\\\b' }) })

    expect(text(found, 'ssh.config')).toContain('  User a\\\\\\b\n')
  })

  it.each(['CORP\\svc$', 'CORP\\ada', 'svc$'])('keeps the directory user name %j off the command line', (username) => {
    const found = outputs({ target: host({ username }) })
    const command = text(found, 'ssh.command.0') as string

    const alias = shellCall(command, 'ssh').args.at(-1) as string

    expect(command).not.toContain(username)
    expect(command).not.toContain('@')
    expect(text(found, 'ssh.config')).toContain(`Host ${alias}\n`)
    expect(found.get('ssh.command.0')?.label).toContain('needs the ~/.ssh/config block')
    expect(text(found, 'ssh.config')).toContain(`  User ${username}\n`)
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

    expect(text(found, 'ssh.config')).toContain('  User CORP\\ada\n')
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

describe('the methods ssh leaves off by default', () => {
  it('turns GSSAPI on for the way that uses it, in the command and in the config', () => {
    const found = outputs({ logins: [['gssapi-with-mic']] })

    expect(found.get('ssh.command.0')?.label).toBe('Log in with kerberos (GSSAPI)')
    expect(text(found, 'ssh.command.0')).toBe(
      'ssh -o PubkeyAuthentication=no -o GSSAPIAuthentication=yes -o PreferredAuthentications=gssapi-with-mic ' +
        "'deploy@web1.example.net'"
    )
    expect(text(found, 'ssh.config')).toBe(
      'Host web-1-deploy\n  HostName web1.example.net\n  User deploy\n  Port 22\n' +
        '  GSSAPIAuthentication yes\n  PreferredAuthentications gssapi-with-mic'
    )
  })

  it('turns host-based login on and says what only the global file can set', () => {
    const found = outputs({ logins: [['publickey', 'hostbased']] })

    expect(found.get('ssh.command.0')?.label).toBe(
      'Log in with public key, then host-based; needs "EnableSSHKeysign yes" in /etc/ssh/ssh_config'
    )
    expect(text(found, 'ssh.command.0')).toBe(
      "ssh -o HostbasedAuthentication=yes -o PreferredAuthentications=publickey,hostbased 'deploy@web1.example.net'"
    )
    expect(text(found, 'ssh.config')).toBe(
      '# Host-based login needs "EnableSSHKeysign yes" in /etc/ssh/ssh_config\nHost web-1-deploy\n' +
        '  HostName web1.example.net\n  User deploy\n  Port 22\n  HostbasedAuthentication yes\n' +
        '  PreferredAuthentications publickey,hostbased'
    )
  })

  it('turns neither on for a way that uses neither, even when a later way does', () => {
    const found = outputs({ logins: [['password'], ['hostbased'], ['gssapi-with-mic']] })

    expect(text(found, 'ssh.command.0')).not.toContain('Authentication=yes')
    expect(text(found, 'ssh.config')).not.toContain('Authentication yes')
    expect(text(found, 'ssh.config')).not.toContain('EnableSSHKeysign')
  })
})

describe('the shared keys of a user', () => {
  it('are tried after the user’s own, each path once', () => {
    const found = outputs({
      target: host({ keyLocations: ['~/keys/own', '~/keys/both'], identityLocations: ['~/keys/both', '~/keys/shared'] })
    })

    expect(text(found, 'ssh.command.0')).toContain("-i '~/keys/own' -i '~/keys/both' -i '~/keys/shared' -o IdentitiesOnly=yes ")
    expect(text(found, 'ssh.config')).toContain(
      '  IdentityFile "~/keys/own"\n  IdentityFile "~/keys/both"\n  IdentityFile "~/keys/shared"\n  IdentitiesOnly yes'
    )
  })

  it('are enough on their own', () => {
    const found = outputs({ target: host({ identityLocations: ['~/keys/shared'] }) })

    expect(text(found, 'ssh.command.0')).toContain("-i '~/keys/shared' -o IdentitiesOnly=yes")
  })

  it('refuses a location a command cannot carry', () => {
    expect(() => outputs({ target: host({ identityLocations: ['-oProxyCommand=x'] }) })).toThrow(
      new ConnectionInputError('SSH key location is not valid')
    )
  })
})

describe('the other addresses of the target', () => {
  const addresses = [
    { label: 'vpn', host: '10.0.0.5', port: 22 },
    { label: 'Web 1 v6', host: '2001:db8::5', port: 2200 }
  ]
  const knocking = host({ knockSequence: [{ port: 7000, protocol: 'tcp' }] })

  it('gives each a command with the first way, and names none without them', () => {
    const found = outputs({ addresses, logins: [['password'], ['publickey']] })

    expect([...found.keys()]).toEqual(['ssh.command.0', 'ssh.command.1', 'ssh.address.0', 'ssh.address.1', 'ssh.config'])
    expect(found.get('ssh.address.0')).toEqual({
      id: 'ssh.address.0',
      kind: 'command',
      language: 'shell',
      label: 'Log in with password, through vpn',
      text: "ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password 'deploy@10.0.0.5'",
      secret: false
    })
    expect(text(found, 'ssh.address.1')).toBe(
      "ssh -p 2200 -o PubkeyAuthentication=no -o PreferredAuthentications=password 'deploy@2001:db8::5'"
    )
  })

  it('knocks the address it connects to when nothing stands before the target', () => {
    const found = outputs({ target: knocking, addresses })

    expect(text(found, 'ssh.address.0')).toBe(
      "knock 10.0.0.5 7000:tcp && sleep 1 && ssh -o PreferredAuthentications=publickey 'deploy@10.0.0.5'"
    )
    expect(text(found, 'ssh.config')).toBe(
      [
        'Match originalhost web-1-deploy exec "knock web1.example.net 7000:tcp && sleep 1"',
        'Match originalhost web-1-deploy-vpn exec "knock 10.0.0.5 7000:tcp && sleep 1"',
        'Match originalhost web-1-deploy-web-1-v6 exec "knock 2001:db8::5 7000:tcp && sleep 1"',
        '',
        'Host web-1-deploy',
        '  HostName web1.example.net',
        '  User deploy',
        '  Port 22',
        '  PreferredAuthentications publickey',
        '',
        'Host web-1-deploy-vpn',
        '  HostName 10.0.0.5',
        '  User deploy',
        '  Port 22',
        '  PreferredAuthentications publickey',
        '',
        'Host web-1-deploy-web-1-v6',
        '  HostName 2001:db8::5',
        '  User deploy',
        '  Port 2200',
        '  PreferredAuthentications publickey'
      ].join('\n')
    )
  })

  it('goes through the same jumps to each, knocking the jump and never the address', () => {
    const jump = host({ name: 'Bastion', host: 'bastion.example.net', knockSequence: [{ port: 9000, protocol: 'udp' }] })
    const found = outputs({ target: knocking, jumps: [jump], addresses: [addresses[0] as (typeof addresses)[0]] })

    expect(text(found, 'ssh.address.0')).toBe(
      'knock bastion.example.net 9000:udp && sleep 1 && ssh -o PreferredAuthentications=publickey ' +
        "-J 'deploy@bastion.example.net:22' 'deploy@10.0.0.5'"
    )

    const config = text(found, 'ssh.config') ?? ''

    expect(config.split('\n').filter((line) => line.startsWith('Match'))).toEqual([
      'Match originalhost bastion-deploy exec "knock bastion.example.net 9000:udp && sleep 1"'
    ])
    expect(config).toContain(
      'Host web-1-deploy-vpn\n  HostName 10.0.0.5\n  User deploy\n  Port 22\n' +
        '  PreferredAuthentications publickey\n  ProxyJump bastion-deploy'
    )
  })

  it('numbers an address whose name another block already has', () => {
    const found = outputs({
      addresses: [
        { label: 'lan', host: '10.0.0.5', port: 22 },
        { label: 'LAN', host: '10.0.0.6', port: 22 }
      ]
    })

    expect(text(found, 'ssh.config')).toContain('Host web-1-deploy-lan\n')
    expect(text(found, 'ssh.config')).toContain('Host web-1-deploy-lan-2\n')
  })

  it.each([
    ['an empty label', { label: '', host: 'a.example.net', port: 22 }, 'SSH address label must be one line of text'],
    ['a label of two lines', { label: 'a\nb', host: 'a.example.net', port: 22 }, 'SSH address label must be one line of text'],
    ['a host that is none', { label: 'a', host: 'a b', port: 22 }, 'SSH host is not a valid host name or address'],
    ['a port out of range', { label: 'a', host: 'a.example.net', port: 0 }, 'SSH port must be an integer from 1 to 65535']
  ])('refuses %s', (_label, address, message) => {
    expect(() => outputs({ addresses: [address] })).toThrow(new ConnectionInputError(message))
  })
})

describe('knownHostsLines', () => {
  const KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMadeUp+Key/01='
  const OTHER = 'sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t'

  it('writes one line per key, every address on it, a port that is not 22 in brackets', () => {
    const hosts = [
      { host: 'Web1.Example.net', port: 22 },
      { host: '10.0.0.5', port: 2200 },
      { host: '2001:DB8::1', port: 22 },
      { host: '[2001:db8::2]', port: 2222 }
    ]
    const list = 'web1.example.net,[10.0.0.5]:2200,2001:db8::1,[2001:db8::2]:2222'

    expect(knownHostsLines({ hosts, publicKeys: [KEY, OTHER] })).toEqual([`${list} ${KEY}`, `${list} ${OTHER}`])
  })

  it('names an address and a key once', () => {
    const hosts = [
      { host: 'a.example.net', port: 22 },
      { host: 'A.example.net', port: 22 }
    ]

    expect(knownHostsLines({ hosts, publicKeys: [KEY, KEY] })).toEqual([`a.example.net ${KEY}`])
  })

  it('writes nothing without an address or without a key', () => {
    expect(knownHostsLines({ hosts: [], publicKeys: [KEY] })).toEqual([])
    expect(knownHostsLines({ hosts: [{ host: 'a.example.net', port: 22 }], publicKeys: [] })).toEqual([])
  })

  it.each([
    ['a host that is none', { host: 'a,b', port: 22 }, 'SSH host is not a valid host name or address'],
    ['a port out of range', { host: 'a.example.net', port: 65536 }, 'SSH port must be an integer from 1 to 65535']
  ])('refuses %s', (_label, address, message) => {
    expect(() => knownHostsLines({ hosts: [address], publicKeys: [KEY] })).toThrow(new ConnectionInputError(message))
  })

  it.each([
    ['a comment', `${KEY} admin@example.net`],
    ['no type', 'AAAAC3NzaC1lZDI1NTE5'],
    ['a second line', `${KEY}\nevil.example.net ssh-rsa AAAA`],
    ['a marker before it', `@cert-authority ${KEY}`],
    ['a space before it', ` ${KEY}`],
    ['characters base64 has not', 'ssh-rsa AAAA*'],
    ['padding in the middle', 'ssh-rsa AA=A'],
    ['too much padding', 'ssh-rsa AAAA===']
  ])('refuses a key with %s', (_label, key) => {
    expect(() => knownHostsLines({ hosts: [{ host: 'a.example.net', port: 22 }], publicKeys: [KEY, key] })).toThrow(
      new ConnectionInputError('SSH host key is not valid')
    )
  })
})

describe('a route with a user name a command line cannot carry', () => {
  const NOTE = 'needs the ~/.ssh/config block: OpenSSH takes no \\ or $ in a user name on a command line'
  const gate = (username: string): SshHostDescription =>
    host({ name: 'Gate', host: 'gate.example.net', username, knockSequence: [{ port: 9000, protocol: 'udp' }] })
  const target = host({ port: 2022, keyLocations: ['~/keys/first'] })
  const addresses = [
    { label: 'vpn', host: '10.0.0.5', port: 22 },
    { label: 'lan', host: '192.168.1.5', port: 22 }
  ]

  it('is reached by the config alias, which names no jump, no port and no knock on the command line', () => {
    const found = outputs({ jumps: [gate('CORP\\ada')], target, logins: [['publickey'], ['password']], addresses })
    const keyed = "-i '~/keys/first' -o IdentitiesOnly=yes -o PreferredAuthentications=publickey"

    expect(text(found, 'ssh.command.0')).toBe(`ssh ${keyed} web-1-deploy`)
    expect(found.get('ssh.command.0')?.label).toBe(`Log in with public key; ${NOTE}`)
    expect(text(found, 'ssh.command.1')).toBe('ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password web-1-deploy')
    expect(found.get('ssh.command.1')?.label).toBe(`Log in with password; ${NOTE}`)
    expect(text(found, 'ssh.address.0')).toBe(`ssh ${keyed} web-1-deploy-vpn`)
    expect(found.get('ssh.address.0')?.label).toBe(`Log in with public key, through vpn; ${NOTE}`)
    expect(text(found, 'ssh.address.1')).toBe(`ssh ${keyed} web-1-deploy-lan`)
  })

  it.each(['CORP\\ada', 'svc$', 'a$HOME', 'trailing\\'])(
    'writes %j in the config block alone, on the jump nearest or farthest',
    (username) => {
      const plain = host({ name: 'Relay', host: 'relay.example.net', username: 'relay@corp' })

      for (const jumps of [
        [gate(username), plain],
        [plain, gate(username)]
      ]) {
        const built = buildSshOutputs(input({ jumps, target, addresses }))

        expect(built.filter((output) => output.kind === 'command' && output.text.includes(username))).toEqual([])
        expect(built.filter((output) => output.text.includes('-J'))).toEqual([])
        expect(built.at(-1)?.text).toContain(`  User ${username}\n`)
      }
    }
  )

  it('goes by the alias for such a target behind a jump with a plain name', () => {
    const found = outputs({ jumps: [gate('name@corp.example')], target: host({ username: 'CORP\\svc$' }) })

    expect(text(found, 'ssh.command.0')).not.toContain('-J')
    expect(found.get('ssh.command.0')?.label).toBe(`Log in with public key; ${NOTE}`)
  })

  it('keeps -J when no user name of the route would be read', () => {
    const found = outputs({ jumps: [gate('name@corp.example')], target: host({ username: 'deploy' }) })

    expect(text(found, 'ssh.command.0')).toContain("-J 'name@corp.example@gate.example.net:22'")
    expect(found.get('ssh.command.0')?.label).toBe('Log in with public key')
  })
})
