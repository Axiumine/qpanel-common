import { execFileSync } from 'node:child_process'
import {
  chmodSync,
  closeSync,
  constants,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync
} from 'node:fs'
import { tmpdir, userInfo } from 'node:os'
import { join } from 'node:path'

import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest'

import {
  addMasterKeyVersion,
  MASTER_KEY_LENGTH,
  MasterKeyError,
  type MasterKeyRing,
  parseMasterKeyRing,
  readMasterKeyRing,
  serializeMasterKeyRing
} from '../src/encryption/masterKeyRing.mts'

// Every real call passes through; a test can make the next `readFileSync` fail, or look at how the calls were made.
vi.mock('node:os', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:os')>()

  return { ...actual, userInfo: vi.fn(actual.userInfo) }
})

vi.mock('node:fs', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:fs')>()

  return {
    ...actual,
    readFileSync: vi.fn(actual.readFileSync),
    openSync: vi.fn(actual.openSync),
    closeSync: vi.fn(actual.closeSync),
    lstatSync: vi.fn(actual.lstatSync)
  }
})

const KEY_1 = Buffer.alloc(32, 0x11)
const KEY_2 = Buffer.alloc(32, 0x22)
const KEY_3 = Buffer.alloc(32, 0x33)

function ringJson(current: unknown, keys: unknown): string {
  return JSON.stringify({ current, keys })
}

const VALID_JSON = ringJson(2, { '1': KEY_1.toString('base64'), '2': KEY_2.toString('base64') })

function expectMasterKeyError(action: () => unknown, message: string): void {
  let caught: unknown

  try {
    action()
  } catch (error) {
    caught = error
  }

  expect(caught).toBeInstanceOf(MasterKeyError)
  expect((caught as MasterKeyError).name).toBe('MasterKeyError')
  expect((caught as MasterKeyError).message).toBe(message)
  expect((caught as MasterKeyError).cause).toBeUndefined()
}

afterEach(() => {
  vi.mocked(readFileSync).mockClear()
  vi.mocked(openSync).mockClear()
  vi.mocked(closeSync).mockClear()
  vi.restoreAllMocks()
})

describe('parseMasterKeyRing', () => {
  it('parses a ring: current, every version, every key', () => {
    const ring = parseMasterKeyRing(VALID_JSON)

    expect(ring.current).toBe(2)
    expect([...ring.keys.keys()]).toEqual([1, 2])
    expect(ring.keys.get(1)?.equals(KEY_1)).toBe(true)
    expect(ring.keys.get(2)?.equals(KEY_2)).toBe(true)
    expect(Buffer.isBuffer(ring.keys.get(1))).toBe(true)
  })

  it('accepts a current version that is not the highest, and a single key', () => {
    expect(parseMasterKeyRing(ringJson(1, { '1': KEY_1.toString('base64'), '2': KEY_2.toString('base64') })).current).toBe(1)
    expect(parseMasterKeyRing(ringJson(7, { '7': KEY_1.toString('base64') })).keys.size).toBe(1)
  })

  it('accepts a version above 2^31', () => {
    expect(parseMasterKeyRing(ringJson(4294967296, { '4294967296': KEY_1.toString('base64') })).current).toBe(4294967296)
  })

  it('accepts every byte value in a key', () => {
    const key = Buffer.from(Array.from({ length: 32 }, (_unused, index) => 255 - index * 8))

    expect(
      parseMasterKeyRing(ringJson(1, { '1': key.toString('base64') }))
        .keys.get(1)
        ?.equals(key)
    ).toBe(true)
  })

  it('refuses text that is not JSON, without quoting any of it', () => {
    const text = `{"current":1,"keys":{"1":"${KEY_1.toString('base64')}"`

    expectMasterKeyError(() => parseMasterKeyRing(text), 'Master key ring is not valid JSON')
    expectMasterKeyError(() => parseMasterKeyRing(''), 'Master key ring is not valid JSON')
    expectMasterKeyError(() => parseMasterKeyRing('not json'), 'Master key ring is not valid JSON')
  })

  it.each([
    ['null', 'null'],
    ['an array', '[]'],
    ['a number', '42'],
    ['a string', '"keys"'],
    ['a boolean', 'true']
  ])('refuses JSON that is %s instead of an object', (_label, text) => {
    expectMasterKeyError(() => parseMasterKeyRing(text), 'Master key ring must be a JSON object')
  })

  it.each([
    ['missing', undefined],
    ['zero', 0],
    ['negative', -1],
    ['fractional', 1.5],
    ['a string', '1'],
    ['null', null],
    ['a boolean', true],
    ['an object', { value: 1 }],
    ['past the safe integers', 2 ** 53],
    ['an exponent too large to be exact', 1e300]
  ])('refuses a current version that is %s', (_label, current) => {
    expectMasterKeyError(
      () => parseMasterKeyRing(ringJson(current, { '1': KEY_1.toString('base64') })),
      'Master key ring "current" must be a positive integer'
    )
  })

  it.each([
    ['missing', undefined],
    ['null', null],
    ['an array', [KEY_1.toString('base64')]],
    ['a string', KEY_1.toString('base64')],
    ['a number', 1]
  ])('refuses keys that are %s instead of an object', (_label, keys) => {
    expectMasterKeyError(() => parseMasterKeyRing(ringJson(1, keys)), 'Master key ring "keys" must be an object')
  })

  it.each([
    ['zero', '0'],
    ['negative', '-1'],
    ['fractional', '1.5'],
    ['with a leading zero', '01'],
    ['with a plus sign', '+1'],
    ['an exponent', '1e0'],
    ['with a space', ' 1'],
    ['with a trailing space', '1 '],
    ['text', 'one'],
    ['empty', ''],
    ['a hex number', '0x1'],
    ['__proto__', '__proto__'],
    ['past the safe integers', '9007199254740993'],
    ['twenty digits', '99999999999999999999']
  ])('refuses a key version that is %s', (_label, name) => {
    const text = `{"current":1,"keys":{"1":"${KEY_1.toString('base64')}","${name}":"${KEY_2.toString('base64')}"}}`

    expectMasterKeyError(() => parseMasterKeyRing(text), 'Every master key version must be a positive integer')
  })

  it.each([
    ['a number', 7],
    ['null', null],
    ['an array', [KEY_1.toString('base64')]],
    ['an object', { key: KEY_1.toString('base64') }],
    ['a boolean', true]
  ])('refuses a key that is %s instead of a string', (_label, value) => {
    expectMasterKeyError(() => parseMasterKeyRing(ringJson(1, { '1': value })), 'Master key version 1 must be a base64 string')
  })

  it('names the version of the key that is wrong, and nothing of the key', () => {
    expectMasterKeyError(
      () => parseMasterKeyRing(ringJson(2, { '1': KEY_1.toString('base64'), '2': 5 })),
      'Master key version 2 must be a base64 string'
    )
  })

  it.each([
    ['a trailing newline', `${KEY_1.toString('base64')}\n`],
    ['a leading space', ` ${KEY_1.toString('base64')}`],
    ['an inner space', `${KEY_1.toString('base64').slice(0, 20)} ${KEY_1.toString('base64').slice(20)}`],
    ['missing padding', KEY_1.toString('base64').slice(0, 43)],
    ['extra padding', `${KEY_1.toString('base64')}=`],
    ['the URL-safe alphabet', Buffer.alloc(32, 0xfb).toString('base64').replaceAll('+', '-').replaceAll('/', '_')],
    ['non-zero padding bits', `${'A'.repeat(42)}B=`],
    ['characters outside the alphabet', `${'A'.repeat(42)}!=`],
    ['a wrapped line', `${KEY_1.toString('base64').slice(0, 30)}\r\n${KEY_1.toString('base64').slice(30)}`]
  ])('refuses a key with %s', (_label, value) => {
    expectMasterKeyError(() => parseMasterKeyRing(ringJson(1, { '1': value })), 'Master key version 1 is not canonical base64')
  })

  it.each([
    ['empty', 0],
    ['one byte', 1],
    ['sixteen bytes', 16],
    ['thirty-one bytes', 31],
    ['thirty-three bytes', 33],
    ['sixty-four bytes', 64]
  ])('refuses a key that is %s long', (_label, length) => {
    expectMasterKeyError(
      () => parseMasterKeyRing(ringJson(1, { '1': Buffer.alloc(length, 5).toString('base64') })),
      'Master key version 1 must decode to exactly 32 bytes'
    )
    expect(MASTER_KEY_LENGTH).toBe(32)
  })

  it('refuses a ring with no key for its current version', () => {
    const message = 'Master key ring has no key for its "current" version'

    expectMasterKeyError(() => parseMasterKeyRing(ringJson(3, { '1': KEY_1.toString('base64') })), message)
    expectMasterKeyError(() => parseMasterKeyRing(ringJson(1, {})), message)
  })

  it('never puts a key in an error message', () => {
    const cases = [
      `{"current":1,"keys":{"1":"${KEY_1.toString('base64')}"`,
      ringJson(3, { '1': KEY_1.toString('base64') }),
      ringJson(1, { '1': `${KEY_1.toString('base64')}\n` }),
      ringJson(1, { '1': KEY_1.toString('base64'), '01': KEY_2.toString('base64') }),
      ringJson(1, { '1': Buffer.alloc(16, 0x11).toString('base64') })
    ]

    for (const text of cases) {
      let message = ''

      try {
        parseMasterKeyRing(text)
      } catch (error) {
        message = (error as Error).message
      }

      expect(message).not.toBe('')
      expect(message).not.toContain(KEY_1.toString('base64').slice(0, 12))
      expect(message).not.toContain(KEY_2.toString('base64').slice(0, 12))
    }
  })
})

describe('readMasterKeyRing', () => {
  let directory: string
  let counter = 0

  beforeAll(() => {
    directory = mkdtempSync(join(tmpdir(), 'qpanel-common-ring-'))
  })

  afterAll(() => {
    rmSync(directory, { recursive: true, force: true })
  })

  function fileWith(content: string, mode = 0o600): string {
    const path = join(directory, `ring-${String((counter += 1))}.json`)

    writeFileSync(path, content)
    chmodSync(path, mode)

    return path
  }

  it('reads the ring from a file that only its owner can access', () => {
    const ring = readMasterKeyRing(fileWith(VALID_JSON))

    expect(ring.current).toBe(2)
    expect(ring.keys.get(1)?.equals(KEY_1)).toBe(true)
    expect(ring.keys.get(2)?.equals(KEY_2)).toBe(true)
  })

  it.each([
    ['0600', 0o600],
    ['0400', 0o400],
    ['0700', 0o700]
  ])('accepts mode %s: no permission for group or others', (_label, mode) => {
    expect(readMasterKeyRing(fileWith(VALID_JSON, mode)).current).toBe(2)
  })

  it.each([
    ['0640', 0o640],
    ['0604', 0o604],
    ['0660', 0o660],
    ['0606', 0o606],
    ['0644', 0o644],
    ['0666', 0o666],
    ['0777', 0o777],
    ['0610', 0o610],
    ['0601', 0o601],
    ['0620', 0o620],
    ['0602', 0o602],
    ['0670', 0o670],
    ['0607', 0o607]
  ])('refuses mode %s: group or others have access', (_label, mode) => {
    expectMasterKeyError(
      () => readMasterKeyRing(fileWith(VALID_JSON, mode)),
      'Master key file must not grant any permission to group or others (chmod 600)'
    )
    expect(readFileSync).not.toHaveBeenCalled()
  })

  it('refuses a symbolic link, even to a well-protected file', () => {
    const target = fileWith(VALID_JSON)
    const link = join(directory, `link-${String((counter += 1))}.json`)

    symlinkSync(target, link)

    expectMasterKeyError(() => readMasterKeyRing(link), 'Master key file must not be a symbolic link')
    expect(readFileSync).not.toHaveBeenCalled()
  })

  it('refuses a dangling symbolic link and one to a directory', () => {
    const dangling = join(directory, `dangling-${String((counter += 1))}.json`)
    const toDirectory = join(directory, `to-directory-${String((counter += 1))}.json`)

    symlinkSync(join(directory, 'does-not-exist'), dangling)
    symlinkSync(directory, toDirectory)

    expectMasterKeyError(() => readMasterKeyRing(dangling), 'Master key file must not be a symbolic link')
    expectMasterKeyError(() => readMasterKeyRing(toDirectory), 'Master key file must not be a symbolic link')
  })

  it('refuses a directory', () => {
    const sub = join(directory, `dir-${String((counter += 1))}`)

    mkdirSync(sub, { mode: 0o700 })

    expectMasterKeyError(() => readMasterKeyRing(sub), 'Master key file must be a regular file')
    expect(readFileSync).not.toHaveBeenCalled()
  })

  it('refuses a path that does not exist', () => {
    expectMasterKeyError(() => readMasterKeyRing(join(directory, 'missing.json')), 'Master key file cannot be read')
    expectMasterKeyError(() => readMasterKeyRing(''), 'Master key file cannot be read')
  })

  it('refuses a file that cannot be read after its checks passed', () => {
    const path = fileWith(VALID_JSON)

    vi.mocked(readFileSync).mockImplementationOnce(() => {
      throw new Error(`EIO: ${KEY_1.toString('base64')}`)
    })

    expectMasterKeyError(() => readMasterKeyRing(path), 'Master key file cannot be read')
  })

  // The mode and the owner are those of the file that is read, not of whatever the path names a moment later: one `open`, and
  // every check on its descriptor (`fstat`), with no `lstat` of the path before it.
  it('opens the path once, read-only, never following a link, and reads from that descriptor', () => {
    const path = fileWith(VALID_JSON)

    readMasterKeyRing(path)

    expect(openSync).toHaveBeenCalledTimes(1)
    expect(openSync).toHaveBeenCalledWith(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK)
    expect(constants.O_NOFOLLOW).toBeGreaterThan(0)
    expect(lstatSync).not.toHaveBeenCalled()
    expect(readFileSync).toHaveBeenCalledTimes(1)
    expect(readFileSync).toHaveBeenCalledWith(vi.mocked(openSync).mock.results[0]?.value as number, { encoding: 'utf8' })
  })

  it('closes the descriptor whether the file is good, refused for its mode, or has content that does not parse', () => {
    const open = (): number => readdirSync('/proc/self/fd').length
    const before = open()

    readMasterKeyRing(fileWith(VALID_JSON))
    expectMasterKeyError(
      () => readMasterKeyRing(fileWith(VALID_JSON, 0o644)),
      'Master key file must not grant any permission to group or others (chmod 600)'
    )
    expectMasterKeyError(() => readMasterKeyRing(fileWith('{')), 'Master key ring is not valid JSON')

    expect(closeSync).toHaveBeenCalledTimes(3)
    expect(open()).toBe(before)
  })

  it('refuses a named pipe without waiting for a writer to open it', () => {
    const pipe = join(directory, `pipe-${String((counter += 1))}`)

    execFileSync('mkfifo', ['-m', '600', pipe])

    expectMasterKeyError(() => readMasterKeyRing(pipe), 'Master key file must be a regular file')
    expect(readFileSync).not.toHaveBeenCalled()
  })

  it('refuses a file owned by another user, whatever its mode', () => {
    const path = fileWith(VALID_JSON)

    const me = userInfo()

    vi.mocked(userInfo).mockReturnValueOnce({ ...me, uid: me.uid + 1 })

    expectMasterKeyError(() => readMasterKeyRing(path), 'Master key file must belong to the user that runs the process')
    expect(readFileSync).not.toHaveBeenCalled()
  })

  it('refuses malformed content, whatever the file mode', () => {
    expectMasterKeyError(() => readMasterKeyRing(fileWith('{"current": 1,')), 'Master key ring is not valid JSON')
    expectMasterKeyError(() => readMasterKeyRing(fileWith('[]')), 'Master key ring must be a JSON object')
    expectMasterKeyError(() => readMasterKeyRing(fileWith('')), 'Master key ring is not valid JSON')
    expectMasterKeyError(
      () => readMasterKeyRing(fileWith(ringJson(1, { '1': Buffer.alloc(16).toString('base64') }))),
      'Master key version 1 must decode to exactly 32 bytes'
    )
  })

  it('reads the file the serializer wrote', () => {
    const ring: MasterKeyRing = {
      current: 3,
      keys: new Map([
        [3, KEY_3],
        [1, KEY_1]
      ])
    }
    const read = readMasterKeyRing(fileWith(serializeMasterKeyRing(ring)))

    expect(read.current).toBe(3)
    expect([...read.keys.keys()]).toEqual([1, 3])
    expect(read.keys.get(3)?.equals(KEY_3)).toBe(true)
  })
})

describe('addMasterKeyVersion', () => {
  const base: MasterKeyRing = { current: 1, keys: new Map([[1, KEY_1]]) }

  it('adds one version above the highest and makes it current', () => {
    const next = addMasterKeyVersion(base, () => Buffer.alloc(32, 0x99))

    expect(next.current).toBe(2)
    expect([...next.keys.keys()]).toEqual([1, 2])
    expect(next.keys.get(1)).toBe(KEY_1)
    expect(next.keys.get(2)?.equals(Buffer.alloc(32, 0x99))).toBe(true)
  })

  it('goes above the highest version even when the current one is lower or unordered', () => {
    const ring: MasterKeyRing = {
      current: 2,
      keys: new Map([
        [3, KEY_3],
        [1, KEY_1],
        [2, KEY_2]
      ])
    }
    const next = addMasterKeyVersion(ring, () => Buffer.alloc(32, 0x44))

    expect(next.current).toBe(4)
    expect(next.keys.size).toBe(4)
    expect(next.keys.get(3)).toBe(KEY_3)
  })

  it('starts a ring from nothing at version 1', () => {
    const next = addMasterKeyVersion({ current: 0, keys: new Map() }, () => Buffer.alloc(32, 0x55))

    expect(next.current).toBe(1)
    expect([...next.keys.keys()]).toEqual([1])
  })

  it('leaves the ring it is given alone', () => {
    addMasterKeyVersion(base, () => Buffer.alloc(32, 0x99))

    expect(base.current).toBe(1)
    expect(base.keys.size).toBe(1)
  })

  it('asks the random source for exactly one 32-byte key', () => {
    const random = vi.fn(() => Buffer.alloc(32, 0x66))

    addMasterKeyVersion(base, random)

    expect(random).toHaveBeenCalledTimes(1)
    expect(random).toHaveBeenCalledWith(32)
  })

  it('draws real random bytes by default, a different key each time', () => {
    const first = addMasterKeyVersion(base)
    const second = addMasterKeyVersion(base)

    expect(first.keys.get(2)).toHaveLength(32)
    expect(first.keys.get(2)?.equals(second.keys.get(2) as Buffer)).toBe(false)
    expect(first.keys.get(2)?.equals(KEY_1)).toBe(false)
  })

  it('refuses to add a version past the safe integers', () => {
    const ring: MasterKeyRing = { current: Number.MAX_SAFE_INTEGER, keys: new Map([[Number.MAX_SAFE_INTEGER, KEY_1]]) }

    expectMasterKeyError(() => addMasterKeyVersion(ring), 'Master key ring has no version left to add')
  })

  it('produces a ring that serializes and reads back', () => {
    const next = addMasterKeyVersion(addMasterKeyVersion(base))

    expect(parseMasterKeyRing(serializeMasterKeyRing(next)).current).toBe(3)
  })
})

describe('serializeMasterKeyRing', () => {
  it('writes indented JSON with versions ascending and a final newline', () => {
    const ring: MasterKeyRing = {
      current: 2,
      keys: new Map([
        [2, KEY_2],
        [1, KEY_1]
      ])
    }

    expect(serializeMasterKeyRing(ring)).toBe(
      `{\n  "current": 2,\n  "keys": {\n    "1": "${KEY_1.toString('base64')}",\n    "2": "${KEY_2.toString('base64')}"\n  }\n}\n`
    )
  })

  it('round-trips through parseMasterKeyRing', () => {
    const ring: MasterKeyRing = {
      current: 12,
      keys: new Map([
        [3, KEY_3],
        [12, KEY_2],
        [10, KEY_1]
      ])
    }
    const parsed = parseMasterKeyRing(serializeMasterKeyRing(ring))

    expect(parsed.current).toBe(12)
    expect([...parsed.keys.keys()]).toEqual([3, 10, 12])
    expect(parsed.keys.get(3)?.equals(KEY_3)).toBe(true)
    expect(parsed.keys.get(10)?.equals(KEY_1)).toBe(true)
    expect(parsed.keys.get(12)?.equals(KEY_2)).toBe(true)
  })

  it('refuses a ring that the reader would refuse, before anything is written', () => {
    expectMasterKeyError(
      () => serializeMasterKeyRing({ current: 2, keys: new Map([[1, KEY_1]]) }),
      'Master key ring has no key for its "current" version'
    )
    expectMasterKeyError(
      () => serializeMasterKeyRing({ current: 1, keys: new Map([[1, Buffer.alloc(16)]]) }),
      'Master key version 1 must decode to exactly 32 bytes'
    )
    expectMasterKeyError(
      () =>
        serializeMasterKeyRing({
          current: 1,
          keys: new Map([
            [1, KEY_1],
            [0, KEY_2]
          ])
        }),
      'Every master key version must be a positive integer'
    )
    expectMasterKeyError(
      () => serializeMasterKeyRing({ current: 0, keys: new Map([[1, KEY_1]]) }),
      'Master key ring "current" must be a positive integer'
    )
  })
})
