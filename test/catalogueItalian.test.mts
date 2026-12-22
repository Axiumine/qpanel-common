import { describe, expect, it } from 'vitest'

import { isValidCodiceFiscale, isValidPartitaIva, isValidSdiCode } from '../src/catalogues/italian.mts'

describe('isValidPartitaIva', () => {
  it.each(['00743110157', '12345678903', '99999999990', '00000000000'])('takes %s', (value) => {
    expect(isValidPartitaIva(value)).toBe(true)
  })

  it('takes exactly one check digit for any first ten', () => {
    for (const body of ['0074311015', '1234567890', '9999999999', '5050505050']) {
      expect([...'0123456789'].filter((digit) => isValidPartitaIva(body + digit))).toHaveLength(1)
    }
  })

  it.each([
    ['a wrong check digit', '00743110158'],
    ['two digits swapped', '00743101157'],
    ['ten digits', '1234567890'],
    ['twelve digits', '000000000000'],
    ['a leading space', ' 00743110157'],
    ['a trailing line break', '00743110157\n'],
    ['a country prefix', 'IT00743110157'],
    ['a letter', '0074311015A'],
    ['nothing', '']
  ])('refuses %s', (_label, value) => {
    expect(isValidPartitaIva(value)).toBe(false)
  })
})

// The weights of the odd positions as the ministry's table gives them, written here apart from the module's array.
const ODD = Object.fromEntries(
  `0=1 1=0 2=5 3=7 4=9 5=13 6=15 7=17 8=19 9=21 A=1 B=0 C=5 D=7 E=9 F=13 G=15 H=17 I=19 J=21 K=2 L=4 M=18 N=20 O=11 P=3
   Q=6 R=8 S=12 T=14 U=16 V=10 W=22 X=25 Y=24 Z=23`
    .split(/\s+/)
    .map((pair) => pair.split('='))
    .map(([character, weight]) => [character as string, Number(weight)])
)
const LETTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'

describe('isValidCodiceFiscale', () => {
  it.each([
    'RSSMRA85T10A562S',
    'rssmra85t10a562s',
    'MRTMTT91D08F205J',
    'ABCDEFGHIJKLMNOZ',
    'PQRSTUVWXYZ0123K',
    '456789LMNPQRSTUD'
  ])('takes %s, its check letter right', (value) => {
    expect(isValidCodiceFiscale(value)).toBe(true)
  })

  it.each(Object.keys(ODD))('weighs %s in an odd and in an even position as the table says', (character) => {
    // The other odd positions hold `A` (1 each, seven of them), the other even ones `A` (0 each).
    const odd = `${character}${'A'.repeat(14)}${LETTERS[((ODD[character] as number) + 7) % 26] as string}`
    const value = /\d/.test(character) ? Number(character) : LETTERS.indexOf(character)
    const even = `A${character}${'A'.repeat(13)}${LETTERS[(value + 8) % 26] as string}`

    expect(isValidCodiceFiscale(odd)).toBe(true)
    expect(isValidCodiceFiscale(even)).toBe(true)
  })

  it('takes exactly one check letter for any first fifteen', () => {
    expect([...LETTERS].filter((letter) => isValidCodiceFiscale(`RSSMRA85T10A562${letter}`))).toEqual(['S'])
  })

  it('takes the eleven digits of a company only with their check digit', () => {
    expect(isValidCodiceFiscale('00743110157')).toBe(true)
    expect(isValidCodiceFiscale('00743110158')).toBe(false)
  })

  it.each([
    ['ten digits', '0074311015'],
    ['twelve digits', '007431101570'],
    ['fifteen characters', 'RSSMRA85T10A562'],
    ['one character too many at the end', 'RSSMRA85T10A562SS'],
    ['one character too many at the start', 'XRSSMRA85T10A562S'],
    ['a digit as the check character', 'RSSMRA85T10A5621'],
    ['a space', 'RSSMRA85T10A562 '],
    ['a letter outside ASCII that grows in upper case', 'ßSMRA85T10A562S'],
    ['nothing', '']
  ])('refuses %s', (_label, value) => {
    expect(isValidCodiceFiscale(value)).toBe(false)
  })
})

describe('isValidSdiCode', () => {
  it.each(['M5UXCR1', 'm5uxcr1', '0000000', 'ABCDEFG'])('takes %s', (value) => {
    expect(isValidSdiCode(value)).toBe(true)
  })

  it.each([
    ['six characters', 'M5UXCR'],
    ['eight characters', 'M5UXCR12'],
    ['a hyphen', 'M5U-CR1'],
    ['a letter outside ASCII', 'M5UXCRß'],
    ['a leading space', ' M5UXCR1'],
    ['a trailing line break', 'M5UXCR1\n'],
    ['nothing', '']
  ])('refuses %s', (_label, value) => {
    expect(isValidSdiCode(value)).toBe(false)
  })
})
