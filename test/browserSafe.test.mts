import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, relative } from 'node:path'
import { fileURLToPath } from 'node:url'

import ts from 'typescript'
import { describe, expect, it } from 'vitest'

// Repo root, resolved relative to this test file (not process.cwd()).
const root = fileURLToPath(new URL('../', import.meta.url))

/**
 * The directories that ship to the browser (ADR-010). Each is a browser-safe island: its files, and every file they
 * import, import nothing from outside the package, so no `node:` module, no Node builtin and no package. ESLint
 * (`eslint.config.js`) says the same thing at edit time; this is the second lock, and it follows imports.
 */
const BROWSER_SAFE_DIRECTORIES = ['src/auth', 'src/catalogues', 'src/connection']

/**
 * The module specifiers the compiled file will load at run time: `import … from`, `import '…'`, `export … from`, `import('…')`
 * and `require('…')`. An `import type` and an `export type … from` are erased by the compiler and are not listed.
 */
function runtimeSpecifiers(fileName: string, text: string): string[] {
  const source = ts.createSourceFile(fileName, text, ts.ScriptTarget.ESNext, true)
  const found: string[] = []

  const visit = (node: ts.Node): void => {
    if (
      ts.isImportDeclaration(node) &&
      node.importClause?.phaseModifier !== ts.SyntaxKind.TypeKeyword &&
      ts.isStringLiteral(node.moduleSpecifier)
    ) {
      found.push(node.moduleSpecifier.text)
    } else if (
      ts.isExportDeclaration(node) &&
      !node.isTypeOnly &&
      node.moduleSpecifier !== undefined &&
      ts.isStringLiteral(node.moduleSpecifier)
    ) {
      found.push(node.moduleSpecifier.text)
    } else if (ts.isCallExpression(node)) {
      const callee = node.expression
      const [argument] = node.arguments
      const loadsAModule = callee.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(callee) && callee.text === 'require')

      if (loadsAModule && argument !== undefined && ts.isStringLiteralLike(argument)) {
        found.push(argument.text)
      }
    }

    ts.forEachChild(node, visit)
  }

  visit(source)

  return found
}

function sourceFiles(directory: string): string[] {
  return readdirSync(directory, { withFileTypes: true }).flatMap((entry) =>
    entry.isDirectory()
      ? sourceFiles(join(directory, entry.name))
      : entry.name.endsWith('.mts')
        ? [join(directory, entry.name)]
        : []
  )
}

/** Every file reachable from `entries` through relative imports, and every specifier that is not one. */
function walk(entries: string[]): { files: string[]; outside: string[] } {
  const files = new Set<string>()
  const outside: string[] = []
  const pending = [...entries]

  for (let file = pending.pop(); file !== undefined; file = pending.pop()) {
    if (files.has(file)) continue

    files.add(file)

    for (const specifier of runtimeSpecifiers(file, readFileSync(file, 'utf8'))) {
      if (specifier.startsWith('.')) {
        // The sources import each other with the `.mjs` the compiler emits; the file on disk is `.mts`.
        pending.push(join(dirname(file), specifier.replace(/\.mjs$/, '.mts')))
      } else {
        outside.push(`${relative(root, file)} imports ${specifier}`)
      }
    }
  }

  return { files: [...files].sort(), outside }
}

describe('the scanner', () => {
  it('lists every way a module can be loaded at run time', () => {
    const text = [
      "import fs from 'node:fs'",
      "import { join } from 'path'",
      "import { type A, b } from 'mixed'",
      "import 'side-effect'",
      "export * from 'reexport'",
      "export { c } from './sibling.mjs'",
      "const lazy = import('node:os')",
      "const old = require('crypto')"
    ].join('\n')

    expect(runtimeSpecifiers('probe.mts', text)).toEqual([
      'node:fs',
      'path',
      'mixed',
      'side-effect',
      'reexport',
      './sibling.mjs',
      'node:os',
      'crypto'
    ])
  })

  it('leaves out what the compiler erases and what is not a module load', () => {
    const text = [
      "import type { A } from 'node:fs'",
      "export type { B } from 'node:path'",
      "import type D from 'node:crypto'",
      'export const value = 1',
      'export { value as alias }',
      "const call = something('node:fs')",
      'const dynamic = import(variable)',
      'const computed = require(variable)',
      'const bare = require()',
      'const none = something()'
    ].join('\n')

    expect(runtimeSpecifiers('probe.mts', text)).toEqual([])
  })
})

describe('the browser-safe directories', () => {
  it.each(BROWSER_SAFE_DIRECTORIES)('%s has sources, which load nothing from outside the package', (directory) => {
    expect(existsSync(join(root, directory))).toBe(true)

    const entries = sourceFiles(join(root, directory))

    expect(entries.length).toBeGreaterThan(0)
    expect(walk(entries).outside).toEqual([])
  })
})

describe('walk', () => {
  it('follows a relative import into the files it reaches and reports what leaves the package, wherever it is', () => {
    const directory = mkdtempSync(join(tmpdir(), 'qpanel-browser-safe-'))

    try {
      writeFileSync(
        join(directory, 'entry.mts'),
        "import { b } from './nested/leaf.mjs'\nimport type { T } from 'node:fs'\nexport const a = b\n"
      )
      mkdirSync(join(directory, 'nested'))
      writeFileSync(join(directory, 'nested', 'leaf.mts'), "import { join } from 'node:path'\nexport const b = join\n")
      writeFileSync(join(directory, 'unreached.mts'), "import 'node:os'\n")

      const { files, outside } = walk([join(directory, 'entry.mts')])

      expect(files.map((file) => relative(directory, file))).toEqual(['entry.mts', 'nested/leaf.mts'])
      expect(outside).toEqual([`${relative(root, join(directory, 'nested', 'leaf.mts'))} imports node:path`])
    } finally {
      rmSync(directory, { recursive: true, force: true })
    }
  })

  it('does not read a file twice, whatever the cycle', () => {
    const directory = mkdtempSync(join(tmpdir(), 'qpanel-browser-safe-'))

    try {
      writeFileSync(join(directory, 'a.mts'), "import './b.mjs'\n")
      writeFileSync(join(directory, 'b.mts'), "import './a.mjs'\n")

      expect(walk([join(directory, 'a.mts')]).files.map((file) => relative(directory, file))).toEqual(['a.mts', 'b.mts'])
    } finally {
      rmSync(directory, { recursive: true, force: true })
    }
  })
})
