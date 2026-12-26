import { defineConfig } from 'vitest/config'

// Unit tests + coverage gate. Top-level `test/*.test.mts`, the Redis suite and the fast-check properties; the contract
// suite lives in test/contract/ and runs under its own config, against the built dist/.
export default defineConfig({
  test: {
    // `.ts`, not `.mts`, on purpose: OpenSSF Scorecard's Fuzzing check only reads `*.ts` files that import fast-check.
    include: ['test/*.test.mts', 'test/integration/*.test.mts', 'test/property/*.property.test.ts'],
    // Caps how long a test's name may be: the mutation gate selects tests by name, and past a size it cannot;
    // see the file.
    setupFiles: ['./vitest.testNames.mts'],
    coverage: {
      provider: 'v8',
      // ⚠️ `include` is what makes the thresholds below mean anything, and it is not optional. Without it the
      // v8 provider reports only the files a test actually imported: a source file no suite ever loads is ABSENT
      // from the report rather than listed at 0%, so a 100% gate passes over it. The glob names every shipped
      // source file, so a new one is force-listed at 0% and takes the run red until it has a test.
      // scripts/coverage-audit.mjs, which `yarn test:cov` runs right after vitest, proves the list is complete.
      //
      // Do not add `all` or `extension` here: vitest 4 removed both from CoverageOptions and nothing reads them.
      // scripts/ is what runs around the gates (the coverage audit): handwritten, so counted (parent ADR-094).
      include: ['src/**/*.mts', 'scripts/**/*.mjs'],
      reporter: ['text', 'text-summary', 'html', 'lcov'],
      thresholds: { 100: true }
    }
  }
})
