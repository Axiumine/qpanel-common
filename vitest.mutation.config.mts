import './test/support/gateEnv.mts'

import { defineConfig } from 'vitest/config'

// Vitest config used by Stryker's vitest-runner. Same unit tests as the main config but with NO coverage gate:
// mutants deliberately change code, so line-coverage thresholds are irrelevant.
export default defineConfig({
  test: {
    include: ['test/*.test.mts', 'test/integration/*.test.mts'],
    // Caps how long a test's name may be: the mutation gate selects tests by name, and past a size it cannot;
    // see the file.
    setupFiles: ['./vitest.testNames.mts']
  }
})
