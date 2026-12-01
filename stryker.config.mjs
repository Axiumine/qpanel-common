import './test/support/gateEnv.mts'

import { availableParallelism } from 'node:os'
import process from 'node:process'

/** @type {import('@stryker-mutator/api/core').PartialStrykerOptions} */
export default {
  testRunner: 'vitest',
  vitest: {
    configFile: 'vitest.mutation.config.mts'
  },
  coverageAnalysis: 'perTest',
  reporters: ['clear-text', 'progress', 'html'],
  /**
   * One worker per core, minus four on a workstation so the desktop stays usable.
   *
   * ⚠️ "It still scored 100" is **not** a measure of a good concurrency, and must not justify the next change.
   * A starved worker misses a deadline, its test fails, and Stryker records the mutant as *killed*: overload
   * inflates the score, so 100 at any concurrency is consistent with a gate that has quietly stopped checking.
   * At the break threshold there is no headroom for the number to show it. What to compare when touching this
   * is the set of non-killed mutants, where load surfaces first.
   *
   * On CI, one worker per core and no spare: the runner is dedicated to the job.
   */
  concurrency: process.env.CI ? availableParallelism() : Math.max(1, availableParallelism() - 4),
  timeoutMS: 60000,
  // ⚠️ Never lower `break`. A surviving mutant in the encryption code is an untested branch of the vault.
  thresholds: { high: 100, low: 100, break: 100 },
  /**
   * Scan and coverage output, copied into the sandbox for no reason. Stryker's always-ignored list covers only
   * `node_modules`, `.git`, `/reports`, `*.tsbuildinfo`, `/stryker.log` and `.stryker-tmp`; `ignorePatterns`
   * itself defaults to empty. `.qodana/` alone is tens of megabytes, and `disableTypeChecks` descends into
   * dotted directories, so a parse error in Qodana's own HTML report would be logged on every run.
   * Neither directory is an input to any test: both are gitignored build output.
   */
  ignorePatterns: ['.qodana', 'coverage', 'dist'],
  mutate: ['src/**/*.mts']
}
