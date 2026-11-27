# Semgrep: qpanel-common

Static analysis (SAST) for this library. It runs the **native** `semgrep` binary (no Docker), with **all rules vendored
locally**: no network fetch at scan time, fully reproducible.

## Run

```bash
yarn semgrep        # human-readable report
yarn semgrep:ci     # nonzero exit on findings + SARIF (semgrep.sarif, gitignored)
```

The hooks and `.github/workflows/gates.yml` run `yarn semgrep:ci` with `SEMGREP_SEND_METRICS=off` and
`SEMGREP_ENABLE_VERSION_CHECK=0`. Last checked against semgrep 1.172.0.

## Layout

| Path | What |
|---|---|
| `custom.yml` | qPanel's own rules: no console in a library, no secret in an error, aes-256-gcm only, no `createCipher`, no `Math.random` |
| `vendor/typescript.yml` | Vendored registry pack `p/typescript` |
| `vendor/secrets.yml` | Vendored registry pack `p/secrets` |
| `vendor/refresh.sh` | Re-download the vendored packs (manual snapshot update) |

The yarn scripts pass `--config semgrep/`, which loads every rule file in this directory in one shot.

## Provenance

The vendored packs are a frozen snapshot, copied byte for byte from the reference project (the blueprint), which
vendored them from `https://semgrep.dev/c/p/<pack>` on 2026-08-01. The registry can change server-side, so scans use
these files, not the live registry. To update deliberately: `./vendor/refresh.sh`, then review `git diff` and commit.

`vendor/secrets.yml` carries one deliberate edit from the registry copy, re-applied by `refresh.sh` on every fetch: the
`detected-slack-webhook` rule ships the canonical Slack documentation webhook as a literal `pattern-not:`, and GitHub
push protection cannot tell that placeholder from a live credential. It is rewritten as the equivalent
`pattern-not-regex`.

## Limitation: `.mts` and coverage

Semgrep does not recognize the `.mts` extension, so a plain scan of `src/` skips every TypeScript rule. The yarn scripts
work around it: `--scan-unknown-extensions` analyzes a file by each rule's declared `languages:` regardless of its
extension, and it only applies to files named on the command line, so the scripts list them with
`find src -type f \( -name '*.mts' ... \)` instead of pointing semgrep at the directory.

- **Scope is that `find`, not `.semgrepignore`.** A new source file under `src/` is covered automatically; a file
  outside `src/`, or with an extension not in the list, is not scanned.
- **"Parsed lines" well under 100% is expected.** The bypass parses each file once per rule language, and a `.mts`
  parsed as another language fails in part. It is not a failure of the TypeScript rules.
