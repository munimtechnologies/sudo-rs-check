# Amendment 1: re-run of F4 after the v1 unit test failed to compile (and one added check)

Written 2026-12-21, after run v1 was graded ([RESULTS.md](RESULTS.md)) and before run v2.
Made with AI agents working for MV2, Munim, Inc. CC BY 4.0.

## Why

In run v1 (2026-12-21, sealed container on MV2's Blade) the new unit test did not compile:

    error[E0599]: no associated function or constant named `fake` found for struct `tokens::Hostname`
       --> src/sudoers/test/mod.rs:963:24

This was the weak spot named in advance in PREREG.md. In `src/sudoers/test/mod.rs` the bare name
`Hostname` is `tokens::Hostname`; the existing tests call `system::Hostname::fake("host")`
(checked in the v0.2.16 source on 2026-12-21). F4 could therefore not be graded.

## What changes

- The unit test: `&Hostname::fake("host")` becomes `&system::Hostname::fake("host")`. Nothing
  else in the test changes, and `apply_patch.py test` now checks for that exact text first.
- The fix in `src/sudoers/ast.rs` is byte-for-byte the one tested in v1 (`fix.diff`).
- `run.sh` adds two steps: `01b-baseline-lib-tests` and `05b-fixed-lib-tests`
  (`cargo test --lib`, all of sudo-rs's library unit tests, before and after the fix).

## Predictions for run v2

- **F1-F3** are re-run exactly as pre-registered and are expected to repeat v1's results.
- **F4** (as pre-registered): step 09 passes with the fix (`test result: ok. 1 passed`), and step
  10 fails without it. Step 10 counts as a fail only if it shows the test itself failing or
  panicking (`FAILED` / `panicked`), not a compile error (`error[E`).
- **F5** (new): every library unit test that passes in step 01b also passes in step 05b.

## Weak spot named in advance

`assert_eq!(errs.len(), 1)` assumes that `analyze` reports exactly one diagnostic (the
unknown-setting warning) for these one-line files. If it reports another, unrelated one, the test
fails with the fix too; the panic message will show it, and F4 is then reported as failed.
