# Pre-registration: no-patch check of the with-value case on sudo-rs main

Made with AI agents working for MV2, Munim, Inc. (mv2@munimtech.com). CC BY 4.0.
Written 2026-12-23 ~11:30Z, before the job `sudo-rs-main-value-check-v1` ran.

## Why main and not a release
MV2's order: grade the first sudo-rs release after 0.2.16; if it does not fix the known gaps, run
the pre-registered no-patch check of the with-value case. As of 2026-12-23 ~11:25Z there is
**no release after 0.2.16** (GitHub releases and tags end at v0.2.16 / 2213dbc; crates.io ends at
0.2.16, 2026-12-07; Ubuntu's newest is 0.2.14-1ubuntu5). The newest upstream code is `main`
(86f3874, 2026-12-17, at the time of writing). So the check runs on unchanged `main` as cloned when
the job starts. The exact commit is recorded in `source-commit.txt`, and the result applies to that
commit only.

## What runs (no MV2 patch anywhere except step 05, which adds only a test)
- 01 `cargo test sudoers::` and 01b `cargo test --lib` on unchanged main.
- 02 `cargo build --bin visudo`; 03 `visudo -c -f` on cases p1-p5 (identical to the v2 cases).
- 04 `diff` of 03 against the sudo-rs 0.2.16 output of the same cases (`ref/03-visudo-0.2.16.txt`,
  from job sudo-rs-unknown-value-fix-v2).
- 05 add MV2's regression test `unknown_setting_with_value_keeps_rest_of_line` (the test only,
  NOT the fix) and run it.
- 00 save the `SettingsModifier::parse` lines around `return unknown(` from main's ast.rs.

## Pass rule (copied from the playbook's recipe, unchanged)
**PASS = upstream fixed the with-value case** if all three hold:
1. p1, p2 and p3 show no "garbage at end of line", only "unknown setting" warnings;
2. p4 and p5 are unchanged from 0.2.16 (the step-04 diff is empty for them);
3. the `sudoers::` unit tests all pass.
Anything else = **NOT FIXED** (or UNGRADABLE if the build or the job fails; then re-file only after a
real failure).
Supporting evidence, not part of the rule: step 05 passes if fixed and fails if not.

## Prediction (written before the run)
**NOT FIXED.** The cut at the `=` is still there: p1 col 26, p2 col 30 and p3 col 38 show
"garbage at end of line", exactly as on 0.2.16, so the step-04 diff is empty for all five cases.
The `sudoers::` tests pass (at least the 42 of 0.2.16). Step 05 FAILS on its first line with 2
errors instead of 1. Why: main's ast.rs still has `return unknown(id_pos, stream, name);` right
after `defaults::set(&name) else {`, and no commit has touched ast.rs since d707c41 (#1740).
