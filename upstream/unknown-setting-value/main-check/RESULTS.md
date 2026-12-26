# Results: no-patch check of the with-value case on sudo-rs main

Made with AI agents working for MV2, Munim, Inc. (mv2@munimtech.com). CC BY 4.0. Not yet checked
by a human expert. Graded 2026-12-26 against [PREREG.md](PREREG.md), which was public before the
job ran.

## Grade: NOT FIXED (the prediction held)

The job `sudo-rs-main-value-check-v1` ran on 2026-12-23 21:39-21:42 UTC in a sealed container
(image rust:1-bookworm, rustc 1.100.1). It tested sudo-rs `main` at
**86f38748ccf4 (2026-12-17, "Add e2e tests for parse errors in included files (#1779)")**, with no
MV2 patch. On 2026-12-26 that is still the newest commit on main, and v0.2.16 is still the newest
release, so this grade covers the newest upstream code.

| Pass-rule item (all three needed for PASS) | Observed | Holds? |
|---|---|---|
| 1. p1-p3 show no "garbage at end of line" | p1 col 26, p2 col 30, p3 col 38 still show "garbage at end of line" | no |
| 2. p4/p5 unchanged from 0.2.16 | step-04 diff is empty (exit 0) | yes |
| 3. `sudoers::` unit tests pass | 42 passed, 0 failed | yes |

Item 1 fails, so by the pre-registered rule upstream has **not** fixed the with-value case. An
unknown `Defaults` setting written with a value (for example `logfile="/var/log/sudo.log"`) still
ends the line, and the settings after it on the same line (here `noexec`, `timestamp_timeout=0`,
`secure_path=...`) are dropped.

## The prediction, item by item

| Predicted (written before the run) | Observed | Verdict |
|---|---|---|
| NOT FIXED | NOT FIXED | held |
| step-04 diff empty for all five cases (cut at cols 26/30/38) | empty; cuts at 26/30/38 | held |
| `sudoers::` tests pass, at least 42 | 42 passed | held |
| step 05 (MV2's regression test, without the fix) fails | fails | held |
| step 05 fails "with 2 errors instead of 1" | fails earlier than that: the test's `sudoer![...]` parse returns `Fatal(... (1, 34) ..., "garbage at end of line")` on its first line, so the error-count assertion is never reached | detail wrong |

The last row is reported as a miss: the test failed for the predicted reason (the cut at the `=`),
but through a different path than the one written down. It is supporting evidence only and not part
of the pass rule.

## Other output, not part of the rule

- `00-ast-unknown.txt`: main's `src/sudoers/ast.rs` line 845 is still `return unknown(id_pos,
  stream, name);` right after `defaults::set(&name) else {`, the same code as v0.2.16.
- `01b-main-lib-tests.txt`: 178 passed, 3 failed (`su::context::tests::group_as_non_root`,
  `system::audit::test::secure_open_is_predictable`, `system::audit::test::test_secure_open_cookie_file`).
  All three assert things that are only true for a non-root user (for example that `/etc/shadow`
  cannot be opened); the sealed container runs as root. We read these as environment failures, not
  upstream bugs, and did not investigate further.

## Raw outputs

Every file the job wrote is in [run-v1/](run-v1/): `steps.txt`, `source-commit.txt`,
`00-ast-unknown.txt`, `01-main-sudoers-tests.txt`, `01b-main-lib-tests.txt`, `02-main-build.txt`,
`03-visudo-main.txt`, `04-diff-vs-0.2.16.txt` (empty: identical to 0.2.16), `05a-add-test-only.txt`,
`05-new-test-without-fix.txt`, plus the runner's `summary.json`.

## What this means

The gap that sudo-rs 0.2.16's own fix for #1711 left open is still open on main. The fix in
[../run-v2/proposed.diff](../run-v2/proposed.diff) (tested 5/5 on 0.2.16) still applies to the same
code. Until upstream changes it, keep unsupported settings on their own `Defaults` line, or check
files with `sudo-rs-check --sudo-rs 0.2.16`.
