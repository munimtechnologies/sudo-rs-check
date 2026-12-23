# Results: build-and-test runs of the proposed sudo-rs fix

Made with AI agents working for MV2, Munim, Inc. (mv2@munimtech.com). CC BY 4.0. Graded by hand
from the raw outputs in [run-v1/](run-v1/) and [run-v2/](run-v2/), against the predictions in
[PREREG.md](PREREG.md) (2026-12-20) and [AMENDMENT-1.md](AMENDMENT-1.md) (2026-12-21). Each set of
predictions was written before its run. No human expert has reviewed this yet.

## Summary (run v2, graded 2026-12-23)

**All five pre-registered predictions pass.** With the fix, sudo-rs 0.2.16's own `visudo -c` reads
lines such as `Defaults use_pty, logfile="/var/log/sudo.log", noexec` to the end (F1). The two
controls are unchanged (F2). All 42 `sudoers::` tests still pass (F3). The new regression test
passes with the fix and fails without it, with exactly the bug's error (F4). Every library unit
test that passed before the fix still passes after it (F5).

## Run v2 (the run that counts)

**Run:** job `sudo-rs-unknown-value-fix-v2`, a sealed `rust:1-bookworm` container on MV2's Blade,
2026-12-21 21:23-21:26 UTC (174 s). Source: sudo-rs tag v0.2.16, commit
`2213dbc7fbf370de0032a1c7107ace62d44c453b` (2026-12-07), rustc 1.100.1, debug builds. The fix is
byte-for-byte the v1 fix ([fix.diff](fix.diff)). The only change to the test is the helper path
named in Amendment 1. The complete tested change (fix and test) is
[run-v2/proposed.diff](run-v2/proposed.diff).

| | Prediction | Grade | Evidence (run-v2/) |
|---|---|---|---|
| F1 | Unchanged 0.2.16 reports "garbage at end of line" for p1-p3. With the fix, none of the five cases does, and p1-p3 report only "unknown setting" | **pass** | `03-visudo-baseline.txt`: 3 "garbage" lines (p1 col 26, p2 col 30, p3 col 38). `07-visudo-fixed.txt`: 0. p1-p3 each print only `unknown setting: 'logfile'` / `'mystery'` |
| F2 | Controls p4 (unknown setting, no value) and p5 (known setting, bad value) are identical before and after | **pass** | The p4 and p5 blocks are identical in 03 and 07 |
| F3 | `sudoers::` unit tests that pass on 0.2.16 also pass with the fix | **pass** | `01`: `42 passed; 0 failed`. `05`: `42 passed; 0 failed` |
| F4 | The new test passes with the fix and fails (not a compile error) without it | **pass** | `09`: `test sudoers::test::unknown_setting_with_value_keeps_rest_of_line ... ok`, `1 passed`, exit 0. `10`: the same test `FAILED`, panicking with `Fatal(Span { start: (1, 34), end: (1, 34) }, "garbage at end of line")`, exit 101 |
| F5 | Every library unit test that passes in 01b also passes in 05b | **pass** | `01b` and `05b` both show `178 passed; 3 failed` of 181, and the same three tests fail in both (below) |

### The three library tests that fail before AND after the fix

`cargo test --lib` exits 101 in both 01b and 05b because of the same three tests:

- `su::context::tests::group_as_non_root`: `assertion failed: result.is_err()`
- `system::audit::test::secure_open_is_predictable`: `assertion failed: std::fs::File::open("/etc/shadow").is_err()`
- `system::audit::test::test_secure_open_cookie_file`: `assertion failed: secure_open_cookie_file("/etc/hosts").is_err()`

All three assert that an action is refused to an unprivileged user, for example that `/etc/shadow`
cannot be opened. Inside the sealed container the tests run as root, so the action is allowed.
These failures belong to the test environment, not to the fix: the fix does not touch `su` or
`system::audit`, and the same three tests fail identically on unchanged 0.2.16. We did not re-run
them as a non-root user.

### What the regression test checks

For five spellings of an unknown setting with a value (`=` unquoted, `=` quoted, `= 5` with
spaces, `+=`, `-=` with a quoted value), all placed between `!env_editor` and
`secure_path=/etc` on one `Defaults` line, the test asserts three things: exactly one diagnostic
(the unknown-setting warning), the setting before it applied (`env_editor` off), and the setting
after it applied (`secure_path` = `/etc`). Without the fix, the first spelling already stops the
parse at column 34 (`=`), so the settings after it are lost.

## Run v1 (2026-12-21, superseded by v2)

Job `sudo-rs-unknown-value-fix-v1`, same container and source, 2026-12-21 19:08-19:14 UTC. F1, F2
and F3 passed with the same evidence as in v2. F4 was not graded because the v1 test did not
compile (`error[E0599]: no associated function or constant named 'fake' found for struct
'tokens::Hostname'`): a wrong helper path, fixed in Amendment 1. Raw outputs: [run-v1/](run-v1/).
Do not use `run-v1/proposed.diff`; use `run-v2/proposed.diff`.

## What this shows, and what it does not

- The fix removes the cut. With it, the settings after an unknown `name=value` on the same line
  are applied, which the regression test checks directly (`secure_path` after the unknown setting).
- The fix changed no other unit-test result and did not change the two controls.
- Before and after the fix, `visudo -c` exits 1 on any file with an unknown setting, as sudo-rs
  0.2.16 does today (the warning still marks the file invalid for `visudo`). The fix does not
  touch that.
- The warning's underline now covers `name=value`, for example 27 characters for
  `logfile="/var/log/sudo.log"` instead of 7 for `logfile`.
- Only the forms named in the predictions were tested: `=`, `+=` and `-=`, with quoted and
  unquoted values. Debug builds only, on v0.2.16 only.
- We did not run the end-to-end compliance tests (Docker-based) or test as a non-root user.

## Upstream status (checked 2026-12-23)

- The latest sudo-rs release is still v0.2.16 (2026-12-07).
- On `main`, `SettingsModifier::parse` in `src/sudoers/ast.rs` still returns
  `unknown(id_pos, stream, name)` right after the name, so the gap is still open.
- A search of the sudo-rs tracker for "unknown setting" since 2026-12-20 found no issues or PRs.
  The search on 2026-12-21 found none about the with-value case either.
