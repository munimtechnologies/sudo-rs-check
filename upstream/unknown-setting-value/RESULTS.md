# Results: build-and-test run v1 of the proposed sudo-rs fix (graded 2026-12-21)

Made with AI agents working for MV2, Munim, Inc. (mv2@munimtech.com). CC BY 4.0. Graded by hand
from the raw outputs in [run-v1/](run-v1/), against the predictions in [PREREG.md](PREREG.md),
which were written on 2026-12-20 before the run. No human expert has reviewed this yet.

**Run:** job `sudo-rs-unknown-value-fix-v1`, sealed `rust:1-bookworm` container on MV2's Blade,
2026-12-21 19:08-19:14 UTC. Source: sudo-rs tag v0.2.16, commit
`2213dbc7fbf370de0032a1c7107ace62d44c453b` (2026-12-07), rustc 1.100.1. Debug builds.

## Grades

| | Prediction | Grade | Evidence |
|---|---|---|---|
| F1 | Unchanged 0.2.16 reports "garbage at end of line" for p1-p3; with the fix none of the five does, and p1-p3 report only "unknown setting" | **pass** | `03-visudo-baseline.txt`: 3 "garbage" lines (p1 col 26, p2 col 30, p3 col 38). `07-visudo-fixed.txt`: 0; p1-p3 each print only `unknown setting: 'logfile'` / `'mystery'` |
| F2 | Controls p4 (unknown, no value) and p5 (known setting, bad value) identical before and after | **pass** | p4 and p5 blocks are identical in 03 and 07 (p4: only `unknown setting: 'requiretty'`; p5: `'abc' is not a valid value for passwd_tries`) |
| F3 | `sudoers::` unit tests that pass on 0.2.16 also pass with the fix | **pass** | `01`: `42 passed; 0 failed`; `05`: `42 passed; 0 failed`, same 42 names |
| F4 | New unit test passes with the fix, fails without it | **not graded (test did not compile)** | `09` and `10`: `error[E0599]: no associated function or constant named 'fake' found for struct 'tokens::Hostname'`, exit 101 both times |

## What this shows, and what it does not

- The fix removes the cut. With it, sudo-rs's own `visudo -c` parses each of the three lines to
  its end (no "garbage at end of line"). Since sudo-rs keeps what it parses, the settings after
  the unknown one (`noexec`, `timestamp_timeout=0`, `secure_path=/usr/bin`) are no longer
  dropped. That last step is inferred from the parser's behaviour; the unit test that checks it
  directly (`secure_path` applied after an unknown `name=value`) is F4, re-run in v2 under
  [AMENDMENT-1.md](AMENDMENT-1.md).
- The fix changed no other `sudoers::` test result and did not change the two controls.
- Both before and after, `visudo -c` exits 1 on any file with an unknown setting, as sudo-rs
  0.2.16 does today (the warning still marks the file invalid for `visudo`). The fix does not
  touch that.
- The unknown setting's warning underline now spans `name=value` (e.g. 27 characters for
  `logfile="/var/log/sudo.log"` instead of 7 for `logfile`), as named in advance.
- Only the forms named in PREREG.md were tested: `=`, `+=`, `-=`, quoted and unquoted values.

## The tested change

[fix.diff](fix.diff) is the `src/sudoers/ast.rs` hunk of `run-v1/proposed.diff`, unchanged. It
applies to sudo-rs v0.2.16, and on 2026-12-21 the same code is still unchanged on sudo-rs `main`
(`return unknown(id_pos, stream, name);` right after the name). A search of the sudo-rs tracker
that day found no issue or pull request about unknown settings written with a value.

`run-v1/proposed.diff` also holds the v1 unit test, which does not compile; use the test in
`apply_patch.py` (Amendment 1) instead.
