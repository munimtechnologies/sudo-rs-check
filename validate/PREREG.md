# Pre-registration: sudo-rs-check's model vs. the real sudo-rs parsers

Written 2026-12-09, before any run. Made with AI agents working for MV2, Munim, Inc.
Apache-2.0 (code), CC BY 4.0 (text).

## Question

sudo-rs-check predicts which sudoers statements sudo-rs skips and which it reads only in part,
from a model read from the sudo-rs source. Does that model match what each sudo-rs release's own
parser does?

## Method

`validate.py` runs `visudo -c -f CASE` from the official release tarballs of sudo-rs 0.2.13
(Ubuntu 26.04 LTS), 0.2.14 (Ubuntu 26.10), 0.2.15 and 0.2.16 on 18 cases (17 files in `cases/`
plus a generated 130-member alias). No root, nothing installed, nothing executed with privileges.
For each release and case it compares two sudo-rs-check 0.3.0 verdicts: the model's, and the one
built from visudo's own error messages (`--visudo-errors`). A verdict is the set of skipped
statements plus the set of statements read only in part with the line where reading stops.

## Predictions

- **P1.** For each release, every case runs and the two verdicts agree on at least 16 of 18
  cases.
- **P2.** sudo-rs 0.2.16 reads `Defaults use_pty, logfile="/var/log/sudo.log", noexec` only in
  part: visudo reports "garbage at end of line" on line 1 and no fatal error for the line, so the
  `noexec` after the unknown setting's value is lost. (Read from `SettingsModifier::parse` in
  `src/sudoers/ast.rs` and `parse_lines` in `src/sudoers/basic_parser.rs` at v0.2.16.)
- **P3.** `Defaults use_pty, requiretty, noexec` is skipped whole by 0.2.13 and kept by 0.2.16
  (issue #1711).
- **P4.** `!/usr/bin/passwd [r]oot` in arguments is accepted by 0.2.15 and is an error (statement
  skipped) in 0.2.16 (PR #1731).

## Expected weak spots

- `c18`: a continued `Defaults` line. The model does not predict how sudo-rs 0.2.13-0.2.15
  resume after a fatal error inside a continued line; a disagreement there is possible.
- `c13`: `Cmnd_Alias CWD` uses a word reserved from 0.2.14; the model does not predict an error on
  the rule line that uses it.
- If visudo's messages are not in `path:line:col: message` form, the "real" verdicts cannot be
  built and P1 fails for that release; the raw outputs are kept in `results.json` for a hand
  check.

## What counts

Each prediction is graded pass or fail by `validate.py` and checked by hand against the raw
visudo output. Failures are reported as they are and fixed in the model, with a new release.
