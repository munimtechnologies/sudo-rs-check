# Pre-registration: a fix for unknown Defaults settings written with a value (sudo-rs 0.2.16)

Written 2026-12-20, before any build or run. Made with AI agents working for MV2, Munim, Inc.
Apache-2.0 (code), CC BY 4.0 (text).

## Background (measured, not predicted)

sudo-rs 0.2.16 (2026-12-07) made an unknown `Defaults` setting a warning instead of an error
(issue #1711, PR #1740), so that one unsupported setting no longer drops the supported settings
on its line. Our pre-registered check of 2026-12-09 (`../../validate/RESULTS.md`) ran the official
0.2.16 `visudo -c` on `Defaults use_pty, logfile="/var/log/sudo.log", noexec` and confirmed that
the fix stops short when the unknown setting has a value:

    c09-defaults-unknown-value.sudoers:1:19: syntax error: unknown setting: 'logfile'
    c09-defaults-unknown-value.sudoers:1:26: syntax error: garbage at end of line

sudo-rs keeps the part of a statement it parsed before "garbage at end of line", so `use_pty`
applies and `noexec` is silently dropped. The cause, read from `SettingsModifier::parse` in
`src/sudoers/ast.rs` at v0.2.16: for an unknown name the parser returns right after the name, so
`=value` is never read. PR #1740's compliance tests cover only unknown settings without a value
(`Defaults unsupported, secure_path=/bin`).

## The proposed change

In the `let Some(cfg) = defaults::set(&name) else { ... }` branch, read an optional `+=`, `-=` or
`=` and then one value with the existing `text_item` rule (a quoted string or a plain word)
before returning the warning. Nothing else changes. `apply_patch.py fix` makes the edit;
`apply_patch.py test` adds the unit test `unknown_setting_with_value_keeps_rest_of_line` to
`src/sudoers/test/mod.rs`.

## Method

`run.sh` in a sealed container (rust:1-bookworm, sudo-rs v0.2.16 from git, debug builds):
1. `cargo test sudoers::` and `visudo -c -f` on the five files in `cases/`, unchanged source.
2. The same after `apply_patch.py fix`.
3. The new unit test with the fix, then again with `src/sudoers/ast.rs` restored.

## Predictions

- **F1.** Unchanged 0.2.16 reports "garbage at end of line" for p1, p2 and p3. With the fix, none
  of the five cases reports "garbage at end of line", and p1-p3 report only their "unknown
  setting" message(s).
- **F2.** The controls are unchanged by the fix: p4 (unknown setting without a value) reports
  only "unknown setting: 'requiretty'"; p5 (known setting, invalid value) still reports a fatal
  error for its line. Their outputs are identical before and after.
- **F3.** No regressions: the `sudoers::` unit tests that pass on unchanged 0.2.16 also pass with
  the fix.
- **F4.** The new unit test passes with the fix and fails without it.

## Weak spots named in advance

- The unit test uses helper names read from `src/sudoers/test/mod.rs` through a web viewer
  (`analyze`, `sudoer!`, `Hostname::fake`, `Named`, `settings.env_editor()`). If it does not
  compile, F4 cannot be graded; F1-F3 do not depend on it (steps 1-2 run before it is added).
- An unquoted value is read with sudo-rs's text-value rule. A value that rule refuses (an
  unusual character) would still end the line, as today. The test covers paths, numbers, words
  and quoted lists.
- The warning's underline now covers `name=value` instead of `name` only.

## What counts

Each prediction is graded pass or fail from the raw outputs in the job's `out/` folder, by
hand, and reported as it is. The diff that was actually tested is saved as `proposed.diff`.
