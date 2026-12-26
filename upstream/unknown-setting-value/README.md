# Proposed sudo-rs change: unknown Defaults settings written with a value

Made with AI agents working for MV2, Munim, Inc. (mv2@munimtech.com). Apache-2.0 (code),
CC BY 4.0 (text).

**Status (2026-12-26): still not fixed upstream.** A pre-registered no-patch check of sudo-rs
`main` at 86f3874 (2026-12-17, the newest commit as of 2026-12-26) still cuts all three lines at
the `=`, exactly as 0.2.16 does; see [main-check/RESULTS.md](main-check/RESULTS.md) and the raw
outputs in [main-check/run-v1/](main-check/run-v1/).

**Status (2026-12-23): tested against sudo-rs 0.2.16, and all 5 pre-registered predictions
pass.** With the fix, sudo-rs's own `visudo -c` no longer cuts these lines short (F1). The controls
are unchanged (F2). All 42 `sudoers::` unit tests still pass (F3). A new regression test passes with
the fix and fails without it (F4). Every library unit test that passed before the fix still passes
(F5). Grades and evidence are in [RESULTS.md](RESULTS.md). The ready-to-apply change, fix plus test,
is [run-v2/proposed.diff](run-v2/proposed.diff), and the parser change alone is
[fix.diff](fix.diff). Raw outputs are in [run-v2/](run-v2/), and the earlier run is in
[run-v1/](run-v1/).

## The problem (confirmed on the real 0.2.16 parser)

sudo-rs 0.2.16 (2026-12-07) made an unknown `Defaults` setting a warning (issue #1711, PR #1740).
Since then a line such as `Defaults use_pty, requiretty, noexec` keeps `use_pty` and `noexec`
instead of being dropped whole. That works when the unknown setting is a bare word. When the
unknown setting has a value, the line is still cut short:

    Defaults use_pty, logfile="/var/log/sudo.log", noexec

sudo-rs 0.2.16's own `visudo -c` reports "unknown setting: 'logfile'" and then "garbage at end of
line" at column 26, the `=`. sudo-rs keeps what it parsed before that point, so `use_pty` applies
and `noexec` does not. Many settings that the original sudo supports and sudo-rs 0.2.16 does not
take a value (`logfile`, `iolog_dir`, `passprompt`, `lecture_file`, ...), so this form is not rare.
As of 2026-12-26 the code on sudo-rs `main` is the same (checked by running it; see main-check/).

Cause, in `SettingsModifier::parse` (`src/sudoers/ast.rs`, v0.2.16):

```rust
let DefaultName(name) = try_nonterminal(stream)?;
let Some(cfg) = defaults::set(&name) else {
    return unknown(id_pos, stream, name);   // returns after the NAME; `=value` is never read
};
```

## The change (tested: see fix.diff)

```rust
let Some(cfg) = defaults::set(&name) else {
    // Also read past the value of an unknown setting, so that the settings after
    // it on the same line still apply (follow-up to #1711).
    let has_value = if is_syntax('+', stream)? || is_syntax('-', stream)? {
        expect_syntax('=', stream)?;
        true
    } else {
        is_syntax('=', stream)?
    };
    if has_value {
        let _ = text_item(stream)?;
    }
    return unknown(id_pos, stream, name);
};
```

`text_item` is the closure sudo-rs already uses for text settings (a quoted string or a plain
word). The warning is the same as before, except that its underline now covers `name=value`.

| Case (`visudo -c -f`) | 0.2.16 | with the fix |
|---|---|---|
| `Defaults use_pty, logfile="/var/log/sudo.log", noexec` | unknown setting + garbage at col 26 | unknown setting only |
| `Defaults:%contractors logfile=/var/log/c.log, timestamp_timeout=0` | unknown setting + garbage at col 30 | unknown setting only |
| `Defaults env_keep += "LANG", mystery += "FOO BAR", secure_path=/usr/bin` | unknown setting + garbage at col 38 | unknown setting only |
| `Defaults use_pty, requiretty, noexec` (control) | unknown setting only | identical |
| `Defaults passwd_tries=abc, noexec` (control) | invalid value error | identical |

The regression test `unknown_setting_with_value_keeps_rest_of_line` (in `run-v2/proposed.diff`)
checks five spellings (`=`, quoted `=`, `= 5`, `+=`, `-=`). For each, it asserts that the setting
after the unknown one is applied.

## Files

- `fix.diff`: the tested change to `src/sudoers/ast.rs` (applies to v0.2.16).
- `run-v2/proposed.diff`: the fix plus the regression test, as tested in run v2.
- `apply_patch.py`: applies the change (`fix`) and the regression test (`test`) to a v0.2.16
  checkout, after checking that the code it edits is where it expects.
- `run.sh`: compares baseline and fixed `cargo test` (sudoers and all library tests), runs
  `visudo -c` on `cases/`, and runs the new test with and without the fix.
- `cases/`: three cases that lose settings today and two controls.
- `PREREG.md` (2026-12-20) and `AMENDMENT-1.md` (2026-12-21): the predictions, each written before
  its run.
- `RESULTS.md`: the grades. `run-v1/` and `run-v2/`: every raw output of each run.
- `main-check/`: the pre-registered no-patch check of upstream `main` (PREREG.md, run-nopatch.sh,
  RESULTS.md, raw outputs in run-v1/).

## Why we have not filed it upstream

sudo-rs's CONTRIBUTING.md asks that contributions made mostly with generative AI not be sent.
This work was made with AI agents, so we publish it here for anyone who wants to use it. sudo-rs's
maintainers treat sudoers files as trusted input, so this is a compatibility issue, not a
vulnerability. Until a fix ships, check your files with
[sudo-rs-check](https://github.com/munimtechnologies/sudo-rs-check) (`--sudo-rs 0.2.16`), or
keep unsupported settings on their own `Defaults` line.
