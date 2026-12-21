# Proposed sudo-rs change: unknown Defaults settings written with a value

Made with AI agents working for MV2, Munim, Inc. (mv2@munimtech.com). Apache-2.0 (code),
CC BY 4.0 (text).

**Status (2026-12-21): the fix was built and tested against sudo-rs 0.2.16.** 3 of 4
pre-registered predictions pass: the cut is gone in sudo-rs's own `visudo -c` (F1), the controls
are unchanged (F2), and all 42 `sudoers::` unit tests still pass (F3). The new regression test
did not compile in run v1 (one helper path was wrong), so F4 was not graded; it is re-run in v2
([AMENDMENT-1.md](AMENDMENT-1.md)). Grades and evidence: [RESULTS.md](RESULTS.md). The tested
change: [fix.diff](fix.diff). Raw outputs: [run-v1/](run-v1/).

## The problem (confirmed on the real 0.2.16 parser)

sudo-rs 0.2.16 (2026-12-07) made an unknown `Defaults` setting a warning (issue #1711, PR #1740),
so that a line such as `Defaults use_pty, requiretty, noexec` keeps `use_pty` and `noexec` instead
of being dropped whole. That works when the unknown setting is a bare word. When it is written
with a value, the line is still cut short:

    Defaults use_pty, logfile="/var/log/sudo.log", noexec

sudo-rs 0.2.16's own `visudo -c` reports "unknown setting: 'logfile'" and then "garbage at end of
line" at column 26, the `=`. sudo-rs keeps what it parsed before that point, so `use_pty` applies
and `noexec` does not. Many settings that the original sudo supports and sudo-rs 0.2.16 does not
take a value (`logfile`, `iolog_dir`, `passprompt`, `lecture_file`, ...), so this form is not rare.
The same code is unchanged on sudo-rs `main` as of 2026-12-21.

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
word). The warning is unchanged except that its underline covers `name=value`.

| Case (`visudo -c -f`) | 0.2.16 | with the fix |
|---|---|---|
| `Defaults use_pty, logfile="/var/log/sudo.log", noexec` | unknown setting + garbage at col 26 | unknown setting only |
| `Defaults:%contractors logfile=/var/log/c.log, timestamp_timeout=0` | unknown setting + garbage at col 30 | unknown setting only |
| `Defaults env_keep += "LANG", mystery += "FOO BAR", secure_path=/usr/bin` | unknown setting + garbage at col 38 | unknown setting only |
| `Defaults use_pty, requiretty, noexec` (control) | unknown setting only | identical |
| `Defaults passwd_tries=abc, noexec` (control) | invalid value error | identical |

## Files

- `fix.diff`: the tested change to `src/sudoers/ast.rs` (applies to v0.2.16).
- `apply_patch.py`: applies the change (`fix`) and the regression test (`test`) to a v0.2.16
  checkout, checking that the code it edits is where it expects.
- `run.sh`: baseline vs. fixed `cargo test`, `visudo -c` on `cases/`, and the new test with and
  without the fix.
- `cases/`: three cases that lose settings today and two controls.
- `PREREG.md` (2026-12-20) and `AMENDMENT-1.md` (2026-12-21): predictions, written before each run.
- `RESULTS.md`: grades. `run-v1/`: every raw output of run v1.

## Why it is not filed upstream by us

sudo-rs's CONTRIBUTING.md asks that contributions made mostly with generative AI not be sent.
This work was made with AI agents, so it is published here for anyone who wants to use it, and
sudo-rs's maintainers treat sudoers files as trusted input (this is a compatibility issue, not a
vulnerability). Until a fix ships, check your files with
[sudo-rs-check](https://github.com/munimtechnologies/sudo-rs-check) (`--sudo-rs 0.2.16`), or
keep unsupported settings on their own `Defaults` line.
