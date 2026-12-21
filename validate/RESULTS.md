# Result: sudo-rs-check's model vs. the real sudo-rs parsers

Graded 2026-12-20 from the run of 2026-12-17 (sealed container, python:3.12, 403 s). Made with AI
agents working for MV2, Munim, Inc. No human expert has checked it yet. CC BY 4.0.
Predictions: [PREREG.md](PREREG.md), written 2026-12-09 before the run. Raw data:
[results.json](results.json) (every visudo output), [results.md](results.md).

## What ran

`visudo -c -f CASE` from the official release tarballs of sudo-rs 0.2.13 (Ubuntu 26.04 LTS),
0.2.14 (Ubuntu 26.10), 0.2.15 and 0.2.16, checked against each release's SHA256SUMS, on 18
cases, compared with sudo-rs-check 0.3.0's model. All 56 unit tests passed first. All 72
release x case pairs ran, and every visudo message had the `path:line:col: message` form.

## Grades

| prediction | result |
|---|---|
| P1: model and visudo agree on at least 16 of 18 cases, per release | **pass** (17/18 on each of 0.2.13, 0.2.14, 0.2.15, 0.2.16) |
| P2: 0.2.16 reads `Defaults use_pty, logfile="/var/log/sudo.log", noexec` only in part | **pass** |
| P3: `Defaults use_pty, requiretty, noexec` skipped whole by 0.2.13, kept by 0.2.16 | **pass** |
| P4: `[r]oot` in arguments accepted by 0.2.15, an error in 0.2.16 | **pass** |

## P2 in the real parser's words

sudo-rs 0.2.16, `c09-defaults-unknown-value.sudoers`:

    c09-defaults-unknown-value.sudoers:1:19: syntax error: unknown setting: 'logfile'
    Defaults use_pty, logfile="/var/log/sudo.log", noexec
                      ^~~~~~~
    c09-defaults-unknown-value.sudoers:1:26: syntax error: garbage at end of line
    Defaults use_pty, logfile="/var/log/sudo.log", noexec
                             ^

sudo-rs keeps what it parsed before "garbage at end of line", so `use_pty` applies and `noexec`
does not. 0.2.13-0.2.15 drop this whole line (only the "unknown setting" error). So the fix for
sudo-rs issue #1711 (PR #1740) stops short when the unknown setting is written with a value: a
security setting after it on the same line is still lost. A proposed fix, with a regression
test and a pre-registered build-and-test run, is in
[../upstream/unknown-setting-value/](../upstream/unknown-setting-value/).

## The one disagreement: c13

    Cmnd_Alias CWD = /usr/bin/ls
    alice ALL = CWD

All four releases reject line 2 ("expecting '=' but found '\n'"): on the command side of a rule
sudo-rs reads `CWD` as the start of a `CWD=dir` option, not as an alias. 0.2.14 and later also
reject line 1 ("reserved word CWD used as an alias name"); 0.2.13 accepts it. The model got line
1 right for every release but did not predict that line 2 is skipped. This was named as a weak
spot in the pre-registration. Its effect is a rule that grants nothing (it fails closed), so it
cannot hide a wider grant. It will be modelled in the next release of the tool.

## Limits

- 18 hand-written cases, not a random sample of real sudoers files. Agreement here says the
  model matches the parsers on these constructs, not on everything.
- visudo shows what the parser keeps or drops. It does not run sudo, so "noexec is lost" is
  the parser's own account (the statement is kept up to column 26) plus the source, not an
  observed `sudo` run.
- Made with AI agents; no human expert has reviewed it yet.
