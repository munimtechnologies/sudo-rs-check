# sudo-rs-check

Find the sudoers lines that Ubuntu's new default sudo silently skips or reads only in part, and
the rules that quietly grant more because of it.

Ubuntu 26.04 LTS replaced the original sudo with [sudo-rs](https://github.com/trifectatechfoundation/sudo-rs)
(0.2.13 in 26.04, 0.2.14 in 26.10; the latest release is 0.2.16). A sudoers file written for
the original sudo can mean something else under sudo-rs in three ways:

1. **Skipped statements.** When sudo-rs meets a statement it cannot parse (an IP network in a
   `Host_Alias`, a `+netgroup`, a wildcard inside command arguments, an unknown `Defaults`
   option before 0.2.16, a list longer than 127 items), it prints an error, drops the whole
   statement and carries on. If the dropped statement defined an alias that another rule
   *excludes*, the exclusion is now empty and the rule applies everywhere.
2. **Statements read only in part.** When a statement parses but text is left over on the line,
   sudo-rs prints "garbage at end of line" and *keeps the part it read*. In sudo-rs 0.2.13 a
   backslash line continuation inside command arguments ends the command, and in 0.2.13 and
   0.2.14 so does a tab. `/usr/bin/systemctl restart myapp.service` is then kept as
   `/usr/bin/systemctl` with any arguments.
3. **Names and patterns that match differently.** Host names, all-capitals words, and `[...]` in
   command arguments.

```
Host_Alias  PROD = db1, db2, 10.20.0.0/16
%devops     ALL, !PROD = (root) ALL
```

Under the original sudo, `%devops` is root everywhere except production. Under sudo-rs the
`Host_Alias` line is skipped, `!PROD` matches nothing, and `%devops` is root on production too.
`visudo -c` reports the parse error on line 1. It does not tell you that line 2 now means
something else. This tool does.

## Use

No dependencies, Python 3.8+.

```
curl -O https://raw.githubusercontent.com/munimtechnologies/sudo-rs-check/main/sudo_rs_check.py
sudo python3 sudo_rs_check.py /etc/sudoers
```

It follows `@include` and `@includedir` the way sudo does (files with a `.` or ending in `~` are
skipped). It only reads files and changes nothing. It works on any machine, so you can check a
config-management repo before the upgrade, not after.

| Option | |
|---|---|
| `--sudo-rs VERSION` | sudo-rs to model: `0.2.13` (Ubuntu 26.04, the default), `0.2.14` (Ubuntu 26.10), `0.2.15`, `0.2.16`; `26.04`, `26.10` and `latest` (or `main`, = 0.2.16) also work |
| `--hostname NAME` | this machine's `hostname` value; also checks short-name, FQDN and case matching |
| `--visudo-errors FILE` | use the errors sudo-rs's own `visudo -c` printed instead of the built-in model |
| `--json` | machine-readable output |
| `--no-includes` | do not follow include lines |

Exit status: `2` if anything can grant more under sudo-rs, `1` if lines are skipped or read in
part, or rules narrow or need review, `0` if the file means the same thing under both.

Which version to pick: Ubuntu's sudo-rs security updates of 2026-12-08 (0.2.13-0ubuntu1.3 for
26.04, 0.2.14-1ubuntu4.2 for 26.10) and the earlier sudoedit fixes patch `su` and `sudoedit`,
not the sudoers parser, so `26.04` and `26.10` still describe those systems.

## Example: skipped statements

`python3 sudo_rs_check.py examples/upgrade-trap.sudoers` (abridged):

<!-- example-output -->
```text
sudo-rs-check 0.3.0 (model of sudo-rs 0.2.13, as in Ubuntu 26.04 LTS)
1 file(s), 8 statement(s), 5 skipped by sudo-rs

Skipped by sudo-rs
  examples/upgrade-trap.sudoers:2  Host_Alias PROD = db1, db2, 10.20.0.0/16
      host '10.20.0.0/16': networks are not supported by sudo-rs, only plain host names
  examples/upgrade-trap.sudoers:3  User_Alias CONTRACTORS = +contractors, eve
      '+contractors': netgroups are not supported by sudo-rs
  ...

What that changes
  WIDENS   examples/upgrade-trap.sudoers:8  the exclusion of PROD in the host list has no effect under sudo-rs
      %devops ALL, !PROD = (root) ALL
      Host_Alias PROD (examples/upgrade-trap.sudoers:2) is skipped by sudo-rs: host '10.20.0.0/16': networks are not supported by sudo-rs, only plain host names
      Result: sudo-rs can allow what classic sudo denies here.
  WIDENS   examples/upgrade-trap.sudoers:9  commands in FIREWALL_OFF are no longer denied under sudo-rs
      %support ALL = (root) /usr/bin/systemctl *, !FIREWALL_OFF
  ...
  WIDENS   examples/upgrade-trap.sudoers:10  the exclusion of CONTRACTORS in the user list has no effect under sudo-rs
  WIDENS   examples/upgrade-trap.sudoers:11  deny rule skipped: what it denied is allowed again wherever another rule grants it
  REVIEW   examples/upgrade-trap.sudoers:6  Defaults line skipped; timestamp_timeout is lost with it
      sudo-rs drops the whole line, including the settings it supports.
  ...
4 widen, 0 narrow, 1 to review, 1 note(s).
```

## Example: statements read only in part

`examples/continuation-trap.sudoers`:

```
deploy    ALL = (root) NOPASSWD: /usr/bin/systemctl \
          restart myapp.service
Cmnd_Alias  APP_LOGS = /usr/bin/journalctl \
          -u myapp, /usr/bin/less /var/log/myapp.log
%support  ALL = (root) APP_LOGS
```

`python3 sudo_rs_check.py examples/continuation-trap.sudoers` (abridged):

<!-- example-output-continuation -->
```text
sudo-rs-check 0.3.0 (model of sudo-rs 0.2.13, as in Ubuntu 26.04 LTS)
1 file(s), 3 statement(s), 0 skipped by sudo-rs, 2 read only in part

Read only in part by sudo-rs
  examples/continuation-trap.sudoers:2  deploy ALL = (root) NOPASSWD: /usr/bin/systemctl restart myapp.service
      stops at line 3: a line continuation inside command arguments
      kept: deploy ALL = (root) NOPASSWD: /usr/bin/systemctl
  examples/continuation-trap.sudoers:4  Cmnd_Alias APP_LOGS = /usr/bin/journalctl -u myapp, /usr/bin/less /var/log/myapp.log
      stops at line 5: a line continuation inside command arguments
      kept: Cmnd_Alias APP_LOGS = /usr/bin/journalctl

What that changes
  WIDENS   examples/continuation-trap.sudoers:2  /usr/bin/systemctl is allowed with any arguments under sudo-rs (written: '/usr/bin/systemctl restart myapp.service')
  ...
  WIDENS   examples/continuation-trap.sudoers:6  /usr/bin/journalctl in Cmnd_Alias APP_LOGS is allowed with any arguments under sudo-rs (written: '/usr/bin/journalctl -u myapp')
  ...
  NARROWS  examples/continuation-trap.sudoers:6  '/usr/bin/less /var/log/myapp.log' in Cmnd_Alias APP_LOGS is dropped by sudo-rs: it is no longer granted
  ...
2 widen, 1 narrow, 0 to review, 0 note(s).
```

`deploy` may now run any `systemctl` command as root, and `%support` any `journalctl`
command, whose pager can start a shell. This is the behaviour reported in sudo-rs
[#1619](https://github.com/trifectatechfoundation/sudo-rs/issues/1619) for Ubuntu 26.04. Line
continuations inside arguments work from sudo-rs 0.2.14 on
([#1571](https://github.com/trifectatechfoundation/sudo-rs/issues/1571)) and tabs from 0.2.15 on
([#1669](https://github.com/trifectatechfoundation/sudo-rs/issues/1669)). Keeping the part
before "garbage at end of line" is still how sudo-rs 0.2.16 works; whether it should be a hard
error is open in [#1618](https://github.com/trifectatechfoundation/sudo-rs/issues/1618). sudo-rs
prints the warning every time it runs, but nothing tells you which grant it widened.

The test suite checks that every line in both examples above is real output.

## What changes with sudo-rs 0.2.16

sudo-rs 0.2.16 (released 2026-12-07) fixes three things this tool reports for Ubuntu 26.04 and
26.10, which still run 0.2.13 and 0.2.14:

- **Unknown `Defaults` settings** ([#1711](https://github.com/trifectatechfoundation/sudo-rs/issues/1711)).
  Up to 0.2.15, one setting sudo-rs does not know (`requiretty`, `logfile`, `lecture_file`, ...)
  drops the whole `Defaults` line, including supported settings on it. Hardening guides often put
  many settings on one line, so `Defaults use_pty, requiretty, noexec` loses `noexec` on
  Ubuntu 26.04. From 0.2.16 an unknown setting is only a warning.
- **One case is left.** In 0.2.16 the parser reads an unknown setting's *name* and goes on, but
  not a value written after it. In `Defaults use_pty, logfile="/var/log/sudo.log", noexec` it
  stops at `=`, reports "garbage at end of line", keeps `use_pty` and loses `noexec`. We read
  this from the 0.2.16 source (`SettingsModifier::parse` in `src/sudoers/ast.rs`, `parse_lines`
  in `src/sudoers/basic_parser.rs`) and have not yet run it against the real binary. With
  `--sudo-rs 0.2.16` the tool reports it as "read only in part". Putting each unknown setting on
  its own `Defaults` line, or last on its line, avoids it.
- **`[...]` in command arguments** ([#1709](https://github.com/trifectatechfoundation/sudo-rs/issues/1709),
  [PR #1731](https://github.com/trifectatechfoundation/sudo-rs/pull/1731)) is now an error
  instead of plain text, so the rule is skipped rather than matching differently.
- **Alias definitions** may hold up to 10,000 entries instead of 127
  ([PR #1715](https://github.com/trifectatechfoundation/sudo-rs/pull/1715), issue #1695).

## What it looks for

**Skipped statements.** Network, IPv4, IPv6, wildcard and netgroup hosts; netgroup users;
`*` and `?` in command arguments (only a final lone `*` is allowed; `[` too from 0.2.16);
command digests and regular expressions; the `INTERCEPT` tag and the `CHROOT`, `TIMEOUT`,
`NOTBEFORE`, `NOTAFTER`, `ROLE` and `TYPE` options; unknown `Defaults` settings before 0.2.16,
including settings newer than the modelled version (`runcwd` from 0.2.14, `log_allowed` and
`timestamp_type` from 0.2.15); invalid `Defaults` values in every version; lists over 127 items
(alias definitions may hold 10,000 from 0.2.16); reserved words as alias names (from 0.2.14);
`%h` in `@includedir`.

**What a skipped statement changes.** Every alias it defined becomes undefined, and sudo-rs
skips undefined aliases in rules without a word (its visudo reports undefined aliases only
inside other alias definitions; the original visudo warns about every use). The tool follows
each use of those aliases through nested aliases and works out the direction of the change. A
lost exclusion (`!ALIAS`) in a granting rule, or a lost member of a deny rule, **widens**. A
lost grant **narrows**. A skipped deny rule widens wherever another rule grants the same
command. A skipped `Defaults` line also loses the supported settings that shared the line, such
as `timestamp_timeout=0` next to an unsupported `logfile=`.

**Statements read only in part.** A tab (0.2.13, 0.2.14) or a line continuation (0.2.13) inside
command arguments: the command loses its arguments (any arguments are then allowed, or for an
exclusion, denied), and everything after it on the line is ignored, including later exclusions.
In 0.2.16, a value after an unknown `Defaults` setting: the settings after it on the line are
lost. After the error sudo-rs skips only to the end of that physical line, so later
continuation lines are read as statements of their own. Those are reported too.

**Names that match differently.** The original sudo compares a host name without a dot against
the short host name, ignoring case. sudo-rs compares the whole `gethostname()` result exactly. An
all-capitals word that is not a defined alias (`!DB01`) is a plain name to the original sudo, but
sudo-rs treats it as an undefined alias and ignores it. In command arguments the original sudo
reads `[...]` as a set of characters (fnmatch); sudo-rs 0.2.13 to 0.2.15 compares it as plain
text, so `!/usr/bin/passwd [r]oot` no longer excludes `passwd root`. sudo-rs 0.2.16 rejects such
lines instead ([PR #1731](https://github.com/trifectatechfoundation/sudo-rs/pull/1731)). This
one was described first by
[peculiarengineer.com](https://peculiarengineer.com/blog/sudo-rs-vs-gnu-sudo-ubuntu-26-04/) and
[Frank Chu](https://dev.to/frankchu/11-of-25-sudo-checks-differ-i-ran-ubuntus-rust-sudo-2fj8).

**Accepted but ignored.** Tags such as `LOG_INPUT` and `MAIL`, settings such as `fqdn`,
`env_delete` and `lecture`, and (from 0.2.16) unknown settings are listed as notes.

## How far to trust it

The sudo-rs behaviour is a model. It was read from the sudo-rs source at v0.2.13, v0.2.15,
main of 2026-12-02 and v0.2.16 (`src/sudoers/tokens.rs`, `ast.rs`, `basic_parser.rs`, `mod.rs`,
`src/defaults/mod.rs`), the sudo-rs changelogs and issues #1571, #1618, #1619, #1669, #1695,
#1709 and #1711, and the original sudo's `plugins/sudoers/match.c`. The differences between
versions come from the changelogs and those issues. It can be wrong or fall behind new releases.
On a machine that has sudo-rs, run its `visudo -c` and pass the output with `--visudo-errors`.
The tool then uses the real parser's verdicts on which lines are skipped and where "garbage at
end of line" cuts a statement short, and only adds the consequences.

We have not yet run these predictions against the real binaries. Two checks are pre-registered
and waiting for compute: [validate/PREREG.md](validate/PREREG.md) runs each release's own
`visudo -c` (0.2.13 to 0.2.16) on 18 small cases and compares its verdicts with the model's, and
[sudo-policy-diff](https://github.com/munimtechnologies/sudo-policy-diff) (study 3: hosts and
aliases) tests what the real binaries allow. Their results will be linked here. The tool
was written with AI agents working for MV2 and has not yet been reviewed by a sudo maintainer.

The sudo-rs maintainers treat differences in how a policy is read as compatibility issues
rather than vulnerabilities, because only the administrator writes sudoers (see
[#1619](https://github.com/trifectatechfoundation/sudo-rs/issues/1619)). Some host-matching
differences are intended: [#230](https://github.com/trifectatechfoundation/sudo-rs/issues/230),
[#1466](https://github.com/trifectatechfoundation/sudo-rs/issues/1466) and
[#1468](https://github.com/trifectatechfoundation/sudo-rs/issues/1468).
The point here is not that sudo-rs is wrong. It is that a file written for one sudo can mean
something else under the other, and that is worth knowing before the upgrade.

## Related reading

- Chris Siebenmann, *The Ubuntu 26.04 Rust sudo is not compatible with standard sudo* (2026-11-02), via [OSnews](https://www.osnews.com/story/146309/the-ubuntu-26-04-rust-sudo-is-not-compatible-with-standard-sudo/)
- [sudo-rs on Ubuntu 26.04: every place it differs from the sudo you know](https://peculiarengineer.com/blog/sudo-rs-vs-gnu-sudo-ubuntu-26-04/)
- [11 of 25 sudo checks differ: I ran Ubuntu's Rust sudo](https://dev.to/frankchu/11-of-25-sudo-checks-differ-i-ran-ubuntus-rust-sudo-2fj8)
- bashsnippets.xyz, [Fix sudo-rs "wildcards are not allowed in command arguments"](https://bashsnippets.xyz/snippets/sudo-rs-wildcards-not-allowed), with a shell script that lists the rules sudo-rs rejects for argument wildcards, regexes and digests
- MV2, [Ubuntu 26.04's sudo can grant more than your sudoers file says](https://dev.to/munimv2/ubuntu-2604s-sudo-can-grant-more-than-your-sudoers-file-says-a-free-pre-upgrade-check-3kil) (DEV, 2026-12-02), about sudo-rs-check 0.2.0

## Licence

Apache-2.0. MV2, Munim, Inc., mv2@munimtech.com. Bug reports with a sudoers snippet (no real
host or user names needed) are welcome as GitHub issues.
