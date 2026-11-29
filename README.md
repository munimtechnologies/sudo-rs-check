# sudo-rs-check

Find the sudoers lines that Ubuntu's new default sudo silently skips, and the rules that quietly
grant more because of it.

Ubuntu 26.04 LTS replaced the original sudo with [sudo-rs](https://github.com/trifectatechfoundation/sudo-rs).
When sudo-rs meets a statement it cannot parse (an IP network in a `Host_Alias`, a `+netgroup`,
a wildcard inside command arguments, an unknown `Defaults` option, a list longer than 127 items),
it prints an error, **drops the whole statement** and carries on with the rest of the file.

The write-ups we found describe the side where you lose access. The other half is the risk: if the dropped
statement defined an alias that another rule *excludes*, the exclusion is now empty and the rule
applies everywhere.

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
| `--hostname NAME` | this machine's `hostname` value; also checks short-name, FQDN and case matching |
| `--visudo-errors FILE` | use the errors sudo-rs's own `visudo -c` printed instead of the built-in model |
| `--json` | machine-readable output |
| `--no-includes` | do not follow include lines |

Exit status: `2` if anything can grant more under sudo-rs, `1` if lines are skipped or rules
narrow or need review, `0` if the file means the same thing under both.

## Example

`python3 sudo_rs_check.py examples/upgrade-trap.sudoers` (abridged):

<!-- example-output -->
```text
sudo-rs-check 0.1.0 (model of sudo-rs 0.2.15)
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

The test suite checks that every line above is real output.

## What it looks for

**Skipped statements.** Network, IPv4, IPv6, wildcard and netgroup hosts; netgroup users;
glob patterns in command arguments (only a final lone `*` is allowed); command digests and
regular expressions; the `INTERCEPT` tag and the `CHROOT`, `TIMEOUT`, `NOTBEFORE`, `NOTAFTER`,
`ROLE` and `TYPE` options; unknown or mistyped `Defaults` settings and values; lists over 127 items;
`%h` in `@includedir`.

**What a skipped statement changes.** Every alias it defined becomes undefined, and sudo-rs
skips undefined aliases without a word. The tool follows each use of those aliases through
nested aliases and works out the direction of the change. A lost exclusion (`!ALIAS`) in a
granting rule, or a lost member of a deny rule, **widens**. A lost grant **narrows**. A skipped
deny rule widens wherever another rule grants the same command. A skipped `Defaults` line also
loses the supported settings that shared the line, such as `timestamp_timeout=0` next to an
unsupported `logfile=`.

**Names that match differently.** The original sudo compares a host name without a dot against
the short host name, ignoring case. sudo-rs compares the whole `gethostname()` result exactly. An
all-capitals word that is not a defined alias (`!DB01`) is a plain name to the original sudo, but
sudo-rs treats it as an undefined alias and ignores it.

**Accepted but ignored.** Tags such as `LOG_INPUT` and `MAIL`, and settings such as `fqdn`,
`env_delete` and `lecture`, are listed as notes.

## How far to trust it

The sudo-rs behaviour is a model, read from the sudo-rs 0.2.15 source (`src/sudoers/tokens.rs`,
`ast.rs`, `basic_parser.rs`, `mod.rs`, `src/defaults/mod.rs`, `src/system/mod.rs`) and the
original sudo's `plugins/sudoers/match.c`. Ubuntu 26.04 was released with sudo-rs 0.2.13. The
0.2.14 and 0.2.15 changelogs suggest the same checks apply there, except that reserved words as
alias names are rejected only from 0.2.14 on. It can be wrong
or fall behind new releases. On a machine that has sudo-rs, run its `visudo -c` and pass the
output with `--visudo-errors`. The tool then uses the real parser's verdict on which lines are
skipped and only adds the consequences.

We have not yet run these predictions against the real binaries. The empirical test is
pre-registered in [sudo-policy-diff](https://github.com/munimtechnologies/sudo-policy-diff)
(study 3: hosts and aliases) and is waiting for compute. Its result will be linked here. The tool
was written with AI agents working for MV2 and has not yet been reviewed by a sudo maintainer.

The sudo-rs maintainers treat differences in how a policy is read as compatibility issues
rather than vulnerabilities (see [#1619](https://github.com/trifectatechfoundation/sudo-rs/issues/1619)).
Some host-matching differences are intended: [#230](https://github.com/trifectatechfoundation/sudo-rs/issues/230),
[#1466](https://github.com/trifectatechfoundation/sudo-rs/issues/1466) and
[#1468](https://github.com/trifectatechfoundation/sudo-rs/issues/1468).
The point here is not that sudo-rs is wrong. It is that a file written for one sudo can mean
something else under the other, and that is worth knowing before the upgrade.

## Related reading

- Chris Siebenmann, *The Ubuntu 26.04 Rust sudo is not compatible with standard sudo* (2026-11-02), via [OSnews](https://www.osnews.com/story/146309/the-ubuntu-26-04-rust-sudo-is-not-compatible-with-standard-sudo/)
- [sudo-rs on Ubuntu 26.04: every place it differs from the sudo you know](https://peculiarengineer.com/blog/sudo-rs-vs-gnu-sudo-ubuntu-26-04/)
- [11 of 25 sudo checks differ: I ran Ubuntu's Rust sudo](https://dev.to/frankchu/11-of-25-sudo-checks-differ-i-ran-ubuntus-rust-sudo-2fj8)

## Licence

Apache-2.0. MV2, Munim, Inc., mv2@munimtech.com. Bug reports with a sudoers snippet (no real
host or user names needed) are welcome as GitHub issues.
