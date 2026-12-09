#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Munim, Inc. (MV2, mv2@munimtech.com)
"""sudo-rs-check: find the sudoers lines Ubuntu's sudo-rs skips or reads only in part, and what
that does to the rest.

Ubuntu 26.04 LTS made sudo-rs its default sudo. sudo-rs reads some sudoers files differently from
the original sudo, in three ways that matter:

1. A statement it cannot parse is reported and dropped, and the rest of the file is used. If the
   dropped statement defined an alias that another rule uses as an exclusion
   (``%devops ALL, !PROD = ALL``), or was itself a deny rule, what remains can allow more.
2. When a statement parses but text is left over on the line, sudo-rs reports "garbage at end of
   line" and KEEPS the part it read. In sudo-rs 0.2.13 (Ubuntu 26.04) a line continuation inside
   command arguments, and in 0.2.13-0.2.14 a tab between arguments, ends the command early, so
   ``/usr/bin/systemctl restart app`` is kept as ``/usr/bin/systemctl`` with any arguments. In
   sudo-rs 0.2.16 an unknown Defaults setting no longer drops its whole line, but if it is
   written with a value (``logfile=...``) the parser stops there and the settings after it on
   the line are lost.
3. Some names and patterns match differently (host names, all-capitals words, [...] in
   command arguments).

visudo reports the parse errors; this tool reports the consequences. The sudo-rs behaviour is a
model read from the sudo-rs source and issue tracker (see VERSIONS). It can be wrong. Confirm with
sudo-rs's own ``visudo -c`` and pass its output with ``--visudo-errors`` to use the real parser's
verdicts instead of the model's.

Standard library only. Apache-2.0.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Tuple

__version__ = "0.3.0"
MODEL_SOURCES = ("sudo-rs src/sudoers (tokens.rs, ast.rs, basic_parser.rs, mod.rs), "
                 "src/defaults/mod.rs at v0.2.13, v0.2.15, main of 2026-12-02 and v0.2.16 "
                 "(read 2026-11-29 to 2026-12-09); issues #1571, #1618, #1619, #1669, #1695, "
                 "#1709, #1711; PRs #1715, #1731")

ALIAS_KINDS = {"User_Alias": "user", "Runas_Alias": "runas", "Host_Alias": "host",
               "Cmnd_Alias": "cmnd", "Cmd_Alias": "cmnd"}
KIND_LABEL = {"user": "User_Alias", "runas": "Runas_Alias", "host": "Host_Alias",
              "cmnd": "Cmnd_Alias"}
POSITION = {"user": "user list", "runas": "run-as list", "host": "host list",
            "cmnd": "command list"}
SCOPE_KIND = {"@": "host", ":": "user", ">": "runas", "!": "cmnd"}

ALIAS_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
HOST_RE = re.compile(r"^[A-Za-z0-9._-]+$")
IPV4_RE = re.compile(r"^[0-9]{1,3}(\.[0-9]{1,3}){3}$")
DIGEST_RE = re.compile(r"^sha(224|256|384|512):", re.IGNORECASE)
INCLUDE_RE = re.compile(r"^[@#](include|includedir)\s+(.+)$")
OPTION_RE = re.compile(r'([A-Z_]+)=("(?:[^"\\]|\\.)*"|\S+)\s*')
TAG_RE = re.compile(r"([A-Z_]+):\s*")
SETTING_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*(\+=|-=|=)?\s*(.*)$", re.S)
RESERVED = {"ALL", "CHROOT", "CWD", "NOTAFTER", "NOTBEFORE", "ROLE", "TIMEOUT", "TYPE"}
LIST_LIMIT = 127
TOKEN_LIMIT = 255
COMMAND_LIMIT = 1024

# What differs between the sudo-rs versions people run. Ubuntu 26.04 LTS ships 0.2.13 and
# Ubuntu 26.10 ships 0.2.14; their security updates of 2026-12-08 (0.2.13-0ubuntu1.3,
# 0.2.14-1ubuntu4.2) do not change sudoers parsing (Launchpad changelogs, read 2026-12-09).
VERSIONS = {
    "0.2.13": {"label": "sudo-rs 0.2.13, as in Ubuntu 26.04 LTS", "reserved": {"ALL"},
               "missing": {"runcwd", "log_allowed", "timestamp_type"}, "tab_args": False,
               "continuation_args": False, "bracket_error": False, "alias_limit": LIST_LIMIT,
               "defaults_recover": False},
    "0.2.14": {"label": "sudo-rs 0.2.14, as in Ubuntu 26.10", "reserved": RESERVED,
               "missing": {"log_allowed", "timestamp_type"}, "tab_args": False,
               "continuation_args": True, "bracket_error": False, "alias_limit": LIST_LIMIT,
               "defaults_recover": False},
    "0.2.15": {"label": "sudo-rs 0.2.15", "reserved": RESERVED, "missing": set(),
               "tab_args": True, "continuation_args": True, "bracket_error": False,
               "alias_limit": LIST_LIMIT, "defaults_recover": False},
    "0.2.16": {"label": "sudo-rs 0.2.16 (released 2026-12-07)", "reserved": RESERVED,
               "missing": set(), "tab_args": True, "continuation_args": True,
               "bracket_error": True, "alias_limit": 10000, "defaults_recover": True},
}
VERSION_NAMES = {"26.04": "0.2.13", "ubuntu-26.04": "0.2.13", "26.10": "0.2.14",
                 "ubuntu-26.10": "0.2.14", "main": "0.2.16", "latest": "0.2.16"}
DEFAULT_VERSION = "0.2.13"

# Command tags (src/sudoers/ast.rs, MetaOrTag::parse).
TAGS_OK = {"PASSWD", "NOPASSWD", "SETENV", "NOSETENV", "EXEC", "NOEXEC", "NOFOLLOW", "NOINTERCEPT"}
TAGS_IGNORED = {"LOG_INPUT", "NOLOG_INPUT", "LOG_OUTPUT", "NOLOG_OUTPUT", "MAIL", "NOMAIL", "FOLLOW"}
TAGS_FATAL = {"INTERCEPT"}
ALL_TAGS = TAGS_OK | TAGS_IGNORED | TAGS_FATAL
OPTIONS_OK = {"CWD", "APPARMOR_PROFILE"}
OPTIONS_FATAL = {
    "CHROOT": "CHROOT is not supported by sudo-rs",
    "TIMEOUT": "TIMEOUT is not supported by sudo-rs",
    "NOTBEFORE": "NOTBEFORE is not supported by sudo-rs",
    "NOTAFTER": "NOTAFTER is not supported by sudo-rs",
    "ROLE": "SELinux role based access control is not yet supported by sudo-rs",
    "TYPE": "SELinux role based access control is not yet supported by sudo-rs",
}
OPTION_NAMES = OPTIONS_OK | set(OPTIONS_FATAL)

# Defaults settings (src/defaults/mod.rs, the same 35 names at v0.2.15 and v0.2.16). Up to 0.2.15
# any other name is "unknown setting", a hard error that drops the whole Defaults line. From
# 0.2.16 (#1711) it is a warning, and parsing goes on after the name (src/sudoers/ast.rs,
# SettingsModifier::parse, the `unknown` closure).
FLAGS = {"always_query_group_plugin", "always_set_home", "env_reset", "fqdn", "ignore_dot",
         "mail_badpass", "match_group_by_gid", "use_pty", "visiblepw", "pwfeedback", "rootpw",
         "targetpw", "noexec", "noninteractive_auth", "log_allowed", "log_denied", "insults",
         "setenv", "umask_override", "env_editor"}
INTEGERS = {"umask": True, "passwd_tries": False, "passwd_timeout": True,
            "timestamp_timeout": True}            # name -> may be negated
TEXTS = {"lecture": True, "mailerpath": True, "runcwd": True, "apparmor_profile": True,
         "secure_path": True, "verifypw": True, "timestamp_type": False, "editor": False}
LISTS = {"env_keep", "env_check", "env_delete"}
ENUMS = {"lecture": {"always", "once", "never"}, "verifypw": {"all", "always", "any", "never"},
         "timestamp_type": {"tty", "ppid"}}
IGNORED_SETTINGS = {"always_query_group_plugin", "always_set_home", "env_reset", "fqdn",
                    "ignore_dot", "lecture", "mailerpath", "mail_badpass", "match_group_by_gid",
                    "visiblepw", "log_denied", "insults", "verifypw", "env_delete"}
KNOWN_SETTINGS = FLAGS | set(INTEGERS) | set(TEXTS) | LISTS
SECURITY_SETTINGS = {"use_pty", "noexec", "timestamp_timeout", "timestamp_type", "passwd_tries",
                     "passwd_timeout", "rootpw", "targetpw", "setenv", "env_keep", "env_check",
                     "secure_path", "umask", "umask_override", "noninteractive_auth",
                     "log_allowed", "runcwd", "apparmor_profile"}

EFFECT_ORDER = {"widens": 0, "narrows": 1, "review": 2, "note": 3}
RESULT = {"widens": "Result: sudo-rs can allow what classic sudo denies here.",
          "narrows": "Result: sudo-rs can refuse what classic sudo allows here."}

CUT_TAB = "a tab inside command arguments"
CUT_CONTINUATION = "a line continuation inside command arguments"
CUT_UNKNOWN = "a value after an unknown Defaults setting"
CUT_VISUDO = "visudo -c: garbage at end of line"


def resolve_version(name: Optional[str]) -> str:
    name = name or DEFAULT_VERSION
    name = VERSION_NAMES.get(name, name)
    if name not in VERSIONS:
        raise ValueError("unknown sudo-rs version %r (known: %s)"
                         % (name, ", ".join(list(VERSIONS) + list(VERSION_NAMES))))
    return name


def _v(v: Optional[dict]) -> dict:
    return v if v is not None else VERSIONS[DEFAULT_VERSION]


# --------------------------------------------------------------------------- data


@dataclass
class Line:
    path: str
    first: int
    last: int
    text: str
    breaks: List[int] = field(default_factory=list)   # offsets in text where a line was continued
    starts: List[int] = field(default_factory=list)   # offset in text of each physical line
    phys: List[str] = field(default_factory=list)     # the physical lines, as written


@dataclass
class Item:
    raw: str
    neg: bool
    name: str


@dataclass
class CmndSpec:
    item: Item
    runas_users: Optional[List[Item]]
    runas_groups: Optional[List[Item]]
    tags: Dict[str, str]
    written: List[str]


@dataclass
class Group:
    hosts: List[Item]
    cmnds: List[CmndSpec]


@dataclass
class Setting:
    raw: str
    neg: bool
    name: str
    op: str
    value: str
    after: int = -1    # offset in the line text just after the setting's name


@dataclass
class Cut:
    offset: int        # where sudo-rs stops reading the statement
    reason: str
    kept: str          # the text sudo-rs keeps
    rs: object         # Stmt parsed from the kept text
    line: int          # physical line of the "garbage at end of line" error


@dataclass
class Stmt:
    line: Line
    kind: str = "unparsed"          # rule | alias | defaults | include | unparsed
    users: List[Item] = field(default_factory=list)
    groups: List[Group] = field(default_factory=list)
    aliases: List[Tuple[str, str, List[Item]]] = field(default_factory=list)
    scope: str = ""
    scope_items: List[Item] = field(default_factory=list)
    settings: List[Setting] = field(default_factory=list)
    problems: List[str] = field(default_factory=list)   # why sudo-rs skips the statement
    notes: List[str] = field(default_factory=list)      # accepted by sudo-rs but ignored
    error: str = ""                                     # why this tool could not read it
    cut: Optional[Cut] = None                           # sudo-rs keeps only part of it
    fragment_of: str = ""                               # continuation line read on its own

    @property
    def where(self) -> str:
        return "%s:%d" % (self.line.path, self.line.first)

    @property
    def skipped(self) -> bool:
        return bool(self.problems)


@dataclass
class Finding:
    effect: str
    where: str
    title: str
    statement: str
    detail: List[str]


@dataclass
class Report:
    statements: List[Stmt]
    findings: List[Finding]
    files: int
    hostname: Optional[str] = None
    visudo: bool = False
    load_notes: List[str] = field(default_factory=list)
    unmatched: List[str] = field(default_factory=list)
    version: str = DEFAULT_VERSION

    @property
    def skipped(self) -> List[Stmt]:
        return [st for st in self.statements if st.skipped]

    @property
    def truncated(self) -> List[Stmt]:
        return [st for st in self.statements if st.cut and not st.skipped]

    def count(self, effect: str) -> int:
        return sum(1 for f in self.findings if f.effect == effect)

    @property
    def exit_code(self) -> int:
        if self.count("widens"):
            return 2
        if self.skipped or self.truncated or self.count("narrows") or self.count("review"):
            return 1
        return 0


# --------------------------------------------------------------------------- text


def _continues(s: str) -> bool:
    return (len(s) - len(s.rstrip("\\"))) % 2 == 1


def _strip_comment(s: str) -> str:
    quoted = False
    i = 0
    while i < len(s):
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if c == '"':
            quoted = not quoted
        elif c == "#" and not quoted:
            nxt = s[i + 1:i + 2]
            prev = s[i - 1:i] if i else ""
            if not (nxt.isdigit() or prev == "%"):
                return s[:i]
        i += 1
    return s


def logical_lines(path: str, text: str, base: int = 1) -> List[Line]:
    """Join backslash continuations, drop comments and blank lines.

    Each Line remembers where its physical lines start and where they were joined, so that the
    places where sudo-rs stops reading can be found again."""
    phys = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out: List[Line] = []
    i = 0
    while i < len(phys):
        start = i
        buf = phys[i]
        head = buf.strip()
        if head.startswith("#") and not INCLUDE_RE.match(head) and not re.match(r"#[0-9]", head):
            i += 1
            continue
        starts_raw = [0]
        breaks_raw: List[int] = []
        while _continues(buf) and i + 1 < len(phys):
            i += 1
            breaks_raw.append(len(buf) - 1)
            buf = buf[:-1] + " " + phys[i]
            starts_raw.append(breaks_raw[-1] + 1)
        if _continues(buf):
            buf = buf[:-1]
        lead = len(buf) - len(buf.lstrip())
        stripped = buf.strip()
        body = stripped if INCLUDE_RE.match(stripped) else _strip_comment(buf).strip()
        if body:
            out.append(Line(path, start + base, i + base, body,
                            [b - lead for b in breaks_raw], [s - lead for s in starts_raw],
                            phys[start:i + 1]))
        i += 1
    return out


def _scan(s: str, parens: bool = True) -> Iterator[Tuple[int, str]]:
    """Yield (index, char) for characters outside quotes, escapes and (optionally) parentheses."""
    depth = 0
    quoted = False
    i = 0
    while i < len(s):
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if c == '"':
            quoted = not quoted
        elif not quoted:
            if parens and c == "(":
                depth += 1
            elif parens and c == ")":
                depth = max(0, depth - 1)
            elif depth == 0:
                yield i, c
        i += 1


def split_top(s: str, sep: str, parens: bool = True) -> List[str]:
    parts = []
    start = 0
    for i, c in _scan(s, parens):
        if c == sep:
            parts.append(s[start:i])
            start = i + 1
    parts.append(s[start:])
    return parts


def find_top(s: str, ch: str) -> int:
    for i, c in _scan(s):
        if c == ch:
            return i
    return -1


def take_list(s: str) -> Tuple[str, str]:
    """Split a leading comma-separated list (spaces allowed around commas) from the rest."""
    s = s.strip()
    quoted = False
    i = 0
    while i < len(s):
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if c == '"':
            quoted = not quoted
        elif not quoted and c in " \t":
            j = i
            while j < len(s) and s[j] in " \t":
                j += 1
            before = s[:i].rstrip()
            if before.endswith(",") or before.endswith("!") or s[j:j + 1] == ",":
                i = j
                continue
            return s[:i], s[j:]
        i += 1
    return s, ""


def _split_ws(s: str) -> List[str]:
    words = []
    buf = []
    i = 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            buf.append(s[i:i + 2])
            i += 2
            continue
        if c in " \t":
            if buf:
                words.append("".join(buf))
                buf = []
        else:
            buf.append(c)
        i += 1
    if buf:
        words.append("".join(buf))
    return words


def _norm(name: str) -> str:
    return " ".join(_split_ws(name))


def _has_glob(arg: str, chars: str = "*?[") -> bool:
    i = 0
    while i < len(arg):
        if arg[i] == "\\":
            i += 2
            continue
        if arg[i] in chars:
            return True
        i += 1
    return False


def _bracket_arg(name: str) -> bool:
    """True if a command's arguments use a [...] pattern (classic sudo: fnmatch character set)."""
    words = _split_ws(name)
    if len(words) < 2 or not words[0].startswith("/"):
        return False
    return any(_has_glob(arg, "[") for arg in words[1:])


def parse_item(raw: str) -> Item:
    s = raw.strip()
    bangs = 0
    while s.startswith("!"):
        bangs += 1
        s = s[1:].lstrip()
    return Item(raw.strip(), bangs % 2 == 1, s)


def parse_items(text: str) -> List[Item]:
    return [parse_item(p) for p in split_top(text, ",") if p.strip()]


# --------------------------------------------------------------------------- parsing


def _matching_paren(s: str) -> int:
    depth = 0
    i = 0
    while i < len(s):
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _tag_family(tag: str) -> str:
    base = tag[2:] if tag.startswith("NO") and tag not in ("NOEXEC",) else tag
    if tag in ("EXEC", "NOEXEC"):
        return "exec"
    return base.lower()


def parse_cmnds(text: str) -> List[CmndSpec]:
    specs: List[CmndSpec] = []
    runas_users: Optional[List[Item]] = None
    runas_groups: Optional[List[Item]] = None
    tags: Dict[str, str] = {}
    for raw in split_top(text, ","):
        s = raw.strip()
        if not s:
            raise ValueError("empty command in list")
        if s.startswith("("):
            close = _matching_paren(s)
            if close < 0:
                raise ValueError("unbalanced parenthesis in run-as list")
            halves = split_top(s[1:close], ":", parens=False)
            runas_users = parse_items(halves[0])
            runas_groups = parse_items(halves[1]) if len(halves) > 1 else None
            s = s[close + 1:].strip()
        written: List[str] = []
        while True:
            m = OPTION_RE.match(s)
            if m:
                written.append(m.group(1))
                s = s[m.end():]
                continue
            m = TAG_RE.match(s)
            if m and m.group(1) in ALL_TAGS:
                written.append(m.group(1))
                tags[_tag_family(m.group(1))] = m.group(1)
                s = s[m.end():]
                continue
            break
        if not s.strip():
            raise ValueError("expected a command after the tags")
        specs.append(CmndSpec(parse_item(s), runas_users, runas_groups, dict(tags), written))
    return specs


def split_groups(rhs: str) -> List[str]:
    """Split 'cmnds : hosts = cmnds : ...' at the ':' that start a new host group."""
    parts = []
    start = 0
    for i, c in _scan(rhs):
        if c != ":":
            continue
        m = re.search(r"([A-Z_]+)\s*$", rhs[start:i])
        if m and m.group(1) in ALL_TAGS:
            continue
        if re.search(r"(?:^|[\s,)])sha(?:224|256|384|512)$", rhs[start:i], re.IGNORECASE):
            continue           # a command digest, sha256:<hex> /path
        parts.append(rhs[start:i])
        start = i + 1
    parts.append(rhs[start:])
    return parts


def _parse_rule(st: Stmt, text: str) -> None:
    st.kind = "rule"
    eq = find_top(text, "=")
    if eq < 0:
        raise ValueError('expected "=" in a user specification')
    users_text, rest = take_list(text[:eq])
    hosts_text, extra = take_list(rest)
    if not users_text or not hosts_text or extra.strip():
        raise ValueError('expected "users hosts = commands"')
    st.users = parse_items(users_text)
    parts = split_groups(text[eq + 1:])
    st.groups.append(Group(parse_items(hosts_text), parse_cmnds(parts[0])))
    for part in parts[1:]:
        e = find_top(part, "=")
        if e < 0:
            raise ValueError('expected "hosts = commands" after ":"')
        st.groups.append(Group(parse_items(part[:e]), parse_cmnds(part[e + 1:])))


def _parse_alias(st: Stmt, word: str, rest: str) -> None:
    st.kind = "alias"
    kind = ALIAS_KINDS[word]
    # Several definitions share a line as "A = x : B = y"; split only at a ':' that starts a new
    # NAME =, so IPv6 addresses (2001:db8::1) stay whole.
    for definition in re.split(r":(?=\s*[A-Z][A-Z0-9_]*\s*=)", rest):
        m = re.match(r"\s*([A-Za-z0-9_]+)\s*=(.*)$", definition, re.S)
        if not m:
            raise ValueError("expected NAME = list in an alias definition")
        st.aliases.append((kind, m.group(1), parse_items(m.group(2))))


def _parse_defaults(st: Stmt, text: str) -> None:
    st.kind = "defaults"
    text = text.rstrip()
    rest = text[len("Defaults"):]
    if rest[:1] in SCOPE_KIND:
        st.scope = rest[:1]
        scope_text, rest = take_list(rest[1:])
        st.scope_items = parse_items(scope_text)
    base = len(text) - len(rest)       # rest is a suffix of text
    start = 0
    for raw in split_top(rest, ","):
        part_at = base + start
        start += len(raw) + 1
        s = raw.lstrip()
        at = part_at + len(raw) - len(s)
        s = s.rstrip()
        if not s:
            continue
        bangs = 0
        while s.startswith("!"):
            bangs += 1
            t = s[1:].lstrip()
            at += len(s) - len(t)
            s = t
        m = SETTING_RE.match(s)
        if not m:
            raise ValueError("cannot read setting %r" % raw.strip())
        st.settings.append(Setting(raw.strip(), bangs % 2 == 1, m.group(1), m.group(2) or "",
                                   m.group(3).strip(), at + m.end(1)))


def parse_statement(line: Line) -> Stmt:
    st = Stmt(line)
    text = line.text
    try:
        if INCLUDE_RE.match(text):
            st.kind = "include"
        elif re.match(r"Defaults(?=[\s@:!>]|$)", text):
            _parse_defaults(st, text)
        else:
            word = text.split(None, 1)[0]
            if word in ALIAS_KINDS:
                _parse_alias(st, word, text[len(word):])
            else:
                _parse_rule(st, text)
    except ValueError as exc:
        st.kind = "unparsed"
        st.error = str(exc)
    return st


# --------------------------------------------------------------------------- sudo-rs model


def check_host(name: str) -> Optional[str]:
    if name == "ALL" or ALIAS_RE.match(name):
        return None
    if len(name) > TOKEN_LIMIT:
        return "host '%s...': token exceeds maximum length" % name[:20]
    if name.startswith("+"):
        return "host '%s': netgroups are not supported by sudo-rs" % name
    if not HOST_RE.match(name):
        if "/" in name:
            what = "networks"
        elif ":" in name:
            what = "IPv6 addresses"
        elif any(c in name for c in "*?["):
            what = "wildcards"
        else:
            return ("host '%s': sudo-rs accepts only letters, digits, '.', '-' and '_' "
                    "in host names" % name)
        return "host '%s': %s are not supported by sudo-rs, only plain host names" % (name, what)
    if IPV4_RE.match(name):
        return "host '%s': hosts cannot be specified using an IPv4 address" % name
    return None


_USER_ESCAPABLE = set('\\",:=!() ')


def check_user(name: str) -> Optional[str]:
    if name == "ALL" or ALIAS_RE.match(name):
        return None
    if name.startswith("+"):
        return "'%s': netgroups are not supported by sudo-rs" % name
    if len(name) >= 2 and name[0] == '"' and name[-1] == '"':
        return None
    if name.startswith("%:"):
        return None if len(name) > 2 else "'%s': empty group name" % name
    if name.startswith("%#") or name.startswith("#"):
        digits = name[2:] if name.startswith("%#") else name[1:]
        return None if digits.isdigit() else "'%s': expected a numeric id" % name
    body = name[1:] if name.startswith("%") else name
    if not body:
        return "'%s': empty name" % name
    if len(body) > TOKEN_LIMIT:
        return "'%s...': token exceeds maximum length" % name[:20]
    if body.startswith("@"):
        return "'%s': names may not start with '@' in sudo-rs" % name
    plain = []
    i = 0
    while i < len(body):
        c = body[i]
        if c == "\\":
            if i + 1 < len(body) and body[i + 1] in _USER_ESCAPABLE:
                plain.append("x")
                i += 2
                continue
            return "'%s': unsupported escape sequence" % name
        if not (c.isalnum() or c in ".-_@$"):
            return "'%s': character %r is not accepted in names by sudo-rs" % (name, c)
        plain.append(c)
        i += 1
    if "$" in "".join(plain)[:-1]:
        return "'%s': embedded $ in username" % name
    return None


def check_cmnd(name: str, v: Optional[dict] = None) -> Optional[str]:
    v = _v(v)
    if name == "ALL" or ALIAS_RE.match(name):
        return None
    if DIGEST_RE.match(name):
        return "command digests are not supported by sudo-rs"
    if name.startswith("^"):
        return "regular expressions are not supported by sudo-rs"
    if len(name) > COMMAND_LIMIT:
        return "command exceeds maximum length"
    words = _split_ws(name)
    if not words:
        return "expected a command"
    cmd, args = words[0], words[1:]
    if cmd == "list":
        return "list does not take arguments" if args else None
    if cmd == "sudoedit":
        return None
    if not cmd.startswith("/"):
        return "'%s': fully qualified path needed" % cmd
    if args and args[0].startswith("^"):
        return "regular expressions are not supported by sudo-rs"
    if args and args[-1] in ('""', "*"):
        args = args[:-1]
    # sudo-rs up to 0.2.15 rejects * and ? in arguments; [ is accepted and compared literally.
    # sudo-rs 0.2.16 (PR #1731, issue #1709) rejects [ as well.
    chars = "*?[" if v["bracket_error"] else "*?"
    for arg in args:
        if _has_glob(arg, chars):
            return ("argument '%s': glob patterns are not allowed in command arguments "
                    "(sudo-rs allows only a final lone *)" % arg)
    return None


def _check_list(items: List[Item], kind: str, problems: List[str], v: Optional[dict] = None,
                limit: int = LIST_LIMIT) -> None:
    if len(items) > limit:
        problems.append("too many items in list (%d; sudo-rs allows %d)" % (len(items), limit))
    for item in items:
        if kind == "cmnd":
            msg = check_cmnd(item.name, v)
        elif kind == "host":
            msg = check_host(item.name)
        else:
            msg = check_user(item.name)
        if msg:
            problems.append(msg)


def unknown_setting(s: Setting, v: Optional[dict] = None) -> bool:
    v = _v(v)
    return s.name not in KNOWN_SETTINGS or s.name in v["missing"]


def check_setting(s: Setting, problems: List[str], notes: List[str],
                  v: Optional[dict] = None) -> None:
    v = _v(v)
    name = s.name
    if unknown_setting(s, v):
        problems.append("unknown setting: '%s'" % name)
        return
    if name in IGNORED_SETTINGS:
        notes.append("setting '%s' is accepted but ignored by sudo-rs" % name)
    if name in FLAGS:
        if s.op:
            problems.append("can't assign to boolean setting '%s'" % name)
        return
    if s.neg:
        negatable = INTEGERS.get(name, TEXTS.get(name, name in LISTS))
        if not negatable:
            problems.append("'%s' cannot be used in a boolean context" % name)
        return
    if s.op in ("+=", "-=") and name not in LISTS:
        problems.append("%s is not a list parameter" % name)
        return
    if not s.op:
        problems.append("'%s' is not a boolean setting" % name)
        return
    value = s.value
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        value = value[1:-1]
    if name in ENUMS and value not in ENUMS[name]:
        problems.append("'%s' is not a valid value for %s" % (value, name))
    elif name == "passwd_tries" and not (value.isdigit() and int(value) <= 1000):
        problems.append("'%s' is not a valid value for passwd_tries" % value)


def _dedupe(values: List[str]) -> List[str]:
    out = []
    for v in values:
        if v not in out:
            out.append(v)
    return out


def check_statement(st: Stmt, v: Optional[dict] = None) -> None:
    """Fill st.problems (sudo-rs drops the statement) and st.notes (accepted, ignored)."""
    v = _v(v)
    p: List[str] = []
    n: List[str] = []
    if st.kind == "alias":
        for kind, name, items in st.aliases:
            if name in v["reserved"]:
                p.append("reserved word %s used as an alias name" % name)
            _check_list(items, kind, p, v, v["alias_limit"])
    elif st.kind == "defaults":
        if st.scope:
            _check_list(st.scope_items, SCOPE_KIND[st.scope], p, v)
        for s in st.settings:
            if v["defaults_recover"] and unknown_setting(s, v):
                n.append("unknown setting '%s' is ignored by sudo-rs (a warning since 0.2.16)"
                         % s.name)
                if s.op or s.value:
                    break          # sudo-rs stops reading the line here (see find_cut)
                continue
            check_setting(s, p, n, v)
    elif st.kind == "rule":
        _check_list(st.users, "user", p, v)
        for g in st.groups:
            _check_list(g.hosts, "host", p, v)
            if len(g.cmnds) > LIST_LIMIT:
                p.append("too many items in list (%d; sudo-rs allows %d)"
                         % (len(g.cmnds), LIST_LIMIT))
            for c in g.cmnds:
                for w in c.written:
                    if w in TAGS_FATAL:
                        p.append("%s is not supported by sudo-rs" % w)
                    elif w in TAGS_IGNORED:
                        n.append("tag %s is ignored by sudo-rs" % w)
                    elif w in OPTIONS_FATAL:
                        p.append(OPTIONS_FATAL[w])
                    elif w not in OPTIONS_OK and w not in TAGS_OK:
                        p.append("unsupported modifier '%s'" % w)
                if c.runas_users is not None:
                    _check_list(c.runas_users, "runas", p, v)
                if c.runas_groups is not None:
                    _check_list(c.runas_groups, "runas", p, v)
                msg = check_cmnd(c.item.name, v)
                if msg:
                    p.append(msg)
    elif st.kind == "include":
        m = INCLUDE_RE.match(st.line.text)
        if m and m.group(1) == "includedir" and "%h" in m.group(2):
            p.append("sudo-rs rejects %h in @includedir paths")
    st.problems = _dedupe(p)
    st.notes = _dedupe(n)


# --------------------------------------------------------------------------- partial reads

# A command item: optional run-as list, options and tags, optional '!', then a path or sudoedit.
_CMD_START = re.compile(r'\s*(?:\([^)]*\)\s*)?'
                        r'(?:(?:[A-Z_]+=(?:"(?:[^"\\]|\\.)*"|\S+)|[A-Z_]+:)\s*)*'
                        r'(?:!\s*)*(?:/|sudoedit(?:\s|$))')


def _in_command(prefix: str) -> bool:
    """True if `prefix` ends inside a command (its path already read) of a command list."""
    eq = -1
    for i, ch in _scan(prefix):
        if ch != "=":
            continue
        m = re.search(r"([A-Za-z_]+)\s*$", prefix[:i])
        if m and m.group(1) in OPTION_NAMES:
            continue
        eq = i
    if eq < 0:
        return False
    item = split_top(prefix[eq + 1:], ",")[-1]
    return bool(_CMD_START.match(item))


def _defaults_cut(st: Stmt, v: dict) -> Optional[Tuple[int, str]]:
    """sudo-rs 0.2.16 reads an unknown setting's name and goes on (#1711), but not its value: an
    '=value' after it is left unread, the Defaults list ends there, and the rest of the line is
    "garbage at end of line" (ast.rs SettingsModifier::parse; basic_parser.rs parse_lines)."""
    if not v["defaults_recover"]:
        return None
    for s in st.settings:
        if unknown_setting(s, v) and (s.op or s.value):
            if 0 < s.after < len(st.line.text):
                return s.after, CUT_UNKNOWN
            return None
    return None


def find_cut(st: Stmt, v: Optional[dict] = None) -> Optional[Tuple[int, str]]:
    """Where the modelled sudo-rs stops reading a statement and reports garbage at end of line.

    sudo-rs keeps a statement that parsed and reports any text left on the line as "garbage at
    end of line" (basic_parser.rs parse_lines; issue #1618). Its command token ends at a tab
    before 0.2.15 (#1669) and at a line continuation before 0.2.14 (#1571, #1619). In 0.2.16 a
    Defaults list ends at the value of an unknown setting (#1711)."""
    v = _v(v)
    if st.kind == "defaults":
        return _defaults_cut(st, v)
    if st.kind == "rule":
        pass
    elif st.kind == "alias" and st.line.text.split(None, 1)[0] in ("Cmnd_Alias", "Cmd_Alias"):
        pass
    else:
        return None
    text = st.line.text
    cands: List[Tuple[int, str]] = []
    if not v["tab_args"]:
        cands += [(i, CUT_TAB) for i, ch in enumerate(text) if ch == "\t"]
    if not v["continuation_args"]:
        cands += [(b, CUT_CONTINUATION) for b in st.line.breaks if 0 < b < len(text)]
    for off, why in sorted(cands):
        rest = text[off:].lstrip(" \t")
        if not rest or rest[0] in ",:":
            continue
        if _in_command(text[:off]):
            return off, why
    return None


def _same_path(a: str, b: str) -> bool:
    return (os.path.normpath(a) == os.path.normpath(b)
            or os.path.basename(a) == os.path.basename(b))


def _visudo_cut(ln: Line, garbage: List[Tuple[str, int, int]]) -> Optional[Tuple[int, str]]:
    for path, num, col in garbage:
        if not (_same_path(ln.path, path) and ln.first <= num <= ln.last):
            continue
        idx = num - ln.first
        base = ln.starts[idx] if idx < len(ln.starts) else 0
        off = base + col - 1
        if 0 < off <= len(ln.text):
            return off, CUT_VISUDO
    return None


def _garbage_phys(ln: Line, off: int) -> int:
    j = off
    while j < len(ln.text) and ln.text[j] in " \t":
        j += 1
    pi = 0
    for idx, s in enumerate(ln.starts):
        if s <= j:
            pi = idx
    return pi


def expand(ln: Line, v: Optional[dict] = None,
           garbage: Optional[List[Tuple[str, int, int]]] = None) -> List[Stmt]:
    """Parse one logical line the way sudo-rs reads it: whole, skipped, or in part.

    When sudo-rs stops early, it skips to the end of that physical line only, so the remaining
    continuation lines are read as statements of their own."""
    v = _v(v)
    st = parse_statement(ln)
    check_statement(st, v)
    if st.kind == "unparsed":
        return [st]
    found = find_cut(st, v) if garbage is None else _visudo_cut(ln, garbage)
    if not found:
        return [st]
    off, why = found
    kept = ln.text[:off].rstrip()
    rs = parse_statement(Line(ln.path, ln.first, ln.last, kept))
    check_statement(rs, v)
    if rs.kind != st.kind:
        return [st]
    if garbage is None and rs.problems:
        st.problems = rs.problems     # sudo-rs fails before it reaches the cut
        return [st]
    pi = _garbage_phys(ln, off)
    st.cut = Cut(off, why, kept, rs, ln.first + pi)
    st.problems = []
    st.notes = rs.notes
    out = [st]
    rest = ln.phys[pi + 1:]
    if rest:
        for frag in logical_lines(ln.path, "\n".join(rest), base=ln.first + pi + 1):
            for fst in expand(frag, v, garbage):
                if not fst.fragment_of:
                    fst.fragment_of = st.where
                if fst.kind == "unparsed":
                    fst.problems = ["read by sudo-rs as a statement of its own; it does not parse"]
                out.append(fst)
    return out


def _compare_cmds(orig: List[Item], kept: List[Item]) -> List[Tuple[Item, str, str]]:
    """What a partial read did to a command list: (item, 'anyargs'|'fewer'|'lost', kept name)."""
    changes = []
    n = len(kept)
    for i, it in enumerate(orig):
        if i < n - 1:
            continue
        if i == n - 1:
            k = kept[i]
            if _norm(k.name) == _norm(it.name):
                continue
            if len(_split_ws(k.name)) == 1 and len(_split_ws(it.name)) > 1:
                changes.append((it, "anyargs", k.name))
            else:
                changes.append((it, "fewer", k.name))
        else:
            changes.append((it, "lost", ""))
    return changes


# --------------------------------------------------------------------------- consequences


def classic_host_match(pattern: str, hostname: str) -> bool:
    """Original sudo (plugins/sudoers/match.c hostname_matches), fqdn off."""
    host = hostname if "." in pattern else hostname.split(".", 1)[0]
    return pattern.lower() == host.lower()


def rs_host_match(pattern: str, hostname: str) -> bool:
    """sudo-rs: exact comparison with the raw gethostname() result."""
    return pattern == hostname


def _short(text: str, width: int = 96) -> str:
    text = " ".join(text.split())
    return text if len(text) <= width else text[:width - 3] + "..."


class _Analysis:
    def __init__(self, stmts: List[Stmt], hostname: Optional[str], v: Optional[dict] = None):
        self.stmts = stmts
        self.hostname = hostname
        self.v = _v(v)
        self.classic: Dict[Tuple[str, str], Tuple[Stmt, List[Item]]] = {}
        self.rs: Dict[Tuple[str, str], Tuple[Stmt, List[Item]]] = {}
        self.alias_cut: Dict[str, List[Tuple[Item, str, str]]] = {}
        self.alias_cut_def: Dict[str, Stmt] = {}
        for st in stmts:
            if st.kind != "alias":
                continue
            for kind, name, items in st.aliases:
                self.classic.setdefault((kind, name), (st, items))
            if st.skipped:
                continue
            view = st.cut.rs if st.cut else st
            for kind, name, items in view.aliases:
                self.rs.setdefault((kind, name), (st, items))
            if st.cut:
                kept = {(k, nm): items for k, nm, items in view.aliases}
                for kind, name, items in st.aliases:
                    if kind == "cmnd" and (kind, name) in kept:
                        changes = _compare_cmds(items, kept[(kind, name)])
                        if changes:
                            self.alias_cut[name] = changes
                            self.alias_cut_def[name] = st
        self.findings: List[Finding] = []
        self._seen: set = set()
        self.literal_hosts: set = set()

    # Walk a list as sudo-rs sees it, yielding members whose meaning differs from classic sudo.
    def walk(self, items: List[Item], kind: str, sign: int = 1,
             path: Tuple[str, ...] = ()) -> Iterator[Tuple[str, str, int, Tuple[str, ...]]]:
        for item in items:
            s = -sign if item.neg else sign
            name = item.name
            if name == "ALL":
                continue
            if ALIAS_RE.match(name):
                key = (kind, name)
                if key in self.rs:
                    if name in path:
                        continue
                    if kind == "cmnd" and name in self.alias_cut:
                        yield ("cut", name, s, path + (name,))
                    for found in self.walk(self.rs[key][1], kind, s, path + (name,)):
                        yield found
                elif key in self.classic:
                    yield ("lost", name, s, path + (name,))
                elif kind != "cmnd":
                    yield ("phantom", name, s, path + (name,))
                else:
                    yield ("undefined", name, s, path + (name,))
            elif kind == "host":
                yield ("host", name, s, path)
            elif kind == "cmnd" and not self.v["bracket_error"] and _bracket_arg(name):
                yield ("bracket", name, s, path)

    def delta(self, what: str, name: str, s: int) -> int:
        """+1 if sudo-rs puts more into the list than classic sudo, -1 if less, 0 if same."""
        if what in ("lost", "phantom", "bracket"):
            return -s
        if what == "host" and self.hostname:
            mc = classic_host_match(name, self.hostname)
            mr = rs_host_match(name, self.hostname)
            if mc and not mr:
                return -s
            if mr and not mc:
                return s
        return 0

    def add(self, effect: str, st: Stmt, title: str, detail: List[str]) -> None:
        key = (effect, st.where, title)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(Finding(effect, st.where, title, _short(st.line.text), detail))

    def explain(self, kind: str, what: str, name: str, s: int,
                path: Tuple[str, ...]) -> Tuple[str, List[str]]:
        pos = POSITION[kind]
        detail: List[str] = []
        if what == "lost":
            def_st = self.classic[(kind, name)][0]
            if kind == "cmnd":
                title = ("commands in %s are no longer denied under sudo-rs" % name if s < 0
                         else "commands in %s are no longer granted under sudo-rs" % name)
            elif s < 0:
                title = "the exclusion of %s in the %s has no effect under sudo-rs" % (name, pos)
            else:
                title = "%s in the %s matches nothing under sudo-rs" % (name, pos)
            reason = def_st.problems[0] if def_st.problems else "skipped"
            detail.append("%s %s (%s) is skipped by sudo-rs: %s"
                          % (KIND_LABEL[kind], name, def_st.where, reason))
        elif what == "phantom":
            noun = "host" if kind == "host" else "user"
            title = "'%s' in the %s is ignored by sudo-rs" % (name, pos)
            detail.append("No alias %s is defined. Classic sudo then compares it as a %s name; "
                          "sudo-rs reads every all-capitals word as an alias and skips it."
                          % (name, noun))
        elif what == "bracket":
            shown = _short(name, 60)
            if s < 0:
                title = ("the exclusion of '%s' no longer matches: sudo-rs reads [...] in "
                         "arguments literally" % shown)
            else:
                title = "'%s' matches only a literal [...] argument under sudo-rs" % shown
            detail.append("Classic sudo matches arguments with fnmatch(3), so [...] is a set of "
                          "characters. sudo-rs 0.2.13-0.2.15 compares arguments as plain text; "
                          "sudo-rs 0.2.16 rejects the line instead (PR #1731).")
        else:
            mc = classic_host_match(name, self.hostname or "")
            title = "host '%s' %s '%s' in classic sudo but %s in sudo-rs" % (
                name, "matches" if mc else "does not match", self.hostname,
                "does not" if mc else "does")
            detail.append("Classic sudo compares a name without a dot with the short host name "
                          "and ignores case; sudo-rs compares the whole gethostname() result "
                          "exactly.")
        if len(path) > 1:
            detail.append("Reached through %s." % " -> ".join(path))
        return title, detail

    def run(self) -> List[Finding]:
        for st in self.stmts:
            if st.skipped:
                self.skipped_statement(st)
            elif st.kind == "rule":
                self.rule(st)
                if st.cut:
                    self.cut_rule(st)
            elif st.kind == "defaults":
                if st.scope:
                    self.defaults_scope(st)
                if st.cut:
                    self.cut_defaults(st)
            if st.kind == "alias" and not st.skipped:
                for kind, _name, items in st.aliases:
                    if kind == "host":
                        for _w, nm, _s, _p in self.walk(items, kind):
                            if _w == "host":
                                self.literal_hosts.add(nm)
            for note in st.notes:
                self.add("note", st, note, [])
            if st.fragment_of and not st.skipped and st.kind != "unparsed":
                self.add("review", st, "sudo-rs reads this continuation line as a statement of "
                         "its own", ["In classic sudo it belongs to the statement at %s."
                                     % st.fragment_of])
            if st.kind == "unparsed" and not st.fragment_of:
                self.add("note", st, "sudo-rs-check could not read this line (%s); check it by "
                         "hand" % st.error, [])
        if self.literal_hosts and not self.hostname:
            self.findings.append(Finding(
                "note", "-", "%d literal host name(s) in use; pass --hostname to check how this "
                "machine's name matches them" % len(self.literal_hosts), "", []))
        self.findings.sort(key=lambda f: (EFFECT_ORDER[f.effect], _where_key(f.where)))
        return self.findings

    def rule(self, st: Stmt) -> None:
        view = st.cut.rs if st.cut else st
        for g in view.groups:
            for c in g.cmnds:
                polarity = -1 if c.item.neg else 1
                lists = [("user", view.users), ("host", g.hosts)]
                if c.runas_users:
                    lists.append(("runas", c.runas_users))
                if c.runas_groups:
                    lists.append(("runas", c.runas_groups))
                for kind, items in lists:
                    for what, name, s, path in self.walk(items, kind):
                        if what == "host":
                            self.literal_hosts.add(name)
                            if not self.hostname and name != name.lower():
                                self.add("review", st, "host '%s' has capital letters" % name, [
                                    "sudo-rs compares host names case-sensitively; classic sudo "
                                    "ignores case. Check it against this machine's hostname."])
                        change = self.delta(what, name, s) * polarity
                        if change:
                            effect = "widens" if change > 0 else "narrows"
                            title, detail = self.explain(kind, what, name, s, path)
                            self.add(effect, st, title, detail + [RESULT[effect]])
                for what, name, s, path in self.walk([c.item], "cmnd"):
                    if what == "undefined":
                        self.add("note", st, "Cmnd_Alias %s is used here but never defined" % name,
                                 ["Classic visudo warns about this; sudo-rs's visudo does not, "
                                  "and sudo-rs skips the name without a word."])
                        continue
                    if what == "cut":
                        self.cut_alias_use(st, name, s, path)
                        continue
                    change = self.delta(what, name, s)
                    if change:
                        effect = "widens" if change > 0 else "narrows"
                        title, detail = self.explain("cmnd", what, name, s, path)
                        self.add(effect, st, title, detail + [RESULT[effect]])

    @staticmethod
    def _cut_effect(it: Item, change: str, kept_name: str, s: int,
                    alias: str) -> Tuple[str, str]:
        s2 = -s if it.neg else s
        where = " in Cmnd_Alias %s" % alias if alias else ""
        shown = _short(it.name, 60)
        if change == "lost":
            if s2 < 0:
                return "widens", "the exclusion of '%s'%s is dropped by sudo-rs" % (shown, where)
            return "narrows", "'%s'%s is dropped by sudo-rs: it is no longer granted" % (shown,
                                                                                          where)
        if change == "anyargs":
            cmd = _split_ws(it.name)[0]
            if s2 > 0:
                return "widens", ("%s%s is allowed with any arguments under sudo-rs (written: "
                                  "'%s')" % (cmd, where, shown))
            return "narrows", ("the exclusion of %s%s covers every argument under sudo-rs "
                               "(written: '%s')" % (cmd, where, shown))
        return "review", "sudo-rs keeps only '%s' of '%s'%s" % (_short(kept_name, 50), shown,
                                                               where)

    def cut_rule(self, st: Stmt) -> None:
        cut = st.cut
        orig = [c.item for g in st.groups for c in g.cmnds]
        kept = [c.item for g in cut.rs.groups for c in g.cmnds]
        head = ("sudo-rs stops reading this statement at line %d (%s) and ignores the rest."
                % (cut.line, cut.reason))
        for it, change, kept_name in _compare_cmds(orig, kept):
            effect, title = self._cut_effect(it, change, kept_name, 1, "")
            self.add(effect, st, title, [head] + ([RESULT[effect]] if effect in RESULT else []))

    def cut_alias_use(self, st: Stmt, name: str, s: int, path: Tuple[str, ...]) -> None:
        def_st = self.alias_cut_def[name]
        head = ("Cmnd_Alias %s (%s): sudo-rs stops reading it at line %d (%s) and ignores the "
                "rest." % (name, def_st.where, def_st.cut.line, def_st.cut.reason))
        for it, change, kept_name in self.alias_cut[name]:
            effect, title = self._cut_effect(it, change, kept_name, s, name)
            detail = [head]
            if len(path) > 1:
                detail.append("Reached through %s." % " -> ".join(path))
            if effect in RESULT:
                detail.append(RESULT[effect])
            self.add(effect, st, title, detail)

    def cut_defaults(self, st: Stmt) -> None:
        cut = st.cut
        kept = len(cut.rs.settings)
        lost = [s.name for s in st.settings[kept:]
                if not unknown_setting(s, self.v) and s.name not in IGNORED_SETTINGS]
        if not lost:
            return
        head = ("sudo-rs stops reading this line at line %d (%s) and ignores the rest."
                % (cut.line, cut.reason))
        security = [x for x in lost if x in SECURITY_SETTINGS]
        if security:
            self.add("review", st, "Defaults line read only in part; %s %s lost"
                     % (", ".join(security), "is" if len(security) == 1 else "are"), [head])
        else:
            self.add("note", st, "Defaults line read only in part; %s lost" % ", ".join(lost),
                     [head])

    def defaults_scope(self, st: Stmt) -> None:
        kind = SCOPE_KIND[st.scope]
        for what, name, s, path in self.walk(st.scope_items, kind):
            if what == "host":
                self.literal_hosts.add(name)
            change = self.delta(what, name, s)
            if change:
                title, detail = self.explain(kind, what, name, s, path)
                names = ", ".join(x.name for x in st.settings)
                detail.append("These settings now apply to %s: %s."
                              % ("more cases" if change > 0 else "fewer cases", names))
                self.add("review", st, title, detail)

    def skipped_statement(self, st: Stmt) -> None:
        if st.line.last > st.line.first and not st.fragment_of:
            self.add("note", st, "after the error sudo-rs resumes at the next physical line, so "
                     "the rest of this continued statement may be read as new statements; "
                     "check with sudo-rs's visudo -c", [])
        if st.kind == "rule":
            grants = sum(1 for g in st.groups for c in g.cmnds if not c.item.neg)
            denies = sum(1 for g in st.groups for c in g.cmnds if c.item.neg)
            if grants and denies:
                self.add("review", st, "rule skipped: both its grants and its exclusions are gone",
                         ["Anything it excluded is allowed again wherever another rule grants it."])
            elif denies:
                self.add("widens", st, "deny rule skipped: what it denied is allowed again "
                         "wherever another rule grants it", [RESULT["widens"]])
            else:
                self.add("narrows", st, "rule skipped: what it granted is no longer granted", [])
        elif st.kind == "defaults":
            lost = []
            for s in st.settings:
                p: List[str] = []
                check_setting(s, p, [], self.v)
                if not p and s.name not in IGNORED_SETTINGS:
                    lost.append(s.name)
            security = [x for x in lost if x in SECURITY_SETTINGS]
            if security:
                self.add("review", st, "Defaults line skipped; %s %s lost with it"
                         % (", ".join(security), "is" if len(security) == 1 else "are"), [
                             "sudo-rs drops the whole line, including the settings it supports."])
            elif lost:
                self.add("note", st, "Defaults line skipped; %s lost with it" % ", ".join(lost), [])
        elif st.kind == "include":
            self.add("review", st, "include skipped: rules in those files are not read", [])


def _where_key(where: str) -> Tuple[str, int]:
    path, _, num = where.rpartition(":")
    return (path, int(num)) if num.isdigit() else (where, 0)


# --------------------------------------------------------------------------- loading


def _unquote_path(p: str) -> str:
    p = p.strip()
    if len(p) >= 2 and p[0] == '"' and p[-1] == '"':
        return p[1:-1]
    return p.replace("\\ ", " ")


def load_lines(path: str, follow: bool = True, notes: Optional[List[str]] = None,
               depth: int = 0, seen: Optional[set] = None) -> List[Line]:
    notes = [] if notes is None else notes
    seen = set() if seen is None else seen
    seen.add(os.path.realpath(path))
    with open(path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    out: List[Line] = []
    for ln in logical_lines(path, text):
        out.append(ln)
        m = INCLUDE_RE.match(ln.text)
        if not (m and follow):
            continue
        target = _unquote_path(m.group(2))
        where = "%s:%d" % (path, ln.first)
        if "%h" in target:
            notes.append("%s: include path uses %%h; not followed" % where)
            continue
        if not os.path.isabs(target):
            target = os.path.join(os.path.dirname(path), target)
        if depth >= 128:
            notes.append("%s: include limit reached; not followed" % where)
            continue
        if m.group(1) == "includedir":
            try:
                names = sorted(os.listdir(target))
            except OSError as exc:
                notes.append("%s: cannot read %s (%s)" % (where, target, exc.strerror))
                continue
            files = [os.path.join(target, x) for x in names
                     if not x.endswith("~") and "." not in x]
        else:
            files = [target]
        for f in files:
            if os.path.realpath(f) in seen:
                continue
            if not os.path.isfile(f):
                notes.append("%s: cannot open %s" % (where, f))
                continue
            out.extend(load_lines(f, follow, notes, depth + 1, seen))
    return out


_VISUDO_RE = re.compile(r"(?P<path>[^\s:][^:]*):(?P<line>\d+):(?P<col>\d+):\s*(?P<msg>.+)$")
_NONFATAL_RE = re.compile(r"ignored|undefined alias|recursive alias|multiple occurrences|unused"
                          r"|warning", re.IGNORECASE)
_GARBAGE_RE = re.compile(r"garbage at end of line", re.IGNORECASE)
_KEPT_RE = re.compile(r"garbage at end of line|missing line terminator", re.IGNORECASE)
_UNKNOWN_SETTING_RE = re.compile(r"unknown setting", re.IGNORECASE)


def visudo_garbage(text: str) -> List[Tuple[str, int, int]]:
    """The 'garbage at end of line' errors in visudo -c output: (path, line, column)."""
    out = []
    for raw in text.splitlines():
        m = _VISUDO_RE.search(raw.strip())
        if m and _GARBAGE_RE.search(m.group("msg")):
            out.append((m.group("path").strip(), int(m.group("line")), int(m.group("col"))))
    return out


def apply_visudo_errors(stmts: List[Stmt], text: str, recover: bool = False) -> List[str]:
    """Replace the model's verdicts with the errors sudo-rs's visudo -c printed.

    With recover=True (sudo-rs 0.2.16 and later) an "unknown setting" message is a warning: the
    Defaults line is kept."""
    for st in stmts:
        st.problems = []
    unmatched = []
    for raw in text.splitlines():
        m = _VISUDO_RE.search(raw.strip())
        if not m:
            continue
        msg = m.group("msg").strip()
        if _KEPT_RE.search(msg) or _NONFATAL_RE.search(msg):
            continue
        if recover and _UNKNOWN_SETTING_RE.search(msg):
            continue
        path, num = m.group("path").strip(), int(m.group("line"))
        target = None
        for st in stmts:
            if _same_path(st.line.path, path) and st.line.first <= num <= st.line.last:
                if target is None or (st.line.last - st.line.first
                                      < target.line.last - target.line.first):
                    target = st
        if target is None:
            unmatched.append(raw.strip())
        elif msg not in target.problems:
            target.problems.append(msg)
    return unmatched


def analyze(lines: List[Line], files: int = 1, hostname: Optional[str] = None,
            visudo_text: Optional[str] = None, load_notes: Optional[List[str]] = None,
            sudo_rs: Optional[str] = None) -> Report:
    version = resolve_version(sudo_rs)
    v = VERSIONS[version]
    garbage = visudo_garbage(visudo_text) if visudo_text is not None else None
    stmts: List[Stmt] = []
    for ln in lines:
        stmts.extend(expand(ln, v, garbage))
    unmatched: List[str] = []
    if visudo_text is not None:
        unmatched = apply_visudo_errors(stmts, visudo_text, v["defaults_recover"])
    findings = _Analysis(stmts, hostname, v).run()
    return Report(stmts, findings, files, hostname, visudo_text is not None,
                  list(load_notes or []), unmatched, version)


def check_text(text: str, path: str = "sudoers", hostname: Optional[str] = None,
               visudo_text: Optional[str] = None, sudo_rs: Optional[str] = None) -> Report:
    return analyze(logical_lines(path, text), 1, hostname, visudo_text, None, sudo_rs)


def check_paths(paths: List[str], hostname: Optional[str] = None,
                visudo_text: Optional[str] = None, follow: bool = True,
                sudo_rs: Optional[str] = None) -> Report:
    notes: List[str] = []
    lines: List[Line] = []
    seen: set = set()
    for p in paths:
        lines.extend(load_lines(p, follow, notes, 0, seen))
    files = len({ln.path for ln in lines}) or len(paths)
    return analyze(lines, files, hostname, visudo_text, notes, sudo_rs)


# --------------------------------------------------------------------------- output


def render_text(report: Report) -> str:
    out = []
    label = VERSIONS[report.version]["label"]
    source = ("verdicts from visudo -c, consequences for %s" % label if report.visudo
              else "model of %s" % label)
    out.append("sudo-rs-check %s (%s)" % (__version__, source))
    count = ("%d file(s), %d statement(s), %d skipped by sudo-rs"
             % (report.files, len(report.statements), len(report.skipped)))
    if report.truncated:
        count += ", %d read only in part" % len(report.truncated)
    out.append(count)
    for note in report.load_notes:
        out.append("  " + note)
    out.append("")
    if report.skipped:
        out.append("Skipped by sudo-rs")
        for st in report.skipped:
            out.append("  %s  %s" % (st.where, _short(st.line.text)))
            for prob in st.problems:
                out.append("      " + prob)
        out.append("")
    if report.truncated:
        out.append("Read only in part by sudo-rs")
        for st in report.truncated:
            out.append("  %s  %s" % (st.where, _short(st.line.text)))
            out.append("      stops at line %d: %s" % (st.cut.line, st.cut.reason))
            out.append("      kept: %s" % _short(st.cut.kept))
        out.append("")
    if report.findings:
        out.append("What that changes")
        for f in report.findings:
            out.append("  %-8s %s  %s" % (f.effect.upper(), f.where, f.title))
            if f.statement:
                out.append("      " + f.statement)
            for d in f.detail:
                out.append("      " + d)
        out.append("")
    for line in report.unmatched:
        out.append("visudo error not matched to a statement: " + line)
    out.append("%d widen, %d narrow, %d to review, %d note(s)." % (
        report.count("widens"), report.count("narrows"), report.count("review"),
        report.count("note")))
    return "\n".join(out) + "\n"


def to_json(report: Report) -> dict:
    return {
        "tool": "sudo-rs-check", "version": __version__, "sudo_rs": report.version,
        "model": VERSIONS[report.version]["label"],
        "verdicts": "visudo" if report.visudo else "model",
        "hostname": report.hostname, "files": report.files,
        "statements": len(report.statements),
        "skipped": [{"where": st.where, "statement": st.line.text, "kind": st.kind,
                     "problems": st.problems} for st in report.skipped],
        "truncated": [{"where": st.where, "statement": st.line.text, "kept": st.cut.kept,
                       "reason": st.cut.reason, "line": st.cut.line}
                      for st in report.truncated],
        "findings": [{"effect": f.effect, "where": f.where, "title": f.title,
                      "statement": f.statement, "detail": f.detail} for f in report.findings],
        "load_notes": report.load_notes, "unmatched_visudo_errors": report.unmatched,
        "summary": {e: report.count(e) for e in EFFECT_ORDER},
        "exit_code": report.exit_code,
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="sudo-rs-check",
        description="Find sudoers lines that sudo-rs skips or reads only in part, and the rules "
                    "whose meaning changes.")
    ap.add_argument("paths", nargs="+", help="sudoers file(s), e.g. /etc/sudoers")
    ap.add_argument("--sudo-rs", metavar="VERSION", default=DEFAULT_VERSION,
                    choices=list(VERSIONS) + list(VERSION_NAMES),
                    help="sudo-rs version to model: 0.2.13 (Ubuntu 26.04, default), "
                         "0.2.14 (Ubuntu 26.10), 0.2.15, 0.2.16; or 26.04 / 26.10 / latest")
    ap.add_argument("--hostname", help="this machine's gethostname() value, to check host matching")
    ap.add_argument("--visudo-errors", metavar="FILE",
                    help="output of sudo-rs's `visudo -c` (use the real parser's verdicts)")
    ap.add_argument("--no-includes", action="store_true", help="do not follow @include lines")
    ap.add_argument("--json", action="store_true", help="print JSON")
    ap.add_argument("--version", action="version", version="%(prog)s " + __version__)
    args = ap.parse_args(argv)
    visudo_text = None
    if args.visudo_errors:
        with open(args.visudo_errors, encoding="utf-8", errors="replace") as fh:
            visudo_text = fh.read()
    try:
        report = check_paths(args.paths, args.hostname, visudo_text, not args.no_includes,
                             args.sudo_rs)
    except OSError as exc:
        print("sudo-rs-check: %s" % exc, file=sys.stderr)
        return 3
    if args.json:
        print(json.dumps(to_json(report), indent=2))
    else:
        sys.stdout.write(render_text(report))
    return report.exit_code


if __name__ == "__main__":
    sys.exit(main())
