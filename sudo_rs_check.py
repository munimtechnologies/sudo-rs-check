#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Munim, Inc. (MV2, mv2@munimtech.com)
"""sudo-rs-check: find the sudoers lines Ubuntu's sudo-rs skips, and what that does to the rest.

Ubuntu 26.04 LTS made sudo-rs its default sudo. When sudo-rs meets a sudoers statement it cannot
parse, it reports the error, drops the whole statement and carries on with the rest of the file.
That is usually harmless, but not always: if the dropped statement defined an alias that another
rule uses as an exclusion (``%devops ALL, !PROD = ALL``), or was itself a deny rule, the rules that
remain can allow more under sudo-rs than they did under the original sudo. visudo reports the
parse error; this tool reports the consequence.

The sudo-rs behaviour modelled here was read from the sudo-rs 0.2.15 source (see MODEL). It is a
model and can be wrong. Confirm with sudo-rs's own ``visudo -c`` and pass its output with
``--visudo-errors`` to use the real parser's verdicts instead of the model's.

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

__version__ = "0.1.0"
MODEL = "sudo-rs 0.2.15"
MODEL_SOURCES = ("src/sudoers/tokens.rs, ast.rs, basic_parser.rs, char_stream.rs, mod.rs; "
                 "src/defaults/mod.rs; src/system/mod.rs (read 2026-11-29)")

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
RESERVED = {"ALL", "CHROOT", "CWD", "NOTAFTER", "NOTBEFORE", "ROLE", "TIMEOUT", "TYPE"}
LIST_LIMIT = 127
TOKEN_LIMIT = 255
COMMAND_LIMIT = 1024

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

# Defaults settings (src/defaults/mod.rs). Anything else is "unknown setting", a hard error.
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


# --------------------------------------------------------------------------- data


@dataclass
class Line:
    path: str
    first: int
    last: int
    text: str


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

    @property
    def skipped(self) -> List[Stmt]:
        return [st for st in self.statements if st.skipped]

    def count(self, effect: str) -> int:
        return sum(1 for f in self.findings if f.effect == effect)

    @property
    def exit_code(self) -> int:
        if self.count("widens"):
            return 2
        if self.skipped or self.count("narrows") or self.count("review"):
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


def logical_lines(path: str, text: str) -> List[Line]:
    """Join backslash continuations, drop comments and blank lines."""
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
        while _continues(buf) and i + 1 < len(phys):
            i += 1
            buf = buf[:-1] + " " + phys[i]
        if _continues(buf):
            buf = buf[:-1]
        stripped = buf.strip()
        body = stripped if INCLUDE_RE.match(stripped) else _strip_comment(buf).strip()
        if body:
            out.append(Line(path, start + 1, i + 1, body))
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


def _has_glob(arg: str) -> bool:
    i = 0
    while i < len(arg):
        if arg[i] == "\\":
            i += 2
            continue
        if arg[i] in "*?[":
            return True
        i += 1
    return False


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
    rest = text[len("Defaults"):]
    if rest[:1] in SCOPE_KIND:
        st.scope = rest[:1]
        scope_text, rest = take_list(rest[1:])
        st.scope_items = parse_items(scope_text)
    for raw in split_top(rest, ","):
        s = raw.strip()
        if not s:
            continue
        bangs = 0
        while s.startswith("!"):
            bangs += 1
            s = s[1:].lstrip()
        m = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\s*(\+=|-=|=)?\s*(.*)$", s, re.S)
        if not m:
            raise ValueError("cannot read setting %r" % raw.strip())
        st.settings.append(Setting(raw.strip(), bangs % 2 == 1, m.group(1), m.group(2) or "",
                                   m.group(3).strip()))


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


def check_cmnd(name: str) -> Optional[str]:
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
    for arg in args:
        if _has_glob(arg):
            return ("argument '%s': glob patterns are not allowed in command arguments "
                    "(sudo-rs allows only a final lone *)" % arg)
    return None


_CHECKERS = {"host": check_host, "user": check_user, "runas": check_user, "cmnd": check_cmnd}


def _check_list(items: List[Item], kind: str, problems: List[str]) -> None:
    if len(items) > LIST_LIMIT:
        problems.append("too many items in list (%d; sudo-rs allows %d)" % (len(items), LIST_LIMIT))
    for item in items:
        msg = _CHECKERS[kind](item.name)
        if msg:
            problems.append(msg)


def check_setting(s: Setting, problems: List[str], notes: List[str]) -> None:
    name = s.name
    if name not in KNOWN_SETTINGS:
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


def check_statement(st: Stmt) -> None:
    """Fill st.problems (sudo-rs drops the statement) and st.notes (accepted, ignored)."""
    p: List[str] = []
    n: List[str] = []
    if st.kind == "alias":
        for kind, name, items in st.aliases:
            if name in RESERVED:
                p.append("reserved word %s used as an alias name" % name)
            _check_list(items, kind, p)
    elif st.kind == "defaults":
        if st.scope:
            _check_list(st.scope_items, SCOPE_KIND[st.scope], p)
        for s in st.settings:
            check_setting(s, p, n)
    elif st.kind == "rule":
        _check_list(st.users, "user", p)
        for g in st.groups:
            _check_list(g.hosts, "host", p)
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
                    _check_list(c.runas_users, "runas", p)
                if c.runas_groups is not None:
                    _check_list(c.runas_groups, "runas", p)
                msg = check_cmnd(c.item.name)
                if msg:
                    p.append(msg)
    elif st.kind == "include":
        m = INCLUDE_RE.match(st.line.text)
        if m and m.group(1) == "includedir" and "%h" in m.group(2):
            p.append("sudo-rs rejects %h in @includedir paths")
    st.problems = _dedupe(p)
    st.notes = _dedupe(n)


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
    def __init__(self, stmts: List[Stmt], hostname: Optional[str]):
        self.stmts = stmts
        self.hostname = hostname
        self.classic: Dict[Tuple[str, str], Tuple[Stmt, List[Item]]] = {}
        self.rs: Dict[Tuple[str, str], Tuple[Stmt, List[Item]]] = {}
        for st in stmts:
            if st.kind != "alias":
                continue
            for kind, name, items in st.aliases:
                self.classic.setdefault((kind, name), (st, items))
                if not st.skipped:
                    self.rs.setdefault((kind, name), (st, items))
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
                    for found in self.walk(self.rs[key][1], kind, s, path + (name,)):
                        yield found
                elif key in self.classic:
                    yield ("lost", name, s, path + (name,))
                elif kind != "cmnd":
                    yield ("phantom", name, s, path + (name,))
            elif kind == "host":
                yield ("host", name, s, path)

    def delta(self, what: str, name: str, s: int) -> int:
        """+1 if sudo-rs puts more into the list than classic sudo, -1 if less, 0 if same."""
        if what in ("lost", "phantom"):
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
            elif st.kind == "defaults" and st.scope:
                self.defaults_scope(st)
            if st.kind == "alias" and not st.skipped:
                for kind, _name, items in st.aliases:
                    if kind == "host":
                        for _w, nm, _s, _p in self.walk(items, kind):
                            if _w == "host":
                                self.literal_hosts.add(nm)
            for note in st.notes:
                self.add("note", st, note, [])
            if st.kind == "unparsed":
                self.add("note", st, "sudo-rs-check could not read this line (%s); check it by "
                         "hand" % st.error, [])
        if self.literal_hosts and not self.hostname:
            self.findings.append(Finding(
                "note", "-", "%d literal host name(s) in use; pass --hostname to check how this "
                "machine's name matches them" % len(self.literal_hosts), "", []))
        self.findings.sort(key=lambda f: (EFFECT_ORDER[f.effect], _where_key(f.where)))
        return self.findings

    def rule(self, st: Stmt) -> None:
        for g in st.groups:
            for c in g.cmnds:
                polarity = -1 if c.item.neg else 1
                lists = [("user", st.users), ("host", g.hosts)]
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
                    change = self.delta(what, name, s)
                    if change:
                        effect = "widens" if change > 0 else "narrows"
                        title, detail = self.explain("cmnd", what, name, s, path)
                        self.add(effect, st, title, detail + [RESULT[effect]])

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
                check_setting(s, p, [])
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


def apply_visudo_errors(stmts: List[Stmt], text: str) -> List[str]:
    """Replace the model's verdicts with the errors sudo-rs's visudo -c printed."""
    for st in stmts:
        st.problems = []
    unmatched = []
    for raw in text.splitlines():
        m = _VISUDO_RE.search(raw.strip())
        if not m:
            continue
        msg = m.group("msg").strip()
        if _NONFATAL_RE.search(msg):
            continue
        path, num = m.group("path").strip(), int(m.group("line"))
        target = None
        for st in stmts:
            same = (os.path.normpath(st.line.path) == os.path.normpath(path)
                    or os.path.basename(st.line.path) == os.path.basename(path))
            if same and st.line.first <= num <= st.line.last:
                target = st
                break
        if target is None:
            unmatched.append(raw.strip())
        elif msg not in target.problems:
            target.problems.append(msg)
    return unmatched


def analyze(lines: List[Line], files: int = 1, hostname: Optional[str] = None,
            visudo_text: Optional[str] = None, load_notes: Optional[List[str]] = None) -> Report:
    stmts = [parse_statement(ln) for ln in lines]
    for st in stmts:
        check_statement(st)
    unmatched: List[str] = []
    if visudo_text is not None:
        unmatched = apply_visudo_errors(stmts, visudo_text)
    findings = _Analysis(stmts, hostname).run()
    return Report(stmts, findings, files, hostname, visudo_text is not None,
                  list(load_notes or []), unmatched)


def check_text(text: str, path: str = "sudoers", hostname: Optional[str] = None,
               visudo_text: Optional[str] = None) -> Report:
    return analyze(logical_lines(path, text), 1, hostname, visudo_text)


def check_paths(paths: List[str], hostname: Optional[str] = None,
                visudo_text: Optional[str] = None, follow: bool = True) -> Report:
    notes: List[str] = []
    lines: List[Line] = []
    seen: set = set()
    for p in paths:
        lines.extend(load_lines(p, follow, notes, 0, seen))
    files = len({ln.path for ln in lines}) or len(paths)
    return analyze(lines, files, hostname, visudo_text, notes)


# --------------------------------------------------------------------------- output


def render_text(report: Report) -> str:
    out = []
    source = "verdicts from visudo -c" if report.visudo else "model of %s" % MODEL
    out.append("sudo-rs-check %s (%s)" % (__version__, source))
    out.append("%d file(s), %d statement(s), %d skipped by sudo-rs"
               % (report.files, len(report.statements), len(report.skipped)))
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
        "tool": "sudo-rs-check", "version": __version__, "model": MODEL,
        "verdicts": "visudo" if report.visudo else "model",
        "hostname": report.hostname, "files": report.files,
        "statements": len(report.statements),
        "skipped": [{"where": st.where, "statement": st.line.text, "kind": st.kind,
                     "problems": st.problems} for st in report.skipped],
        "findings": [{"effect": f.effect, "where": f.where, "title": f.title,
                      "statement": f.statement, "detail": f.detail} for f in report.findings],
        "load_notes": report.load_notes, "unmatched_visudo_errors": report.unmatched,
        "summary": {e: report.count(e) for e in EFFECT_ORDER},
        "exit_code": report.exit_code,
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="sudo-rs-check",
        description="Find sudoers lines that sudo-rs skips and the rules whose meaning changes.")
    ap.add_argument("paths", nargs="+", help="sudoers file(s), e.g. /etc/sudoers")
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
        report = check_paths(args.paths, args.hostname, visudo_text, not args.no_includes)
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
