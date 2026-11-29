# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Munim, Inc. (MV2, mv2@munimtech.com)
"""Tests for sudo-rs-check. Standard library only: python -m unittest -v"""
import io
import json
import os
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import sudo_rs_check as m  # noqa: E402


def effects(report):
    return [(f.effect, f.where) for f in report.findings if f.effect != "note"]


def check(text, **kw):
    return m.check_text(text, path="s", **kw)


class ParseTests(unittest.TestCase):
    def test_continuation_and_comments(self):
        lines = m.logical_lines("s", "# c\nalice ALL = /bin/ls, \\\n    /bin/cat  # tail\n#1000 ALL=ALL\n")
        self.assertEqual([(ln.first, ln.last) for ln in lines], [(2, 3), (4, 4)])
        self.assertEqual(" ".join(lines[0].text.split()), "alice ALL = /bin/ls, /bin/cat")
        self.assertEqual(lines[1].text, "#1000 ALL=ALL")

    def test_rule_with_runas_tags_and_groups(self):
        st = m.parse_statement(m.Line("s", 1, 1,
                                      "alice, bob ALL, !web1 = (root : wheel) NOPASSWD:SETENV: /bin/ls, "
                                      "!/bin/su : db1 = (ALL) ALL"))
        self.assertEqual(st.kind, "rule")
        self.assertEqual([u.name for u in st.users], ["alice", "bob"])
        self.assertEqual(len(st.groups), 2)
        g0 = st.groups[0]
        self.assertEqual([(h.name, h.neg) for h in g0.hosts], [("ALL", False), ("web1", True)])
        self.assertEqual([c.item.name for c in g0.cmnds], ["/bin/ls", "/bin/su"])
        self.assertTrue(g0.cmnds[1].item.neg)
        self.assertEqual([r.name for r in g0.cmnds[1].runas_users], ["root"])
        self.assertEqual([r.name for r in g0.cmnds[1].runas_groups], ["wheel"])
        self.assertEqual(g0.cmnds[0].written, ["NOPASSWD", "SETENV"])
        self.assertEqual([h.name for h in st.groups[1].hosts], ["db1"])

    def test_defaults_scope(self):
        st = m.parse_statement(m.Line("s", 1, 1, "Defaults:alice, bob !lecture, env_keep += \"A B\""))
        self.assertEqual((st.kind, st.scope), ("defaults", ":"))
        self.assertEqual([i.name for i in st.scope_items], ["alice", "bob"])
        self.assertEqual([(s.name, s.neg, s.op) for s in st.settings],
                         [("lecture", True, ""), ("env_keep", False, "+=")])


class ModelTests(unittest.TestCase):
    def skipped(self, text):
        return [st.where for st in check(text).skipped]

    def test_hosts(self):
        self.assertIsNone(m.check_host("web1.example.com"))
        self.assertIn("IPv4", m.check_host("192.0.2.10"))
        self.assertIn("networks", m.check_host("10.0.0.0/8"))
        self.assertIn("IPv6", m.check_host("2001:db8::1"))
        self.assertIn("wildcards", m.check_host("db-*"))
        self.assertIn("netgroups", m.check_host("+prodhosts"))
        self.assertIsNone(m.check_host("1.2.3.4.5"))

    def test_users(self):
        for ok in ("alice", "%sudo", "%#1000", "#0", "%:Domain Users", "ALL", "ADMINS", "svc$"):
            self.assertIsNone(m.check_user(ok), ok)
        self.assertIn("netgroups", m.check_user("+contractors"))
        self.assertIn("embedded $", m.check_user("a$b"))

    def test_commands(self):
        for ok in ("/usr/bin/ls", "/usr/bin/systemctl *", '/usr/bin/id ""', "sudoedit /etc/motd",
                   "list", "/usr/bin/", "ALL", "SHELLS", "/usr/bin/sys*"):
            self.assertIsNone(m.check_cmnd(ok), ok)
        self.assertIn("glob", m.check_cmnd("/usr/bin/systemctl restart nginx*"))
        self.assertIn("glob", m.check_cmnd("/usr/bin/passwd [A-Za-z]*"))
        self.assertIn("digests", m.check_cmnd("sha256:abcd /usr/bin/ls"))
        self.assertIn("regular", m.check_cmnd("^/usr/bin/.*$"))
        self.assertIn("fully qualified", m.check_cmnd("ls"))

    def test_tags_and_options(self):
        self.assertEqual(self.skipped("alice ALL = INTERCEPT: /bin/sh\n"), ["s:1"])
        self.assertEqual(self.skipped("alice ALL = CHROOT=/srv /bin/sh\n"), ["s:1"])
        self.assertEqual(self.skipped("alice ALL = CWD=/tmp NOEXEC: /usr/bin/less\n"), [])
        rep = check("alice ALL = LOG_INPUT: /bin/sh\n")
        self.assertEqual(rep.skipped, [])
        self.assertIn("tag LOG_INPUT is ignored by sudo-rs", [f.title for f in rep.findings])

    def test_defaults(self):
        self.assertEqual(self.skipped("Defaults requiretty\n"), ["s:1"])
        self.assertEqual(self.skipped("Defaults timestamp_type=global\n"), ["s:1"])
        self.assertEqual(self.skipped("Defaults !passwd_tries\n"), ["s:1"])
        self.assertEqual(self.skipped("Defaults env_reset, !lecture, timestamp_timeout=5, "
                                      "env_keep += \"LANG\", secure_path=\"/usr/bin:/bin\"\n"), [])

    def test_list_limit(self):
        users = ", ".join("u%d" % i for i in range(130))
        rep = check("User_Alias BIG = %s\nALL, !BIG ALL = ALL\n" % users)
        self.assertEqual([st.where for st in rep.skipped], ["s:1"])
        self.assertIn("too many items", rep.skipped[0].problems[0])
        self.assertEqual(effects(rep), [("widens", "s:2")])


class ConsequenceTests(unittest.TestCase):
    def test_host_alias_exclusion_widens(self):
        for bad in ("10.99.0.0/16", "192.0.2.10", "2001:db8::/32", "db-*", "+prodhosts"):
            rep = check("Host_Alias PROD = db1, %s\nalice ALL, !PROD = (root) ALL\n" % bad)
            self.assertEqual(effects(rep), [("widens", "s:2")], bad)

    def test_positive_alias_narrows(self):
        rep = check("Host_Alias PROD = db1, 10.0.0.0/8\nalice PROD = (root) ALL\n")
        self.assertEqual(effects(rep), [("narrows", "s:2")])

    def test_user_alias_netgroup_widens(self):
        rep = check("User_Alias BLOCKED = alice, +contractors\nALL, !BLOCKED ALL = /usr/bin/id\n")
        self.assertEqual(effects(rep), [("widens", "s:2")])

    def test_deny_rule_with_positive_user_alias(self):
        # The deny no longer applies to BLOCKED's members: widens.
        rep = check("User_Alias BLOCKED = +contractors\nBLOCKED ALL = !/usr/bin/su\n")
        self.assertEqual(effects(rep), [("widens", "s:2")])

    def test_cmnd_alias(self):
        rep = check("Cmnd_Alias DANGER = /usr/bin/systemctl stop fw*\n"
                    "ops ALL = /usr/bin/systemctl *, !DANGER\n"
                    "dev ALL = DANGER\n")
        self.assertEqual(effects(rep), [("widens", "s:2"), ("narrows", "s:3")])

    def test_nested_alias(self):
        rep = check("Host_Alias NET = 10.0.0.0/8\nHost_Alias PROD = db1, NET\n"
                    "alice ALL, !PROD = ALL\n")
        self.assertEqual(effects(rep), [("widens", "s:3")])
        self.assertIn("Reached through PROD -> NET.", rep.findings[0].detail)

    def test_runas_exclusion(self):
        rep = check("Runas_Alias SVC = +services\nalice ALL = (ALL, !SVC) /usr/bin/id\n")
        self.assertEqual(effects(rep), [("widens", "s:2")])

    def test_skipped_rules(self):
        rep = check("alice ALL = ALL\nalice ALL = !/usr/bin/vi *x*\nbob ALL = /usr/bin/kill -[0-9]*\n")
        self.assertEqual(effects(rep), [("widens", "s:2"), ("narrows", "s:3")])

    def test_phantom_uppercase_host(self):
        rep = check("alice ALL, !DB01 = ALL\n")
        self.assertEqual(rep.skipped, [])
        self.assertEqual(effects(rep), [("widens", "s:1")])

    def test_hostname_short_name(self):
        text = "alice ALL, !web1 = ALL\nbob web1 = ALL\n"
        self.assertEqual(effects(check(text)), [])
        rep = check(text, hostname="web1.example.com")
        self.assertEqual(effects(rep), [("widens", "s:1"), ("narrows", "s:2")])
        self.assertEqual(effects(check(text, hostname="web1")), [])

    def test_hostname_case(self):
        rep = check("alice Web1 = ALL\n")
        self.assertEqual(effects(rep), [("review", "s:1")])
        self.assertEqual(effects(check("alice Web1 = ALL\n", hostname="web1")),
                         [("narrows", "s:1")])

    def test_defaults_collateral(self):
        rep = check("Defaults:%contractors timestamp_timeout=0, logfile=/var/log/c.log\n")
        self.assertEqual(effects(rep), [("review", "s:1")])
        self.assertIn("timestamp_timeout", rep.findings[0].title)

    def test_ubuntu_default_is_clean(self):
        with open(os.path.join(HERE, "examples", "ubuntu-default.sudoers"), encoding="utf-8") as fh:
            rep = m.check_text(fh.read(), path="sudoers")
        self.assertEqual(rep.skipped, [])
        self.assertEqual(effects(rep), [])
        self.assertEqual(rep.exit_code, 0)
        self.assertEqual(len(rep.statements), 7)

    def test_visudo_errors_replace_model(self):
        text = "Host_Alias PROD = db1, db2\nalice ALL, !PROD = ALL\n"
        self.assertEqual(effects(check(text)), [])
        errors = "visudo: s:1:24: some future parse error\ns:2:1: warning: this tag is ignored\n"
        rep = check(text, visudo_text=errors)
        self.assertEqual([st.where for st in rep.skipped], ["s:1"])
        self.assertEqual(effects(rep), [("widens", "s:2")])
        self.assertEqual(rep.skipped[0].problems, ["some future parse error"])


class ExampleTests(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(HERE, "examples", "upgrade-trap.sudoers"), encoding="utf-8") as fh:
            self.report = m.check_text(fh.read(), path="examples/upgrade-trap.sudoers")
        self.output = m.render_text(self.report)

    def test_example_verdicts(self):
        self.assertEqual(self.report.exit_code, 2)
        self.assertEqual([st.line.first for st in self.report.skipped], [2, 3, 4, 6, 11])
        self.assertEqual(effects(self.report), [
            ("widens", "examples/upgrade-trap.sudoers:8"),
            ("widens", "examples/upgrade-trap.sudoers:9"),
            ("widens", "examples/upgrade-trap.sudoers:10"),
            ("widens", "examples/upgrade-trap.sudoers:11"),
            ("review", "examples/upgrade-trap.sudoers:6")])

    def test_readme_example_is_real_output(self):
        with open(os.path.join(HERE, "README.md"), encoding="utf-8") as fh:
            readme = fh.read()
        block = re.search(r"<!-- example-output -->\s*```text\n(.*?)```", readme, re.S)
        self.assertIsNotNone(block, "README example block missing")
        produced = set(line.rstrip() for line in self.output.splitlines())
        for line in block.group(1).splitlines():
            if line.strip() and line.strip() != "...":
                self.assertIn(line.rstrip(), produced)

    def test_cli_and_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "sudoers")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("Host_Alias PROD = 10.0.0.0/8\nalice ALL, !PROD = ALL\n")
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = m.main([path, "--json"])
            self.assertEqual(code, 2)
            data = json.loads(buf.getvalue())
            self.assertEqual(data["summary"]["widens"], 1)
            self.assertEqual(len(data["skipped"]), 1)

    def test_includes(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.mkdir(os.path.join(tmp, "sudoers.d"))
            with open(os.path.join(tmp, "sudoers"), "w", encoding="utf-8") as fh:
                fh.write("@includedir sudoers.d\nalice ALL, !PROD = ALL\n")
            with open(os.path.join(tmp, "sudoers.d", "10-prod"), "w", encoding="utf-8") as fh:
                fh.write("Host_Alias PROD = 10.0.0.0/8\n")
            with open(os.path.join(tmp, "sudoers.d", "skip.me"), "w", encoding="utf-8") as fh:
                fh.write("this is not read\n")
            rep = m.check_paths([os.path.join(tmp, "sudoers")])
            self.assertEqual(len(rep.statements), 3)
            self.assertEqual([f.effect for f in rep.findings if f.effect != "note"], ["widens"])


if __name__ == "__main__":
    unittest.main()
