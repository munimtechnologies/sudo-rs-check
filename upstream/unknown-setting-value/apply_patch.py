#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Munim, Inc. (MV2, mv2@munimtech.com). Made with AI agents.
"""Apply MV2's proposed sudo-rs change to a sudo-rs v0.2.16 checkout.

    python3 apply_patch.py fix SRC    # SettingsModifier::parse in src/sudoers/ast.rs
    python3 apply_patch.py test SRC   # add the regression test to src/sudoers/test/mod.rs

The change: since sudo-rs 0.2.16 (#1711, PR #1740) an unknown Defaults setting is a warning, but
the parser returns right after the setting's NAME. A value written after it (logfile=...,
foo+="A B") is left unread, the Defaults list ends there, and the rest of the line is reported
as "garbage at end of line" and dropped, so `Defaults use_pty, logfile="/x", noexec` loses
noexec. The fix reads past the value too, with the same text rule sudo-rs uses for text
settings, so the settings after it still apply.

Amendment 1 (2026-12-21): the fix is byte-for-byte the one tested in run v1. Only the unit
test changed: `Hostname::fake` -> `system::Hostname::fake` (the v1 test did not compile because
`Hostname` in that module is `tokens::Hostname`; the existing tests use `system::Hostname`).

Each step checks that the code it changes is exactly where it expects and stops otherwise.
"""
import pathlib
import re
import sys

FIX_RE = re.compile(
    r"(?P<ind>[ \t]*)let Some\(cfg\) = defaults::set\(&name\) else \{[ \t]*\r?\n"
    r"[ \t]*return unknown\(id_pos, stream, name\);[ \t]*\r?\n"
    r"[ \t]*\};")

TEST = r'''
// Follow-up to #1711: an unknown setting written with a value must not end the Defaults line.
// Proposed by MV2 (Munim, Inc.); made with AI agents.
#[test]
fn unknown_setting_with_value_keeps_rest_of_line() {
    for line in [
        "Defaults !env_editor, unsupported=/var/log/x, secure_path=/etc",
        "Defaults !env_editor, unsupported=\"/var/log/sudo.log\", secure_path=/etc",
        "Defaults !env_editor, unsupported = 5, secure_path=/etc",
        "Defaults !env_editor, unsupported+=FOO, secure_path=/etc",
        "Defaults !env_editor, unsupported -= \"FOO BAR\", secure_path=/etc",
    ] {
        let (mut sudoers, errs) = analyze(Path::new("/etc/fakesudoers"), sudoer![line]);
        assert_eq!(errs.len(), 1, "{line}");
        sudoers.specify_host_user_runas(
            &system::Hostname::fake("host"),
            &Named("user"),
            Some(&Named("root")),
        );
        assert!(!sudoers.settings.env_editor(), "{line}");
        assert_eq!(sudoers.settings.secure_path(), Some("/etc"), "{line}");
    }
}
'''


def fixed_block(ind: str) -> str:
    i2 = ind + "    "
    i3 = i2 + "    "
    return "\n".join([
        ind + "let Some(cfg) = defaults::set(&name) else {",
        i2 + "// Also read past the value of an unknown setting, so that the settings after",
        i2 + "// it on the same line still apply (follow-up to #1711).",
        i2 + "let has_value = if is_syntax('+', stream)? || is_syntax('-', stream)? {",
        i3 + "expect_syntax('=', stream)?;",
        i3 + "true",
        i2 + "} else {",
        i3 + "is_syntax('=', stream)?",
        i2 + "};",
        i2 + "if has_value {",
        i3 + "let _ = text_item(stream)?;",
        i2 + "}",
        i2 + "return unknown(id_pos, stream, name);",
        ind + "};",
    ])


def apply_fix(src: pathlib.Path) -> None:
    path = src / "src" / "sudoers" / "ast.rs"
    text = path.read_text(encoding="utf-8")
    found = list(FIX_RE.finditer(text))
    if len(found) != 1:
        sys.exit("fix: expected exactly 1 match in %s, found %d" % (path, len(found)))
    if "let text_item = |stream: &mut CharStream|" not in text:
        sys.exit("fix: the text_item closure is not where expected")
    m = found[0]
    path.write_text(text[:m.start()] + fixed_block(m.group("ind")) + text[m.end():],
                    encoding="utf-8")
    print("fix: applied to %s" % path)


def apply_test(src: pathlib.Path) -> None:
    path = src / "src" / "sudoers" / "test" / "mod.rs"
    text = path.read_text(encoding="utf-8")
    if "fn unknown_setting_with_value_keeps_rest_of_line" in text:
        sys.exit("test: already present")
    for needed in ("sudoer![", "fn default_multi_test", "&system::Hostname::fake(",
                   "env_editor"):
        if needed not in text:
            sys.exit("test: %r not found in %s" % (needed, path))
    path.write_text(text.rstrip("\n") + "\n" + TEST, encoding="utf-8")
    print("test: appended to %s" % path)


def main(argv):
    if len(argv) != 3 or argv[1] not in ("fix", "test"):
        sys.exit("usage: apply_patch.py fix|test SRC")
    src = pathlib.Path(argv[2])
    if argv[1] == "fix":
        apply_fix(src)
    else:
        apply_test(src)


if __name__ == "__main__":
    main(sys.argv)
