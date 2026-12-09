#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Munim, Inc. (MV2, mv2@munimtech.com)
"""Check sudo-rs-check's model against each sudo-rs release's own parser.

For every case in validate/cases (plus one generated case) and every sudo-rs release found under
--sudo-rs-root, run that release's `visudo -c -f CASE` (no root needed, nothing is installed),
then compare two verdicts from sudo-rs-check:

  model: check_text(case, sudo_rs=VERSION)                     (the built-in model)
  real:  check_text(case, sudo_rs=VERSION, visudo_text=OUTPUT)  (visudo's own errors)

A verdict is the set of skipped statements and the set of statements read only in part, with the
line where sudo-rs stops. The predictions are in PREREG.md, written before any run.
Standard library only.
"""
import argparse
import hashlib
import json
import os
import stat
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import sudo_rs_check as m  # noqa: E402

RELEASES = ["0.2.13", "0.2.14", "0.2.15", "0.2.16"]


def find_visudo(root):
    for dirpath, _dirs, files in os.walk(root):
        if "visudo" in files:
            path = os.path.join(dirpath, "visudo")
            mode = os.stat(path).st_mode
            if not mode & stat.S_IXUSR:
                os.chmod(path, mode | stat.S_IXUSR)
            return path
    return None


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 16), b""):
            h.update(block)
    return h.hexdigest()


def verdict(rep):
    return {"skipped": sorted(st.where for st in rep.skipped),
            "truncated": sorted("%s@%d" % (st.where, st.cut.line) for st in rep.truncated)}


def generated_cases(folder):
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, "c12-alias-limit.sudoers")
    users = ", ".join("u%d" % i for i in range(130))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("User_Alias BIG = %s\nALL, !BIG ALL = (root) /usr/bin/id\n" % users)
    return [path]


def run_visudo(visudo, path):
    return run([visudo, "-c", "-f", path])


def run(cmd):
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=30)
        return proc.returncode, proc.stdout.decode("utf-8", "replace")
    except Exception as exc:  # noqa: BLE001 - record any failure to run
        return None, "RUN-ERROR: %s" % exc


def short(where):
    return [w.rsplit("/", 1)[-1] for w in where]


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--sudo-rs-root", default="/opt/sudo-rs")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    os.makedirs(args.out, exist_ok=True)
    case_dir = os.path.join(HERE, "cases")
    cases = sorted(os.path.join(case_dir, f) for f in os.listdir(case_dir)
                   if f.endswith(".sudoers"))
    cases += generated_cases(os.path.join(args.out, "generated"))
    cases.sort(key=os.path.basename)

    rows, releases = [], {}
    for version in RELEASES:
        visudo = find_visudo(os.path.join(args.sudo_rs_root, version))
        if not visudo:
            releases[version] = {"available": False}
            continue
        code, out = run([visudo, "--version"])
        releases[version] = {"available": True, "visudo": visudo, "sha256": sha256(visudo),
                             "version_output": out.strip()[:200]}
        for path in cases:
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            code, out = run_visudo(visudo, path)
            ran = code is not None and not out.startswith("RUN-ERROR")
            model = verdict(m.check_text(text, path=path, sudo_rs=version))
            real_rep = m.check_text(text, path=path, sudo_rs=version, visudo_text=out)
            real = verdict(real_rep)
            rows.append({
                "release": version, "case": os.path.basename(path), "ran": ran,
                "visudo_exit": code, "visudo_output": out[-3000:],
                "unmatched_errors": real_rep.unmatched,
                "model": {k: short(v) for k, v in model.items()},
                "real": {k: short(v) for k, v in real.items()},
                "agree": ran and model == real,
            })
            print("%-7s %-40s exit=%s agree=%s" % (version, os.path.basename(path), code,
                                                  rows[-1]["agree"]))

    summary = {}
    for version in RELEASES:
        mine = [r for r in rows if r["release"] == version]
        summary[version] = {"cases": len(mine), "ran": sum(r["ran"] for r in mine),
                            "agree": sum(r["agree"] for r in mine),
                            "disagree": [r["case"] for r in mine if r["ran"] and not r["agree"]]}

    def row(version, case):
        for r in rows:
            if r["release"] == version and r["case"] == case:
                return r
        return None

    def p1(version):
        s = summary[version]
        if not s["ran"]:
            return "not run"
        return "pass" if s["ran"] == s["cases"] and s["agree"] >= s["cases"] - 2 else "fail"

    def real_is(version, case, skipped, truncated):
        r = row(version, case)
        if not r or not r["ran"]:
            return "not run"
        ok = (bool(r["real"]["skipped"]) == skipped and bool(r["real"]["truncated"]) == truncated)
        return "pass" if ok else "fail"

    grades = {
        "P1_agreement": {v: p1(v) for v in RELEASES},
        "P2_0216_value_after_unknown_cuts_line": real_is(
            "0.2.16", "c09-defaults-unknown-value.sudoers", False, True),
        "P3_unknown_setting_drops_line_013_not_016": {
            "0.2.13": real_is("0.2.13", "c08-defaults-unknown.sudoers", True, False),
            "0.2.16": real_is("0.2.16", "c08-defaults-unknown.sudoers", False, False)},
        "P4_bracket_argument": {
            "0.2.15": real_is("0.2.15", "c05-bracket-arg.sudoers", False, False),
            "0.2.16": real_is("0.2.16", "c05-bracket-arg.sudoers", True, False)},
    }
    result = {"tool_version": m.__version__, "releases": releases, "summary": summary,
              "grades": grades, "rows": rows}
    with open(os.path.join(args.out, "results.json"), "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)

    lines = ["# sudo-rs-check model vs. sudo-rs visudo -c", "",
             "| release | cases | ran | agree | disagree |", "|---|---|---|---|---|"]
    for v in RELEASES:
        s = summary[v]
        lines.append("| %s | %d | %d | %d | %s |" % (v, s["cases"], s["ran"], s["agree"],
                                                     ", ".join(s["disagree"]) or "-"))
    lines += ["", "Grades: `%s`" % json.dumps(grades)]
    with open(os.path.join(args.out, "results.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print(json.dumps({"summary": summary, "grades": grades}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
