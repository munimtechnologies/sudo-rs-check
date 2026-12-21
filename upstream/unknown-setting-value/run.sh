#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Munim, Inc. (MV2, mv2@munimtech.com). Made with AI agents.
#
# Build and test MV2's proposed sudo-rs change against the unchanged v0.2.16 source, as
# pre-registered in PREREG.md and AMENDMENT-1.md. Needs a sudo-rs v0.2.16 checkout in $SRC
# (default /opt/sudo-rs-src), cargo, python3 and libpam0g-dev. No root needed: visudo only
# runs -c -f. Every step's output goes to $OUT; the step list with exit codes is $OUT/steps.txt.
# v2 (Amendment 1): same steps as v1, plus 01b/05b (all library unit tests, before and after).
set -u
SRC=${SRC:-/opt/sudo-rs-src}
OUT=${1:-/out}
W=$(cd "$(dirname "$(readlink -f "$0")")" && pwd)
W=${WORKDIR:-$W}
mkdir -p "$OUT"
: > "$OUT/steps.txt"
cd "$SRC" || { echo "no source in $SRC" | tee "$OUT/steps.txt"; exit 1; }

step() {   # step NAME COMMAND...
  local name=$1; shift
  echo "== $name: $*"
  "$@" > "$OUT/$name.txt" 2>&1
  local code=$?
  echo "exit=$code" >> "$OUT/$name.txt"
  echo "$name exit=$code" | tee -a "$OUT/steps.txt"
}

visudo_cases() {   # visudo_cases BINARY NAME
  : > "$OUT/$2.txt"
  for f in "$W"/cases/*.sudoers; do
    echo "### $(basename "$f")" >> "$OUT/$2.txt"
    "$1" -c -f "$f" >> "$OUT/$2.txt" 2>&1
    echo "exit=$?" >> "$OUT/$2.txt"
  done
  echo "$2 done" | tee -a "$OUT/steps.txt"
}

git log -1 --format='%H %cs %s' > "$OUT/source-commit.txt" 2>&1
rustc --version >> "$OUT/source-commit.txt" 2>&1

# 1. unchanged v0.2.16
step 01-baseline-tests cargo test sudoers::
step 01b-baseline-lib-tests cargo test --lib
step 02-baseline-build cargo build --bin visudo
cp target/debug/visudo /tmp/visudo-baseline 2>/dev/null
visudo_cases /tmp/visudo-baseline 03-visudo-baseline

# 2. with the proposed fix
step 04-apply-fix python3 "$W/apply_patch.py" fix "$SRC"
step 05-fixed-tests cargo test sudoers::
step 05b-fixed-lib-tests cargo test --lib
step 06-fixed-build cargo build --bin visudo
visudo_cases target/debug/visudo 07-visudo-fixed

# 3. the new regression test: should pass with the fix and fail without it
step 08-add-test python3 "$W/apply_patch.py" test "$SRC"
step 09-new-test-with-fix cargo test unknown_setting_with_value_keeps_rest_of_line
git diff > "$OUT/proposed.diff"
git checkout -- src/sudoers/ast.rs
step 10-new-test-without-fix cargo test unknown_setting_with_value_keeps_rest_of_line
exit 0
