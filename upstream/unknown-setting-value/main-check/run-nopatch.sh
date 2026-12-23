#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Munim, Inc. (MV2, mv2@munimtech.com). Made with AI agents.
#
# No-patch check of the with-value case on unchanged sudo-rs main (see PREREG.md).
# Needs a sudo-rs checkout in $SRC (default /opt/sudo-rs-src), cargo, python3, libpam0g-dev.
# No root needed: visudo only runs -c -f. Outputs go to $OUT; step list in $OUT/steps.txt.
set -u
SRC=${SRC:-/opt/sudo-rs-src}
OUT=${1:-/out}
W=${WORKDIR:-$(cd "$(dirname "$(readlink -f "$0")")" && pwd)}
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

git log -1 --format='%H %cs %s' > "$OUT/source-commit.txt" 2>&1
rustc --version >> "$OUT/source-commit.txt" 2>&1
grep -n -B2 -A2 'return unknown(id_pos, stream, name);' src/sudoers/ast.rs > "$OUT/00-ast-unknown.txt" 2>&1
echo "exit=$?" >> "$OUT/00-ast-unknown.txt"

# unchanged main
step 01-main-sudoers-tests cargo test sudoers::
step 01b-main-lib-tests cargo test --lib
step 02-main-build cargo build --bin visudo
: > "$OUT/03-visudo-main.txt"
for f in "$W"/cases/*.sudoers; do
  echo "### $(basename "$f")" >> "$OUT/03-visudo-main.txt"
  target/debug/visudo -c -f "$f" >> "$OUT/03-visudo-main.txt" 2>&1
  echo "exit=$?" >> "$OUT/03-visudo-main.txt"
done
echo "03-visudo-main done" | tee -a "$OUT/steps.txt"
tr -d '\r' < "$W/ref/03-visudo-0.2.16.txt" > /tmp/ref.txt
diff /tmp/ref.txt "$OUT/03-visudo-main.txt" > "$OUT/04-diff-vs-0.2.16.txt" 2>&1
echo "04-diff-vs-0.2.16 exit=$? (0 = identical to 0.2.16)" | tee -a "$OUT/steps.txt"

# MV2's regression test only (NO fix): should fail while the gap is open
step 05a-add-test-only python3 "$W/apply_patch.py" test "$SRC"
step 05-new-test-without-fix cargo test unknown_setting_with_value_keeps_rest_of_line
git checkout -- src/sudoers/test/mod.rs
exit 0
