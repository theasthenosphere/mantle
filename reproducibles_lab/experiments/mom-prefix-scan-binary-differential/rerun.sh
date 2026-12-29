#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
REPO=$(realpath "$1")
export BRIDGE_ROOT=$(realpath "$2")
export PYTHONPATH="$REPO" PYTHONDONTWRITEBYTECODE=1
python3 diff.py > diff.log
SEED="$REPO/ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed"
for f in declared bounds; do
  python3 "$REPO/tools/anvil_compile.py" "$f.ub" --compiler "$SEED" -o "$f" --force
  set +e
  "./$f" > "$f.stdout" 2> "$f.stderr"; rc=$?
  set -e
  echo "$f exit=$rc"
  test "$rc" = "$(test "$f" = declared && echo 42 || echo 101)"
done
objdump -d -w --disassemble=typed declared > typed.mantle.txt
objdump -d -w --disassemble=inferred bounds > inferred.mantle.txt
readelf -aW "$BRIDGE_ROOT/scan_mantle" > mantle.readelf.txt
objdump -d -w --disassemble=_start "$BRIDGE_ROOT/scan_mantle" > mantle.start.txt
for o in O0 O1 O2; do readelf -aW "$BRIDGE_ROOT/scan_$o.o" > "$o.gcc.readelf.txt"; done
