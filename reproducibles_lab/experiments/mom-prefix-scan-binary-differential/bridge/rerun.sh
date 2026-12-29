#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")" && pwd)
REPO=$(realpath "$1")
SEED="$REPO/ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed"
echo "8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299  $SEED" | sha256sum -c -
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$REPO"
python3 "$ROOT/bridge.py" --generate
python3 "$REPO/tools/anvil_compile.py" "$ROOT/scan.ub" --compiler "$SEED" -o "$ROOT/scan_mantle" --force
set +e
"$ROOT/scan_mantle"
rc=$?
set -e
echo "Mantle exit=$rc (42 expected)"
test "$rc" = 42
for o in O0 O1 O2; do
 gcc -"$o" -fno-stack-protector -fno-asynchronous-unwind-tables -fno-pie -fno-pic -c "$ROOT/scan.c" -o "$ROOT/scan_$o.o"
 gcc -"$o" -shared -fPIC "$ROOT/scan.c" -o "$ROOT/scan_$o.so"
 objdump -d "$ROOT/scan_$o.o" > "$ROOT/scan_$o.disassembly"
done
python3 "$ROOT/bridge.py" | tee "$ROOT/results.jsonl"
