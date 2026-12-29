#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")" && pwd)
REPO=$(realpath "$1")
SEED="$REPO/ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed"
echo '8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299  '"$SEED" | sha256sum -c -
for s in scalar fp; do
 python3 "$REPO/tools/anvil_compile.py" "$ROOT/$s.ub" --compiler "$SEED" -o "$ROOT/$s" --force
 set +e
 "$ROOT/$s"; rc=$?
 set -e
 echo "native $s exit=$rc"
 test "$rc" = 42
done
gcc -O2 -fno-stack-protector -fno-asynchronous-unwind-tables -fno-pie -fno-pic -c "$ROOT/compiled_kernels.c" -o "$ROOT/compiled_kernels.o"
python3 "$REPO/tools/build_native_modules.py" "$REPO/ubeloer_primitives/native_inference/test_main.ub" --source-out "$ROOT/inference.ub" --compiler "$SEED" --binary-out "$ROOT/inference-linux"
"$ROOT/inference-linux"
PYTHONPATH="$REPO" PYTHONDONTWRITEBYTECODE=1 python3 "$ROOT/probe_overlap.py" | tee "$ROOT/overlap-results.jsonl"
