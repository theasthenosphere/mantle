#!/usr/bin/env python3
"""Compare shared RoPE rotations with independent per-head Python trig."""
import argparse
import math
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec


def rotate(values, head_size, pos, limit):
    out = values.copy()
    for i in range(0, limit, 2):
        angle = pos / (10000 ** ((i % head_size) / head_size))
        co, si = math.cos(angle), math.sin(angle)
        out[i], out[i+1] = values[i]*co - values[i+1]*si, values[i]*si + values[i+1]*co
    return out


def source():
    checks = []
    for dim, kv, head, pos in ((8, 8, 4, 0), (64, 16, 8, 1),
                                (96, 24, 12, 4095), (64, 8, 8, 8191), (8, 16, 4, 7)):
        q = [((i * 13) % 31 - 15) / 8 for i in range(dim)]
        k = [((i * 7) % 23 - 11) / 8 for i in range(kv)]
        qr, kr = rotate(q, head, pos, dim), rotate(k, head, pos, min(dim, kv))
        body = ["{", vec("q", [repr(v) for v in q]), vec("k", [repr(v) for v in k]),
                f"if !native_inference::infer_rope_apply(&mut q, &mut k, {dim}, {kv}, {head}, {pos}) {{ return false; }}"]
        for name, values in (("q", qr), ("k", kr)):
            body.extend(f"if {name}[{i}] != {name}[{i}] || {name}[{i}] < {v-1e-8:.12f} || {name}[{i}] > {v+1e-8:.12f} {{ return false; }}"
                        for i, v in enumerate(values))
        body.append("}")
        checks.append("\n".join(body))
    return "fn check() -> bool {\n" + "\n".join(checks) + """
let mut q: Vec<f64> = Vec::new(); let mut k: Vec<f64> = Vec::new();
q.push(1.0); q.push(2.0); k.push(3.0); k.push(4.0);
if native_inference::infer_rope_apply(&mut q, &mut k, 2, 2, 0, 1) ||
   native_inference::infer_rope_apply(&mut q, &mut k, 2, 2, 1, 1) ||
   native_inference::infer_rope_apply(&mut q, &mut k, 4, 2, 2, 1) ||
   native_inference::infer_rope_apply(&mut q, &mut k, 2, 4, 2, 1) { return false; }
if q[0] != 1.0 || q[1] != 2.0 || k[0] != 3.0 || k[1] != 4.0 { return false; }
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-rope-reuse-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("RoPE: five Python trig oracle cases and invalid-shape atomicity passed")


if __name__ == "__main__":
    main()
