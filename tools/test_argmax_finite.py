#!/usr/bin/env python3
"""Check finite argmax and greedy sampling against Python's first maximum."""
import argparse
from pathlib import Path
import random
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec


def source():
    rng = random.Random(811)
    cases = [[-0.0, 0.0], [2., 2., 1.], [-5., -1., -1.], [0.]]
    cases += [[rng.randrange(-8, 9) / 4 for _ in range(n)] for n in (2, 7, 32, 64)]
    checks = []
    for values in cases:
        best = max(range(len(values)), key=values.__getitem__)
        checks.append("{\n" + vec("x", list(map(repr, values))) + f"""
match native_inference::infer_argmax(&x) {{
    Some(id) => {{ if id != {best} {{ return false; }} }}, None => {{ return false; }},
}}
let mut state: u64 = 42u64;
match native_inference::infer_sample_top_p(&x, 0.0, 1.0, &mut state) {{
    Some(id) => {{ if id != {best} || state != 42u64 {{ return false; }} }},
    None => {{ return false; }},
}}
}}""")
    return "fn check() -> bool {\n" + "\n".join(checks) + """
let mut x: Vec<f64> = Vec::new();
if native_inference::infer_argmax(&x).is_some() { return false; }
let zero: f64 = 0.0;
x.push(1.0); x.push(2.0); x.push(3.0);
let mut i: usize = 0;
while i < 3 {
    let old: f64 = x[i];
    x[i] = zero / zero;
    if native_inference::infer_argmax(&x).is_some() { return false; }
    x[i] = 1.0 / zero;
    if native_inference::infer_argmax(&x).is_some() { return false; }
    x[i] = -1.0 / zero;
    if native_inference::infer_argmax(&x).is_some() { return false; }
    let mut state: u64 = 42u64;
    if native_inference::infer_sample_top_p(&x, 0.0, 1.0, &mut state).is_some() || state != 42u64 { return false; }
    x[i] = old; i = i + 1;
}
let mut huge: f64 = 1.0; i = 0;
while i < 1023 { huge = huge * 2.0; i = i + 1; }
// Adjacent subnormals and signed zeros retain their numeric ordering.
let mut tiny: f64 = 1.0; i = 0;
while i < 1074 { tiny = tiny * 0.5; i = i + 1; }
x[0] = -tiny; x[1] = 0.0; x[2] = tiny;
match native_inference::infer_argmax(&x) {
    Some(id) => { if id != 2 { return false; } }, None => { return false; },
}
x[0] = -0.0; x[1] = 0.0; x[2] = -0.0;
match native_inference::infer_argmax(&x) {
    Some(id) => { if id != 0 { return false; } }, None => { return false; },
}
x[0] = -huge * 1.5; x[1] = huge * 1.5; x[2] = 0.0;
match native_inference::infer_argmax(&x) {
    Some(id) => { if id != 1 { return false; } }, None => { return false; },
}
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-argmax-finite-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Argmax: Python maximum, ties, nonfinite rejection and greedy sampling passed")


if __name__ == "__main__":
    main()
