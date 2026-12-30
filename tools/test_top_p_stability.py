#!/usr/bin/env python3
"""Compare native nucleus sampling and RNG state with Python references."""
import argparse
import math
from pathlib import Path
import random
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec

MASK = (1 << 64) - 1


def sample(values, temperature, topp, state):
    if temperature == 0:
        return max(range(len(values)), key=values.__getitem__), state
    peak = max(values)
    exps = [math.exp(max(-80, (v - peak) / temperature)) if (v - peak) / temperature >= -80 else 0.0
            for v in values]
    probs = [v / sum(exps) for v in exps]
    state ^= state >> 12
    state ^= (state << 25) & MASK
    state ^= state >> 27
    coin = ((((state * 2685821657736338717) & MASK) >> 32) >> 8) / 16777216
    if len(values) == 1:
        return 0, state
    if topp == 0 or topp == 1:
        ids = list(range(len(values)))
        target = coin
    else:
        cutoff = (1 - topp) / (len(values) - 1)
        ids = sorted((i for i, p in enumerate(probs) if p >= cutoff), key=lambda i: -probs[i])
        if not ids:
            return max(range(len(values)), key=values.__getitem__), state
        cum = 0.0
        for j, i in enumerate(ids):
            cum += probs[i]
            if cum > topp:
                ids = ids[:j+1]
                break
        target = coin * cum
    cumulative = 0.0
    for i in ids:
        cumulative += probs[i]
        if target < cumulative:
            return i, state
    return ids[-1], state


def source():
    rng = random.Random(14)
    cases = [([1.0], 1.0, 0.5, 42), ([2.0, 2.0, -1.0], 0.0, 0.9, 42)]
    cases += [([rng.randrange(-24, 25) / 4 for _ in range(9)], t, p, seed)
              for t in (0.3, 1.0, 2.0) for p in (0.0, 0.2, 0.9, 1.0) for seed in (1, 42)]
    checks = []
    for values, temperature, topp, seed in cases:
        token, state = sample(values, temperature, topp, seed)
        checks.append("{\n" + vec("x", [repr(v) for v in values]) + f"""
let mut state: u64 = {seed}u64;
match native_inference::infer_sample_top_p(&x, {temperature}, {topp}, &mut state) {{
    Some(id) => {{ if id != {token} || state != {state}u64 {{ return false; }} }},
    None => {{ return false; }},
}}
}}""")
    return "fn check() -> bool {\n" + "\n".join(checks) + """
let mut x: Vec<f64> = Vec::new(); x.push(1.0);
let mut state: u64 = 42u64; let z: f64 = 0.0;
if native_inference::infer_sample_top_p(&x, -1.0, 1.0, &mut state).is_some() ||
   native_inference::infer_sample_top_p(&x, z / z, 1.0, &mut state).is_some() ||
   native_inference::infer_sample_top_p(&x, 1.0, 1.0 / z, &mut state).is_some() ||
   native_inference::infer_sample_top_p(&x, 1.0, 1.1, &mut state).is_some() { return false; }
x.push(z / z);
if native_inference::infer_sample_top_p(&x, 0.0, 1.0, &mut state).is_some() || state != 42u64 { return false; }
let mut huge: f64 = 1.5; let mut i: usize = 0;
while i < 1023 { huge = huge * 2.0; i = i + 1; }
x[0] = -huge; x[1] = huge;
state = 9808507260218814804u64;
match native_inference::infer_sample_top_p(&x, huge, 1.0, &mut state) {
    Some(id) => { if id != 0 || state != 10909504154201183911u64 { return false; } },
    None => { return false; },
}
match native_inference::infer_sample_top_p(&x, 0.00001, 1.0, &mut state) {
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
    with tempfile.TemporaryDirectory(prefix="mantle-topp-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Top-p: 26 Python oracle cases, extreme scaling and validation passed")


if __name__ == "__main__":
    main()
