#!/usr/bin/env python3
"""Compare native top-k sampling and RNG state with a Python reference."""
import argparse
import math
from pathlib import Path
import random
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec

MASK = (1 << 64) - 1


def sample(values, k, temperature, state):
    ids = sorted(range(len(values)), key=lambda i: -values[i])[:k]
    if temperature == 0:
        return ids[0], state
    peak = values[ids[0]]
    probs = [math.exp(max(-80.0, (values[i] / temperature - peak / temperature)
                               if not math.isfinite(values[i] - peak)
                               else (values[i] - peak) / temperature))
             if (values[i] / temperature - peak / temperature
                 if not math.isfinite(values[i] - peak)
                 else (values[i] - peak) / temperature) >= -80 else 0.0
             for i in ids]
    state ^= state >> 12
    state ^= (state << 25) & MASK
    state ^= state >> 27
    coin = ((((state * 2685821657736338717) & MASK) >> 32) >> 8) / 16777216
    target = coin * sum(probs)
    cumulative = 0.0
    for i, p in zip(ids, probs):
        cumulative += p
        if target < cumulative:
            return i, state
    return ids[-1], state


def source():
    rng = random.Random(23)
    cases = [([2.0, 2.0, -1.0, 0.0], k, t, seed)
             for k in (1, 2, 4) for t in (0.0, 0.5, 2.0)
             for seed in (0, 1, 42, MASK)]
    cases += [([rng.randrange(-16, 17) / 4 for _ in range(11)], k, 0.75, seed)
              for k in (3, 7, 11) for seed in (17, 1234567)]
    checks = []
    for values, k, temperature, seed in cases:
        token, state = sample(values, k, temperature, seed)
        checks.append("{\n" + vec("x", [repr(v) for v in values]) + f"""
let mut state: u64 = {seed}u64;
match native_inference::infer_sample_top_k(&x, {k}, {temperature}, &mut state) {{
    Some(id) => {{ if id != {token} || state != {state}u64 {{ return false; }} }},
    None => {{ return false; }},
}}
}}""")
    return "fn check() -> bool {\n" + "\n".join(checks) + """
let mut x: Vec<f64> = Vec::new(); x.push(1.0); x.push(0.0);
let mut state: u64 = 42u64;
if native_inference::infer_sample_top_k(&x, 0, 1.0, &mut state).is_some() ||
   native_inference::infer_sample_top_k(&x, 3, 1.0, &mut state).is_some() ||
   native_inference::infer_sample_top_k(&x, 1, -1.0, &mut state).is_some() { return false; }
let zero: f64 = 0.0;
if native_inference::infer_sample_top_k(&x, 1, zero / zero, &mut state).is_some() ||
   native_inference::infer_sample_top_k(&x, 1, 1.0 / zero, &mut state).is_some() { return false; }
x.push(zero / zero);
if native_inference::infer_sample_top_k(&x, 1, 1.0, &mut state).is_some() { return false; }
let mut inf: Vec<f64> = Vec::new(); inf.push(-1.0 / zero);
if native_inference::infer_sample_top_k(&inf, 1, 1.0, &mut state).is_some() { return false; }
if state != 42u64 { return false; }
let mut many: Vec<f64> = Vec::new();
let mut i: usize = 0;
while i < 257 { many.push(0.0); i = i + 1; }
if native_inference::infer_sample_top_k(&many, 257, 1.0, &mut state).is_some() || state != 42u64 { return false; }
match native_inference::infer_sample_top_k(&many, 256, 0.0, &mut state) {
    Some(id) => { if id != 0 || state != 42u64 { return false; } }, None => { return false; },
}
// The difference of these finite logits overflows before temperature scaling.
let mut huge: f64 = 1.0;
i = 0;
while i < 308 { huge = huge * 10.0; i = i + 1; }
let mut extremes: Vec<f64> = Vec::new(); extremes.push(-huge); extremes.push(huge);
state = 8248156242928091705u64;
match native_inference::infer_sample_top_k(&extremes, 2, huge, &mut state) {
    Some(id) => { if id != 0 || state != 6144003259606889529u64 { return false; } },
    None => { return false; },
}
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-topk-sampling-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Top-k sampling: 42 Python oracle cases and validation boundaries passed")


if __name__ == "__main__":
    main()
