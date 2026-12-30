#!/usr/bin/env python3
"""Compare native nucleus sampling and RNG state with Python references."""
import argparse
from decimal import Decimal, localcontext
from pathlib import Path
import random
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec

MASK = (1 << 64) - 1


def sample(values, temperature, topp, state):
    with localcontext() as ctx:
        ctx.prec = 100
        return sample_decimal(values, temperature, topp, state)


def sample_decimal(values, temperature, topp, state):
    if temperature == 0:
        return max(range(len(values)), key=values.__getitem__), state
    values = [Decimal.from_float(v) for v in values]
    temperature = Decimal.from_float(temperature)
    topp = Decimal.from_float(topp)
    peak = max(values)
    exps = [((v - peak) / temperature).exp() for v in values]
    probs = [v / sum(exps) for v in exps]
    state ^= state >> 12
    state ^= (state << 25) & MASK
    state ^= state >> 27
    coin = Decimal(((((state * 2685821657736338717) & MASK) >> 32) >> 8)) / 16777216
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
        cum = Decimal(0)
        for j, i in enumerate(ids):
            cum += probs[i]
            if cum >= topp:
                ids = ids[:j+1]
                break
        target = coin * cum
    cumulative = Decimal(0)
    for i in ids:
        cumulative += probs[i]
        if target < cumulative:
            return i, state
    return ids[-1], state


def source():
    rng = random.Random(14)
    cases = [([1.0], 1.0, 0.5, 42), ([2.0, 2.0, -1.0], 0.0, 0.9, 42),
             ([0.0, 0.0], 1.0, 0.5, 3), ([0.0] * 4, 1.0, 0.5, 3),
             ([0.0] * 10, 1.0, 0.7, 3), ([0.0] * 8, 1.0, 0.375, 3),
             ([-1.0, -1.0, -2.0], 1.0, 0.5, 3),
             ([-1000.0, -1001.0, -1002.0], 0.01, 0.9, 3),
             ([-1000.0, -1001.0, -1002.0], 1.0, 0.9, 3)]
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
    # A decoder with tied classifier logits has exactly half its mass on ID 0.
    # At top-p 0.5 the nucleus contains that first ID alone.
    sections = [[1., 0., 0., 0.], [1., 1.], [0.] * 4, [0.] * 4, [0.] * 4,
                [0.] * 4, [1., 1.], [0.] * 4, [0.] * 4, [0.] * 4, [1., 1.],
                [1., 0., 1., 0.]]
    weights = [v for section in sections for v in section]
    checks.append("\n".join(["{", vec("cfg", ["2", "2", "1", "1", "1", "2", "1", "0"], "usize"),
        vec("weights", [repr(v) for v in weights]),
        "let mut k: Vec<f64> = Vec::new(); k.push(0.0); k.push(0.0);",
        "let mut v: Vec<f64> = Vec::new(); v.push(0.0); v.push(0.0);",
        "let logits = match native_inference::infer_llama2_forward(0, 0, &cfg, &weights, &mut k, &mut v) { Some(x) => x, None => { return false; }, };",
        "let mut state: u64 = 3u64;",
        "match native_inference::infer_sample_top_p(&logits, 1.0, 0.5, &mut state) {",
        "Some(id) => { if id != 0 || state != 100663299u64 { return false; } },",
        "None => { return false; }, }", "}"]))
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
// A tiny temperature must still select the greater of two negative logits.
x[0] = -huge; x[1] = -huge * 0.5; state = 3u64;
match native_inference::infer_sample_top_p(&x, 0.00001, 1.0, &mut state) {
    Some(id) => { if id != 1 || state != 100663299u64 { return false; } }, None => { return false; },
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
    print("Top-p: Decimal oracle, decoder boundary, extreme scaling and validation passed")


if __name__ == "__main__":
    main()
