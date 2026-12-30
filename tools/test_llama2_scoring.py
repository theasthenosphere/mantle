#!/usr/bin/env python3
"""Compare native token scores and log probabilities with Python references."""
import argparse
import math
from pathlib import Path
import random
import subprocess
import tempfile

from build_native_modules import bundle
from test_llama2_decoder_validation import fixture
from test_native_modules import vec


def log_probability(values, target):
    peak = max(values)
    return (values[target] - peak) - math.log(sum(math.exp(v - peak) for v in values))


def source():
    rng = random.Random(81)
    cases = [([0.0], 0), ([3.0, 3.0, 3.0], 2), ([1000.0, 999.0, -1000.0], 2),
             ([-1000.0, -1001.0, -999.0], 0)]
    cases += [([rng.randrange(-100, 101) / 8 for _ in range(17)], i % 17) for i in range(24)]
    checks = []
    for values, target in cases:
        expected = log_probability(values, target)
        checks.append("{\n" + vec("x", [repr(v) for v in values]) + f"""
match native_inference::infer_log_probability(&x, {target}) {{
    Some(p) => {{ if p != p || p < {expected-1e-10:.12f} || p > {expected+1e-10:.12f} {{ return false; }} }},
    None => {{ return false; }},
}}
}}""")
    weights, results = fixture()
    scores = [log_probability(result[0], target) for result, target in zip(results, (2, 0))]
    return "fn check() -> bool {\n" + "\n".join(checks) + "\n" + \
        vec("cfg", ["4", "4", "2", "2", "1", "3", "3", "0"], "usize") + "\n" + \
        vec("weights", [repr(v) for v in weights]) + "\n" + \
        vec("ids", ["1", "2", "0"], "usize") + f"""
match native_inference::infer_llama2_score_tokens(&ids, &cfg, &weights) {{
    Some(scores) => {{
        if scores.len() != 2 || scores[0] != scores[0] || scores[1] != scores[1] || scores[0] < {scores[0]-1e-9:.12f} || scores[0] > {scores[0]+1e-9:.12f} ||
           scores[1] < {scores[1]-1e-9:.12f} || scores[1] > {scores[1]+1e-9:.12f} {{ return false; }}
    }}, None => {{ return false; }},
}}
""" + """
let mut bad: Vec<f64> = Vec::new();
let zero: f64 = 0.0;
if native_inference::infer_log_probability(&bad, 0).is_some() { return false; }
bad.push(1.0);
if native_inference::infer_log_probability(&bad, 1).is_some() { return false; }
bad.push(zero / zero);
if native_inference::infer_log_probability(&bad, 0).is_some() { return false; }
let mut inf: Vec<f64> = Vec::new(); inf.push(1.0 / zero);
if native_inference::infer_log_probability(&inf, 0).is_some() { return false; }
let mut huge: f64 = 1.0; let mut i: usize = 0;
while i < 308 { huge = huge * 10.0; i = i + 1; }
let mut extreme: Vec<f64> = Vec::new(); extreme.push(-huge); extreme.push(huge);
if native_inference::infer_log_probability(&extreme, 0).is_some() { return false; }
let mut many: Vec<f64> = Vec::new(); i = 0;
while i < 131072 { many.push(0.0); i = i + 1; }
match native_inference::infer_log_probability(&many, 131071) {
    Some(p) => { if p < -11.783502069521 || p > -11.783502069518 { return false; } },
    None => { return false; },
}
many.push(0.0);
if native_inference::infer_log_probability(&many, 0).is_some() { return false; }
let mut short: Vec<usize> = Vec::new(); short.push(1);
if native_inference::infer_llama2_score_tokens(&short, &cfg, &weights).is_some() { return false; }
short.push(3);
if native_inference::infer_llama2_score_tokens(&short, &cfg, &weights).is_some() { return false; }
let empty: Vec<f64> = Vec::new();
if native_inference::infer_llama2_score_tokens(&ids, &cfg, &empty).is_some() { return false; }
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-scoring-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Scoring: 28 log-probability cases, two teacher-forced scores and invalid inputs passed")


if __name__ == "__main__":
    main()
