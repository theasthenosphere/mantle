#!/usr/bin/env python3
"""Check conditional Llama scoring against a Python decoder reference."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import bundle
from test_llama2_decoder_validation import fixture
from test_llama2_scoring import log_probability
from test_native_modules import vec


def source():
    weights, results = fixture()
    expected = [log_probability(result[0], target) for result, target in zip(results, (2, 0))]
    return "fn check() -> bool {\n" + \
        vec("cfg", ["4", "4", "2", "2", "1", "3", "3", "0"], "usize") + "\n" + \
        vec("weights", [repr(v) for v in weights]) + "\n" + \
        vec("ids", ["1", "2", "0"], "usize") + f"""
let mut case_index: usize = 0;
while case_index < 3 {{
    if case_index == 0 {{ cfg[6] = 3; }}
    if case_index == 1 {{ cfg[6] = 8192; }}
    if case_index == 2 {{ cfg[6] = 2; }}
match native_inference::infer_llama2_score_continuation(&ids, 1, &cfg, &weights) {{
    Some(s) => {{
        if s.len() != 2 || s[0] != s[0] || s[1] != s[1] ||
           s[0] < {expected[0]-1e-9:.12f} || s[0] > {expected[0]+1e-9:.12f} ||
           s[1] < {expected[1]-1e-9:.12f} || s[1] > {expected[1]+1e-9:.12f} {{ return false; }}
    }}, None => {{ return false; }},
}}
match native_inference::infer_llama2_score_continuation(&ids, 2, &cfg, &weights) {{
    Some(s) => {{
        if s.len() != 1 || s[0] != s[0] || s[0] < {expected[1]-1e-9:.12f} || s[0] > {expected[1]+1e-9:.12f} {{ return false; }}
    }}, None => {{ return false; }},
}}
    case_index = case_index + 1;
}}
cfg[6] = 3;
""" + """
if native_inference::infer_llama2_score_continuation(&ids, 0, &cfg, &weights).is_some() ||
   native_inference::infer_llama2_score_continuation(&ids, 3, &cfg, &weights).is_some() { return false; }
let mut invalid: Vec<usize> = Vec::new(); invalid.push(3); invalid.push(1); invalid.push(0);
if native_inference::infer_llama2_score_continuation(&invalid, 2, &cfg, &weights).is_some() { return false; }
invalid.push(0); invalid.push(0);
if native_inference::infer_llama2_score_continuation(&invalid, 2, &cfg, &weights).is_some() { return false; }
let empty: Vec<f64> = Vec::new();
if native_inference::infer_llama2_score_continuation(&ids, 2, &cfg, &empty).is_some() { return false; }
// A configured full cache would exceed the old 16 Mi-element cap.
// The one-position prefix has zero logits for the singleton vocabulary.
let mut large_cfg: Vec<usize> = Vec::new();
large_cfg.push(32); large_cfg.push(1); large_cfg.push(128); large_cfg.push(1);
large_cfg.push(1); large_cfg.push(1); large_cfg.push(8192); large_cfg.push(1);
let mut large_weights: Vec<f64> = Vec::new();
let mut j: usize = 0;
while j < 544832 { large_weights.push(0.0); j = j + 1; }
let mut short: Vec<usize> = Vec::new(); short.push(0); short.push(0);
match native_inference::infer_llama2_score_continuation(&short, 1, &large_cfg, &large_weights) {
    Some(s) => { if s.len() != 1 || s[0] != 0.0 { return false; } },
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
    with tempfile.TemporaryDirectory(prefix="mantle-continuation-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Continuation scoring: Python GQA oracle, target boundaries and rejection passed")


if __name__ == "__main__":
    main()
