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
""" + """
if native_inference::infer_llama2_score_continuation(&ids, 0, &cfg, &weights).is_some() ||
   native_inference::infer_llama2_score_continuation(&ids, 3, &cfg, &weights).is_some() { return false; }
let mut invalid: Vec<usize> = Vec::new(); invalid.push(3); invalid.push(1); invalid.push(0);
if native_inference::infer_llama2_score_continuation(&invalid, 2, &cfg, &weights).is_some() { return false; }
invalid.push(0); invalid.push(0);
if native_inference::infer_llama2_score_continuation(&invalid, 2, &cfg, &weights).is_some() { return false; }
let empty: Vec<f64> = Vec::new();
if native_inference::infer_llama2_score_continuation(&ids, 2, &cfg, &empty).is_some() { return false; }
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
