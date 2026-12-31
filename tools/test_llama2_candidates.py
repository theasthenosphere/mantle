#!/usr/bin/env python3
"""Compare shared-context candidate scores to an independent decoder reference."""
import argparse
import math
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import bundle
from test_llama2_decoder_validation import fixture
from test_llama2_scoring import log_probability
from test_native_modules import vec


def source():
    weights, steps = fixture()
    checks = ["fn check() -> bool {",
              vec("cfg", ["4", "4", "2", "2", "1", "3", "3", "0"], "usize"),
              vec("weights", [repr(v) for v in weights])]
    for context, (logits, _, _) in zip(([1], [1, 2]), steps):
        for targets in ([2, 0, 2, 1], [0], [1, 1]):
            checks += ["{", vec("context", list(map(str, context)), "usize"),
                       vec("targets", list(map(str, targets)), "usize"),
                       "match native_inference::infer_llama2_score_candidates(&context, &targets, &cfg, &weights) {",
                       f"Some(scores) => {{ if scores.len() != {len(targets)} {{ return false; }}"]
            for i, target in enumerate(targets):
                want = log_probability(logits, target)
                checks.append(f"{{ let err: f64 = scores[{i}] - ({want:.17f}); "
                              "if err != err || err < -0.000000001 || err > 0.000000001 { return false; } }")
            checks += ["}, None => { return false; }, }", "}"]
    checks += ["""
let mut context: Vec<usize> = Vec::new();
let mut targets: Vec<usize> = Vec::new();
targets.push(0);
if native_inference::infer_llama2_score_candidates(&context, &targets, &cfg, &weights).is_some() { return false; }
context.push(3);
if native_inference::infer_llama2_score_candidates(&context, &targets, &cfg, &weights).is_some() { return false; }
context[0] = 1; targets[0] = 3;
if native_inference::infer_llama2_score_candidates(&context, &targets, &cfg, &weights).is_some() { return false; }
targets[0] = 0;
let mut i: usize = 1;
while i < 4 { context.push(1); i = i + 1; }
if native_inference::infer_llama2_score_candidates(&context, &targets, &cfg, &weights).is_some() { return false; }
context = Vec::new(); context.push(1); targets = Vec::new();
if native_inference::infer_llama2_score_candidates(&context, &targets, &cfg, &weights).is_some() { return false; }
targets.push(0);
let empty: Vec<f64> = Vec::new();
if native_inference::infer_llama2_score_candidates(&context, &targets, &cfg, &empty).is_some() { return false; }
i = 1;
while i < 131073 { targets.push(0); i = i + 1; }
if native_inference::infer_llama2_score_candidates(&context, &targets, &cfg, &weights).is_some() { return false; }
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""]
    return "\n".join(checks)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, required=True)
    a = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-llama-candidates-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(a.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Llama-2 candidates: independent two-layer GQA reference and invalid inputs passed")


if __name__ == "__main__":
    main()
