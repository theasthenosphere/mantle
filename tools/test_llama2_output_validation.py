#!/usr/bin/env python3
"""Check decoder logits and atomic cache rejection for invalid outputs."""
import argparse
import math
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import bundle


def source():
    # Zero projections leave the embedding unchanged before final RMSNorm.
    expected = 1 / math.sqrt(0.25 + 1e-5)
    return f"""
fn rejected(cfg: &Vec<usize>, weights: &Vec<f64>) -> bool {{
    let mut k: Vec<f64> = Vec::new(); let mut v: Vec<f64> = Vec::new();
    let mut i: usize = 0;
    while i < 8 {{ k.push(7.0); v.push(-7.0); i = i + 1; }}
    if native_inference::infer_llama2_forward(0, 0, cfg, weights, &mut k, &mut v).is_some() {{ return false; }}
    i = 0;
    while i < 8 {{ if k[i] != 7.0 || v[i] != -7.0 {{ return false; }} i = i + 1; }}
    true
}}
fn check() -> bool {{
    let mut cfg: Vec<usize> = Vec::new();
    cfg.push(4); cfg.push(4); cfg.push(1); cfg.push(1);
    cfg.push(1); cfg.push(2); cfg.push(2); cfg.push(0);
    let mut w: Vec<f64> = Vec::new();
    let mut i: usize = 0;
    while i < 140 {{ w.push(0.0); i = i + 1; }}
    w[0] = 1.0; i = 0;
    while i < 4 {{ w[8+i] = 1.0; w[76+i] = 1.0; w[128+i] = 1.0; i = i + 1; }}
    w[132] = 1.0; w[136] = -1.0;
    let mut k: Vec<f64> = Vec::new(); let mut v: Vec<f64> = Vec::new();
    i = 0; while i < 8 {{ k.push(7.0); v.push(-7.0); i = i + 1; }}
    match native_inference::infer_llama2_forward(0, 0, &cfg, &w, &mut k, &mut v) {{
        Some(out) => {{
            if out.len() != 2 || out[0] != out[0] || out[1] != out[1] ||
               out[0] < {expected-1e-10:.12f} || out[0] > {expected+1e-10:.12f} ||
               out[1] < {-expected-1e-10:.12f} || out[1] > {-expected+1e-10:.12f} {{ return false; }}
        }}, None => {{ return false; }},
    }}
    let zero: f64 = 0.0;
    w[132] = zero / zero;
    if !rejected(&cfg, &w) {{ return false; }}
    w[132] = 1.0 / zero;
    if !rejected(&cfg, &w) {{ return false; }}
    // Finite classifier weight overflows when multiplied by the normalized row.
    let mut huge: f64 = 1.5; i = 0;
    while i < 1023 {{ huge = huge * 2.0; i = i + 1; }}
    w[132] = huge;
    if !rejected(&cfg, &w) {{ return false; }}
    true
}}
fn main() -> i32 {{ if check() {{ 0 }} else {{ 1 }} }}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-output-validation-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Decoder output: Python RMS oracle and atomic NaN/Inf/overflow rejection passed")


if __name__ == "__main__":
    main()
