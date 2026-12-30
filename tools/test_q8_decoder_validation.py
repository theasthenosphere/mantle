#!/usr/bin/env python3
"""Check Q8 decoder configuration validation and cache commits on native Mantle."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec


def source():
    # Canonical model with dim=32, one layer, two query heads and one KV head.
    # The attention projections are identities and the feed-forward path is zero.
    cfg = [32, 32, 1, 2, 1, 3, 3, 1]
    invalid = [[], [0, 32, 1, 2, 1, 3, 3, 1], [32, 0, 1, 2, 1, 3, 3, 1],
               [32, 32, 0, 2, 1, 3, 3, 1], [32, 32, 1, 0, 1, 3, 3, 1],
               [32, 32, 1, 2, 0, 3, 3, 1], [32, 32, 1, 3, 1, 3, 3, 1],
               [32, 32, 1, 2, 3, 3, 3, 1], [32, 32, 1, 32, 1, 3, 3, 1],
               [96, 32, 1, 32, 1, 3, 3, 1],
               [32, 32, 1, 2, 1, 3, 3, 2], [32, 32, 129, 2, 1, 3, 3, 1],
               [8193, 32, 1, 2, 1, 3, 3, 1], [32, 32769, 1, 2, 1, 3, 3, 1]]
    checks = []
    for values in invalid:
        checks.append("{\n" + vec("bad_cfg", [str(v) for v in values], "usize") + "\n" +
                      "if !rejected(&bad_cfg, &weights, &q8) { return false; }\n}")
    return """
fn rejected(cfg: &Vec<usize>, weights: &Vec<f64>, q8: &Vec<u8>) -> bool {
    let mut k: Vec<f64> = Vec::new();
    let mut v: Vec<f64> = Vec::new();
    let mut i: usize = 0;
    while i < 48 { k.push(7.0); v.push(-7.0); i = i + 1; }
    match native_inference::infer_llama2_forward_q8_0(0, 0, cfg, weights, q8, &mut k, &mut v) {
        Some(_) => { return false; }, None => {},
    }
    i = 0;
    while i < 48 { if k[i] != 7.0 || v[i] != -7.0 { return false; } i = i + 1; }
    true
}
fn check() -> bool {
""" + vec("cfg", [str(v) for v in cfg], "usize") + """
let mut weights: Vec<f64> = Vec::new();
let mut i: usize = 0;
while i < 6336 { weights.push(0.0); i = i + 1; }
i = 0;
while i < 96 { weights[i] = ((i % 11) as f64 - 5.0) / 8.0; i = i + 1; }
i = 0;
while i < 32 {
    weights[96 + i] = 1.0; weights[3200 + i] = 1.0; weights[6304 + i] = 1.0;
    weights[128 + i * 32 + i] = 1.0;
    weights[1152 + i * 32 + i] = 1.0;
    weights[2176 + i * 32 + i] = 1.0;
    if i < 16 { weights[1664 + i * 32 + i] = 1.0; }
    i = i + 1;
}
let mut q8: Vec<u8> = match native_inference::infer_llama2_quantize_q8_0(&cfg, &weights) {
    Some(v) => v, None => { return false; },
};
let empty_weights: Vec<f64> = Vec::new();
let empty_q8: Vec<u8> = Vec::new();
if !rejected(&cfg, &empty_weights, &q8) || !rejected(&cfg, &weights, &empty_q8) { return false; }
""" + "\n".join(checks) + """
let mut kf: Vec<f64> = Vec::new(); let mut vf: Vec<f64> = Vec::new();
let mut kq: Vec<f64> = Vec::new(); let mut vq: Vec<f64> = Vec::new();
i = 0;
while i < 48 { kf.push(7.0); vf.push(-7.0); kq.push(7.0); vq.push(-7.0); i = i + 1; }
let mut pos: usize = 0;
while pos < 2 {
    let f = match native_inference::infer_llama2_forward(pos, pos, &cfg, &weights, &mut kf, &mut vf) {
        Some(v) => v, None => { return false; },
    };
    let q = match native_inference::infer_llama2_forward_q8_0(pos, pos, &cfg, &weights, &q8, &mut kq, &mut vq) {
        Some(v) => v, None => { return false; },
    };
    if f.len() != 3 || q.len() != 3 { return false; }
    i = 0;
    while i < 3 { let diff: f64 = f[i] - q[i]; if diff < -0.15 || diff > 0.15 { return false; } i = i + 1; }
    pos = pos + 1;
}
i = 0;
while i < 32 { if kq[i] == 7.0 || vq[i] == -7.0 { return false; } i = i + 1; }
while i < 48 { if kq[i] != 7.0 || vq[i] != -7.0 { return false; } i = i + 1; }
// Corrupt the last output-head scale after all layer projections can succeed.
let end: usize = q8.len() - 34;
q8[end] = 0u8; q8[end + 1] = 124u8;
if !rejected(&cfg, &weights, &q8) { return false; }
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-q8-decoder-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)],
                       check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Q8 decoder: valid two-step parity, invalid configs and atomic rejection passed")


if __name__ == "__main__":
    main()
