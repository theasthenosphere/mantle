#!/usr/bin/env python3
"""Check Q8 continuation scores against a scalar quantization oracle."""
import argparse
import math
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec


def half(value):
    return struct.unpack("<e", struct.pack("<e", value))[0]


def expected_scores():
    # The fixture has zero transformer projections and unit RMS weights.
    # Both the head and the normalized activation are quantized to Q8_0.
    activation = 1.0 / math.sqrt(1.0 / 32 + 1e-5)
    activation_scale = half(activation / 127)
    activation_code = min(127, int(activation / activation_scale + 0.5))
    logits = []
    for weight in (-1.0, 0.0, 0.5, 1.0):
        scale = half(abs(weight) / 127)
        code = 0 if scale == 0 else min(127, int(abs(weight) / scale + 0.5))
        if weight < 0:
            code = -code
        logits.append(scale * activation_scale * code * activation_code)
    peak = max(logits)
    normalizer = math.log(sum(math.exp(v - peak) for v in logits))
    return [v - peak - normalizer for v in logits]


def source():
    scores = expected_scores()
    return "fn check() -> bool {\n" + vec("cfg", ["32", "32", "1", "1", "1", "4", "4", "0"], "usize") + "\n" + \
        vec("ids", ["1", "3", "0", "2"], "usize") + "\n" + f"""
let mut weights: Vec<f64> = Vec::new();
let mut i: usize = 0;
while i < 7520 {{ weights.push(0.0); i = i + 1; }}
i = 0;
while i < 4 {{ weights[i*32] = 1.0; i = i + 1; }}
i = 0;
while i < 32 {{ weights[128+i] = 1.0; weights[4256+i] = 1.0; weights[7360+i] = 1.0; i = i + 1; }}
weights[7392] = -1.0; weights[7392+2*32] = 0.5; weights[7392+3*32] = 1.0;
let mut q8 = match native_inference::infer_llama2_quantize_q8_0(&cfg, &weights) {{
    Some(v) => v, None => {{ return false; }},
}};
// The same scalar oracle applies with a much larger configured capacity.
cfg[6] = 8192;
match native_inference::infer_llama2_score_q8_0(&ids, 1, &cfg, &weights, &q8) {{
    Some(s) => {{
        if s.len() != 3 || s[0] != s[0] || s[1] != s[1] || s[2] != s[2] ||
           s[0] < {scores[3]-1e-9:.12f} || s[0] > {scores[3]+1e-9:.12f} ||
           s[1] < {scores[0]-1e-9:.12f} || s[1] > {scores[0]+1e-9:.12f} ||
           s[2] < {scores[2]-1e-9:.12f} || s[2] > {scores[2]+1e-9:.12f} {{ return false; }}
    }}, None => {{ return false; }},
}}
cfg[6] = 4;
match native_inference::infer_llama2_score_q8_0(&ids, 1, &cfg, &weights, &q8) {{
    Some(s) => {{
        if s.len() != 3 || s[0] != s[0] || s[1] != s[1] || s[2] != s[2] ||
           s[0] < {scores[3]-1e-9:.12f} || s[0] > {scores[3]+1e-9:.12f} ||
           s[1] < {scores[0]-1e-9:.12f} || s[1] > {scores[0]+1e-9:.12f} ||
           s[2] < {scores[2]-1e-9:.12f} || s[2] > {scores[2]+1e-9:.12f} {{ return false; }}
    }}, None => {{ return false; }},
}}
match native_inference::infer_llama2_score_q8_0(&ids, 3, &cfg, &weights, &q8) {{
    Some(s) => {{ if s.len() != 1 || s[0] != s[0] || s[0] < {scores[2]-1e-9:.12f} || s[0] > {scores[2]+1e-9:.12f} {{ return false; }} }},
    None => {{ return false; }},
}}
// Compare to explicit full-forward calls as well as the scalar oracle.
let scores = match native_inference::infer_llama2_score_q8_0(&ids, 1, &cfg, &weights, &q8) {{
    Some(x) => x, None => {{ return false; }},
}};
let mut k: Vec<f64> = Vec::new(); let mut v: Vec<f64> = Vec::new();
i = 0; while i < 128 {{ k.push(0.0); v.push(0.0); i = i + 1; }}
let mut pos: usize = 0;
while pos < 3 {{
    let logits = match native_inference::infer_llama2_forward_q8_0(ids[pos], pos, &cfg, &weights, &q8, &mut k, &mut v) {{
        Some(x) => x, None => {{ return false; }},
    }};
    let p = match native_inference::infer_log_probability(&logits, ids[pos+1]) {{
        Some(x) => x, None => {{ return false; }},
    }};
    let diff: f64 = p - scores[pos];
    if p != p || diff < -1e-10 || diff > 1e-10 {{ return false; }}
    pos = pos + 1;
}}
if native_inference::infer_llama2_score_q8_0(&ids, 0, &cfg, &weights, &q8).is_some() ||
   native_inference::infer_llama2_score_q8_0(&ids, 4, &cfg, &weights, &q8).is_some() {{ return false; }}
let mut bad: Vec<usize> = Vec::new(); bad.push(4); bad.push(0);
if native_inference::infer_llama2_score_q8_0(&bad, 1, &cfg, &weights, &q8).is_some() {{ return false; }}
// The configured full cache exceeds the old cap. Zero projections give a
// uniform three-class distribution for this one-position prefix.
let mut large_cfg: Vec<usize> = Vec::new();
large_cfg.push(32); large_cfg.push(32); large_cfg.push(128); large_cfg.push(1);
large_cfg.push(1); large_cfg.push(3); large_cfg.push(8192); large_cfg.push(1);
let mut large_weights: Vec<f64> = Vec::new(); i = 0;
while i < 925824 {{ large_weights.push(0.0); i = i + 1; }}
let mut large_q8: Vec<u8> = Vec::new(); i = 0;
while i < 974950 {{ large_q8.push(0u8); i = i + 1; }}
let mut short: Vec<usize> = Vec::new(); short.push(0); short.push(1);
match native_inference::infer_llama2_score_q8_0(&short, 1, &large_cfg, &large_weights, &large_q8) {{
    Some(s) => {{ if s.len() != 1 || s[0] != s[0] || s[0] < {-math.log(3)-1e-9:.12f} || s[0] > {-math.log(3)+1e-9:.12f} {{ return false; }} }},
    None => {{ return false; }},
}}
let empty: Vec<u8> = Vec::new();
if native_inference::infer_llama2_score_q8_0(&ids, 1, &cfg, &weights, &empty).is_some() {{ return false; }}
let last: usize = q8.len() - 34;
q8[last] = 0u8; q8[last+1] = 124u8;
if native_inference::infer_llama2_score_q8_0(&ids, 2, &cfg, &weights, &q8).is_some() {{ return false; }}
true
}}
fn main() -> i32 {{ if check() {{ 0 }} else {{ 1 }} }}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-q8-scoring-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Q8 scoring: quantized Python oracle, forward calls and rejection checks passed")


if __name__ == "__main__":
    main()
