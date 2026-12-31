#!/usr/bin/env python3
"""Check Q8 generation against explicit prefill and sampling calls."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec


def source():
    return """fn reference(prompt: &Vec<usize>, cfg: &Vec<usize>, weights: &Vec<f64>,
    q8: &Vec<u8>, steps: usize, temperature: f64, topp: f64, seed: u64) -> Option<Vec<usize>> {
    let mut k: Vec<f64> = Vec::new(); let mut v: Vec<f64> = Vec::new();
    let mut i: usize = 0;
    while i < 128 { k.push(0.0); v.push(0.0); i = i + 1; }
    let mut pos: usize = 0;
    let mut logits: Vec<f64> = Vec::new();
    while pos < prompt.len() {
        logits = match native_inference::infer_llama2_forward_q8_0(prompt[pos], pos, cfg, weights, q8, &mut k, &mut v) {
            Some(x) => x, None => { return None; },
        };
        pos = pos + 1;
    }
    let mut rng: u64 = seed;
    let mut out: Vec<usize> = Vec::new();
    while out.len() < steps {
        let next = match native_inference::infer_sample_top_p(&logits, temperature, topp, &mut rng) {
            Some(x) => x, None => { return None; },
        };
        if next == 2 { break; }
        out.push(next);
        if out.len() < steps {
            logits = match native_inference::infer_llama2_forward_q8_0(next, pos, cfg, weights, q8, &mut k, &mut v) {
                Some(x) => x, None => { return None; },
            };
            pos = pos + 1;
        }
    }
    Some(out)
}
fn compare(prompt: &Vec<usize>, cfg: &Vec<usize>, weights: &Vec<f64>, q8: &Vec<u8>,
           steps: usize, temperature: f64, topp: f64, seed: u64) -> bool {
    let a = match native_inference::infer_llama2_generate_q8_0(prompt, cfg, weights, q8, steps, temperature, topp, seed) {
        Some(x) => x, None => { return false; },
    };
    let b = match reference(prompt, cfg, weights, q8, steps, temperature, topp, seed) {
        Some(x) => x, None => { return false; },
    };
    if a.len() != b.len() { return false; }
    let mut i: usize = 0;
    while i < a.len() { if a[i] != b[i] { return false; } i = i + 1; }
    true
}
fn compare_capacity(prompt: &Vec<usize>, cfg: &Vec<usize>, compact_capacity: &Vec<usize>,
    weights: &Vec<f64>, q8: &Vec<u8>, steps: usize, temperature: f64, topp: f64, seed: u64) -> bool {
    let a = match native_inference::infer_llama2_generate_q8_0(prompt, compact_capacity, weights, q8, steps, temperature, topp, seed) {
        Some(x) => x, None => { return false; },
    };
    let b = match reference(prompt, cfg, weights, q8, steps, temperature, topp, seed) {
        Some(x) => x, None => { return false; },
    };
    if a.len() != b.len() { return false; }
    let mut i: usize = 0;
    while i < a.len() { if a[i] != b[i] { return false; } i = i + 1; }
    true
}
fn check() -> bool {
""" + vec("cfg", ["32", "32", "1", "1", "1", "4", "4", "0"], "usize") + "\n" + vec("prompt", ["1", "0"], "usize") + """
    let mut weights: Vec<f64> = Vec::new();
    let mut i: usize = 0;
    while i < 7520 { weights.push(0.0); i = i + 1; }
    i = 0;
    while i < 4 { weights[i*32] = 1.0; weights[i*32+1] = (i as f64) / 8.0; i = i + 1; }
    i = 0;
    while i < 32 {
        weights[128+i] = 1.0; weights[4256+i] = 1.0; weights[7360+i] = 1.0;
        weights[2208+i*32+i] = 1.0; weights[3232+i*32+i] = 1.0;
        i = i + 1;
    }
    weights[7392] = -1.0; weights[7392+2*32] = 1.0; weights[7392+3*32] = 0.5;
    let mut eos_q8 = match native_inference::infer_llama2_quantize_q8_0(&cfg, &weights) {
        Some(x) => x, None => { return false; },
    };
    let eos = match native_inference::infer_llama2_generate_q8_0(&prompt, &cfg, &weights, &eos_q8, 3, 0.0, 1.0, 42u64) {
        Some(x) => x, None => { return false; },
    };
    if eos.len() != 0 { return false; }
    // The classifier must still be checked on the final prompt token.
    let last: usize = eos_q8.len() - 34;
    eos_q8[last] = 0u8; eos_q8[last + 1] = 124u8;
    if native_inference::infer_llama2_generate_q8_0(&prompt, &cfg, &weights, &eos_q8, 3, 0.0, 1.0, 42u64).is_some() { return false; }
    weights[7392+2*32] = 0.0; weights[7392+3*32] = 1.0;
    let mut q8 = match native_inference::infer_llama2_quantize_q8_0(&cfg, &weights) {
        Some(x) => x, None => { return false; },
    };
    let greedy = match native_inference::infer_llama2_generate_q8_0(&prompt, &cfg, &weights, &q8, 3, 0.0, 1.0, 42u64) {
        Some(x) => x, None => { return false; },
    };
    if greedy.len() != 3 || greedy[0] != 3 || greedy[1] != 3 || greedy[2] != 3 { return false; }
    if !compare(&prompt, &cfg, &weights, &q8, 3, 0.0, 1.0, 42u64) ||
       !compare(&prompt, &cfg, &weights, &q8, 3, 0.8, 0.9, 42u64) ||
       !compare(&prompt, &cfg, &weights, &q8, 3, 0.8, 1.0, 123u64) { return false; }
    let mut long_prompt: Vec<usize> = Vec::new();
    long_prompt.push(1); long_prompt.push(3); long_prompt.push(0);
    if !compare(&long_prompt, &cfg, &weights, &q8, 2, 0.0, 1.0, 42u64) ||
       !compare(&long_prompt, &cfg, &weights, &q8, 2, 0.8, 0.9, 77u64) { return false; }
    let mut large_capacity: Vec<usize> = Vec::new();
    i = 0;
    while i < 8 { large_capacity.push(cfg[i]); i = i + 1; }
    large_capacity[6] = 8192;
    if !compare_capacity(&prompt, &cfg, &large_capacity, &weights, &q8, 3, 0.0, 1.0, 42u64) ||
       !compare_capacity(&long_prompt, &cfg, &large_capacity, &weights, &q8, 2, 0.8, 0.9, 77u64) { return false; }
    let mut empty: Vec<usize> = Vec::new();
    if native_inference::infer_llama2_generate_q8_0(&empty, &cfg, &weights, &q8, 1, 0.0, 1.0, 1u64).is_some() { return false; }
    empty.push(4);
    if native_inference::infer_llama2_generate_q8_0(&empty, &cfg, &weights, &q8, 1, 0.0, 1.0, 1u64).is_some() ||
       native_inference::infer_llama2_generate_q8_0(&prompt, &cfg, &weights, &q8, 4, 0.0, 1.0, 1u64).is_some() ||
       native_inference::infer_llama2_generate_q8_0(&prompt, &cfg, &weights, &q8, 0, 0.0, 1.0, 1u64).is_some() ||
       native_inference::infer_llama2_generate_q8_0(&prompt, &cfg, &weights, &q8, 1, -1.0, 1.0, 1u64).is_some() ||
       native_inference::infer_llama2_generate_q8_0(&prompt, &cfg, &weights, &q8, 1, 1.0, 1.1, 1u64).is_some() { return false; }
    let zero: f64 = 0.0;
    if native_inference::infer_llama2_generate_q8_0(&prompt, &cfg, &weights, &q8, 1, zero / zero, 1.0, 1u64).is_some() ||
       native_inference::infer_llama2_generate_q8_0(&prompt, &cfg, &weights, &q8, 1, 1.0, 1.0 / zero, 1u64).is_some() { return false; }
    let mut large: Vec<usize> = Vec::new();
    large.push(8192); large.push(32); large.push(1); large.push(1);
    large.push(1); large.push(3); large.push(2048); large.push(1);
    // This layout requests two 128 MiB caches. Invalid weights must be
    // rejected before either allocation is attempted.
    let empty_weights: Vec<f64> = Vec::new();
    let empty_q8: Vec<u8> = Vec::new();
    if native_inference::infer_llama2_generate_q8_0(&prompt, &large, &empty_weights, &empty_q8, 1, 0.0, 1.0, 1u64).is_some() ||
       native_inference::infer_llama2_generate_q8_0(&prompt, &cfg, &empty_weights, &q8, 1, 0.0, 1.0, 1u64).is_some() ||
       native_inference::infer_llama2_generate_q8_0(&prompt, &cfg, &weights, &empty_q8, 1, 0.0, 1.0, 1u64).is_some() { return false; }
    q8.push(0u8);
    if native_inference::infer_llama2_generate_q8_0(&prompt, &cfg, &weights, &q8, 1, 0.0, 1.0, 1u64).is_some() { return false; }
    weights.push(0.0);
    if native_inference::infer_llama2_generate_q8_0(&prompt, &cfg, &weights, &eos_q8, 1, 0.0, 1.0, 1u64).is_some() { return false; }
    // Full configured cache exceeds the cap, but a single forwarded
    // position needs only 4096 elements per vector. Zero logits select ID 0.
    let mut huge_cfg: Vec<usize> = Vec::new();
    huge_cfg.push(32); huge_cfg.push(32); huge_cfg.push(128); huge_cfg.push(1);
    huge_cfg.push(1); huge_cfg.push(3); huge_cfg.push(8192); huge_cfg.push(1);
    let mut huge_weights: Vec<f64> = Vec::new();
    i = 0;
    while i < 925824 { huge_weights.push(0.0); i = i + 1; }
    let mut huge_q8: Vec<u8> = Vec::new();
    i = 0;
    while i < 974950 { huge_q8.push(0u8); i = i + 1; }
    let mut one: Vec<usize> = Vec::new(); one.push(0);
    match native_inference::infer_llama2_generate_q8_0(&one, &huge_cfg, &huge_weights, &huge_q8, 1, 0.0, 1.0, 1u64) {
        Some(x) => { if x.len() != 1 || x[0] != 0 { return false; } },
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
    with tempfile.TemporaryDirectory(prefix="mantle-q8-generation-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)

        # A malformed large layout should return promptly without filling caches.
        entry.write_text("""
fn main() -> i32 {
    let mut cfg: Vec<usize> = Vec::new();
    cfg.push(8192); cfg.push(32); cfg.push(1); cfg.push(1);
    cfg.push(1); cfg.push(3); cfg.push(2048); cfg.push(1);
    let mut prompt: Vec<usize> = Vec::new(); prompt.push(0);
    let weights: Vec<f64> = Vec::new(); let q8: Vec<u8> = Vec::new();
    if native_inference::infer_llama2_generate_q8_0(&prompt, &cfg, &weights, &q8, 1, 0.0, 1.0, 1u64).is_some() { 1 } else { 0 }
}
""")
        unit.write_text(bundle(entry))
        binary.unlink()
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)

        subprocess.run([str(binary)], check=True, timeout=10)
    print("Q8 generation: EOS, greedy, seeded sampling and context checks passed")


if __name__ == "__main__":
    main()
