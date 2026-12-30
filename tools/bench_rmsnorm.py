#!/usr/bin/env python3
"""Measure complete native RMSNorm against its pre-compensation implementation."""
import argparse
import hashlib
import json
from pathlib import Path
import random
import statistics
import subprocess
import tempfile
import time

from build_native_modules import bundle

ROOT = Path(__file__).resolve().parents[1]
BASE = "da9c6fcce6983a7cfc23452eeb80d28ce8c81d12"
SOURCE = "ubeloer_primitives/native_inference/llama2.ub"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def historical_function():
    # Require the actual historical source; never silently substitute an approximation.
    raw = subprocess.check_output(["git", "-C", str(ROOT), "show", f"{BASE}:{SOURCE}"], text=True)
    start = raw.index("pub fn infer_rmsnorm(")
    end = raw.index("pub fn infer_silu(", start)
    return raw[start:end].replace("pub fn infer_rmsnorm(", "fn baseline_rmsnorm(", 1)


def entry(dim, repeats, baseline):
    call = "baseline_rmsnorm" if baseline else "native_inference::infer_rmsnorm"
    return historical_function() + f"""
fn main() -> i32 {{
    let mut x: Vec<f64> = Vec::new();
    let mut w: Vec<f64> = Vec::new();
    let mut i: usize = 0;
    while i < {dim} {{
        x.push(((i % 29) as f64 - 14.0) / 13.0);
        w.push(0.75 + ((i % 17) as f64) / 32.0);
        i = i + 1;
    }}
    let mut checksum: f64 = 0.0;
    let mut r: usize = 0;
    while r < {repeats} {{
        match {call}(&x, &w, 0, 0.00001) {{
            Some(out) => {{
                if out.len() != {dim} {{ return 1; }}
                checksum = checksum + out[r % {dim}];
            }},
            None => {{ return 2; }},
        }}
        r = r + 1;
    }}
    if checksum - checksum != 0.0 {{ return 3; }}
    println!("{{}}", checksum);
    0
}}
"""


def build(compiler, root, dim, repeats, baseline):
    tag = f"{dim}-{'old' if baseline else 'new'}"
    ent, unit, exe = (root / (tag + ext) for ext in (".ub", ".unit.ub", ".bin"))
    ent.write_text(entry(dim, repeats, baseline))
    unit.write_text(bundle(ent))
    subprocess.run([str(compiler), str(unit), str(exe)], check=True, timeout=120)
    exe.chmod(0o700)
    return exe, sha(unit.read_bytes())


def run(exe):
    start = time.perf_counter_ns()
    out = subprocess.check_output([str(exe)], text=True, timeout=120).strip()
    elapsed = time.perf_counter_ns() - start
    return elapsed / 1e6, float(out)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", required=True, type=Path)
    p.add_argument("--dims", default="64,256,1024,4096")
    p.add_argument("--elements", default=262144, type=int, help="target elements per process")
    p.add_argument("--rounds", default=7, type=int)
    args = p.parse_args()
    dims = [int(v) for v in args.dims.split(",")]
    if not dims or any(v < 1 or v > 65536 for v in dims) or not 1 <= args.elements <= 16777216 or not 3 <= args.rounds <= 50:
        p.error("dims must be 1..65536; elements 1..16777216; rounds 3..50")
    compiler = args.compiler.resolve()
    print(json.dumps({"compiler_sha256": sha(compiler.read_bytes()), "baseline_commit": BASE,
                      "baseline_function_sha256": sha(historical_function().encode()),
                      "clock": "process wall milliseconds, includes startup and allocation",
                      "rounds": args.rounds}, sort_keys=True), flush=True)
    rng = random.Random(20261230)
    scratch = Path.home() / "Workspace/scratch"
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="2026-12-30_codex_rmsnorm-bench-", dir=scratch) as tmp:
        for dim in dims:
            repeats = max(1, args.elements // dim)
            old, old_hash = build(compiler, Path(tmp), dim, repeats, True)
            new, new_hash = build(compiler, Path(tmp), dim, repeats, False)
            # Discard one warmup per executable.
            _, a = run(old)
            _, b = run(new)
            if abs(a-b) > 1e-10 * max(1.0, abs(a), abs(b)):
                raise RuntimeError(f"checksum mismatch: {a} vs {b}")
            samples = {"old": [], "new": []}
            for _ in range(args.rounds):
                order = [("old", old), ("new", new)]
                rng.shuffle(order)
                for name, exe in order:
                    ms, check = run(exe)
                    expected = a if name == "old" else b
                    if check != expected:
                        raise RuntimeError("nonrepeatable checksum")
                    samples[name].append(ms)
            old_ms = statistics.median(samples["old"])
            new_ms = statistics.median(samples["new"])
            print(json.dumps({"dim": dim, "repeats": repeats, "old_ms": samples["old"],
                              "new_ms": samples["new"], "old_median_ms": old_ms,
                              "new_median_ms": new_ms, "overhead_pct": 100*(new_ms/old_ms-1),
                              "checksums": [a, b], "unit_sha256": [old_hash, new_hash]},
                             sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
