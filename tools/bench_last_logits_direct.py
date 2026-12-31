#!/usr/bin/env python3
"""Compare last-token projection against a Git revision on synthetic inputs."""
import argparse
from pathlib import Path
import random
import statistics
import subprocess
import tempfile
import time

from build_native_modules import ROOT, bundle

ENTRY = """fn main() -> i32 {
    let mut h: Vec<f64> = Vec::new();
    let mut w: Vec<f64> = Vec::new();
    let mut i: usize = 0;
    while i < @TOKENS@ * @DIM@ {
        h.push(((i * 17 % 31) as f64 - 15.0) * 0.125);
        i = i + 1;
    }
    i = 0;
    while i < @VOCAB@ * @DIM@ {
        w.push(((i * 13 % 29) as f64 - 14.0) * 0.0625);
        i = i + 1;
    }
    let mut rep: usize = 0;
    let mut checksum: u64 = 0;
    while rep < @REPEATS@ {
        match native_inference::infer_last_logits(&h, &w, @DIM@) {
            Some(out) => {
                i = 0;
                while i < out.len() {
                    let mag: f64 = if out[i] < 0.0 { -out[i] } else { out[i] };
                    checksum = (checksum + (mag * 256.0) as u64) % 251;
                    i = i + 1;
                }
            },
            None => { return 255; },
        }
        rep = rep + 1;
    }
    checksum as i32
}"""


def projection(source):
    start = source.index("pub fn infer_last_logits(")
    end = source.index("\n// Multi-head causal attention", start)
    return source[start:end]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", required=True, type=Path)
    p.add_argument("--baseline", required=True)
    p.add_argument("--pairs", type=int, default=9)
    p.add_argument("--repeat-multiplier", type=int, default=1)
    args = p.parse_args()
    if args.pairs < 2 or args.repeat_multiplier < 1:
        p.error("at least two pairs and a positive repeat multiplier required")
    path = "ubeloer_primitives/native_inference/inference.ub"
    old = subprocess.check_output(["git", "-C", str(ROOT), "show", f"{args.baseline}:{path}"], text=True)
    new = (ROOT / path).read_text()
    rng = random.Random(27)
    with tempfile.TemporaryDirectory(prefix="mantle-last-logits-bench-") as td:
        root = Path(td)
        for tokens, dim, vocab, repeats in ((1, 64, 256, 128), (16, 256, 2048, 8),
                                           (4, 8, 16384, 16)):
            repeats *= args.repeat_multiplier
            entry = ENTRY
            for key, value in (("TOKENS", tokens), ("DIM", dim), ("VOCAB", vocab), ("REPEATS", repeats)):
                entry = entry.replace(f"@{key}@", str(value))
            ep = root / "entry.ub"
            ep.write_text(entry)
            source = bundle(ep)
            if source.count(projection(new)) != 1:
                raise SystemExit("Cannot locate projection source")
            for label, content in (("base", source.replace(projection(new), projection(old))), ("new", source)):
                unit, binary = root / (label + ".ub"), root / label
                unit.write_text(content)
                subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True)
                binary.chmod(0o700)
            ratios, checksums = [], set()
            for _ in range(args.pairs):
                order = ["base", "new"]
                rng.shuffle(order)
                elapsed = {}
                for label in order:
                    start = time.perf_counter()
                    result = subprocess.run([str(root / label)])
                    elapsed[label] = time.perf_counter() - start
                    if not 0 <= result.returncode < 251:
                        raise SystemExit(f"{label} failed: {result.returncode}")
                    checksums.add(result.returncode)
                ratios.append(elapsed["new"] / elapsed["base"])
                print(tokens, dim, vocab, order, elapsed, flush=True)
            if len(checksums) != 1:
                raise SystemExit(f"Checksum mismatch: {checksums}")
            print(tokens, dim, vocab, "checksum", checksums.pop(), "median new/base",
                  statistics.median(ratios), "range", (min(ratios), max(ratios)), flush=True)


if __name__ == "__main__":
    main()
