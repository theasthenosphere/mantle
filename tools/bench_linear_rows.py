#!/usr/bin/env python3
"""Compare row-index hoisting in the internal transformer projection."""
import argparse
from pathlib import Path
import random
import statistics
import subprocess
import tempfile
import time

from build_native_modules import ROOT, bundle

ENTRY = """fn main() -> i32 {
    let mut x: Vec<f64> = Vec::new();
    let mut w: Vec<f64> = Vec::new();
    let mut i: usize = 0;
    while i < TOKENS * DIM {
        x.push(((i * 17 % 31) as f64 - 15.0) * 0.125);
        i = i + 1;
    }
    i = 0;
    while i < DIM * OUT + 3 {
        w.push(((i * 23 % 101) as f64 - 50.0) * 0.125);
        i = i + 1;
    }
    let mut repeat: usize = 0;
    let mut checksum: u64 = 0;
    while repeat < REPEATS {
        let out = native_inference::infer_linear_rows(&x, &w, DIM, OUT, 3);
        i = 0;
        while i < out.len() {
            let mag: f64 = if out[i] < 0.0 { -out[i] } else { out[i] };
            checksum = (checksum + (mag * 1000.0) as u64) % 251;
            i = i + 1;
        }
        repeat = repeat + 1;
    }
    checksum as i32
}"""


def projection(source):
    start = source.index("fn infer_linear_rows(")
    end = source.index("\nfn infer_norm_rows(", start)
    return source[start:end]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", required=True, type=Path)
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--pairs", type=int, default=9)
    args = parser.parse_args()
    if args.pairs < 2:
        parser.error("pairs must be at least two")
    path = "ubeloer_primitives/native_inference/inference.ub"
    old = subprocess.check_output(["git", "-C", str(ROOT), "show", f"{args.baseline}:{path}"], text=True)
    new = (ROOT / path).read_text()
    rng = random.Random(22)
    with tempfile.TemporaryDirectory(prefix="mantle-linear-rows-") as tmp:
        root = Path(tmp)
        for tokens, dim, out, repeats in ((1, 4096, 256, 16), (8, 256, 1024, 32),
                                           (32, 256, 256, 32)):
            entry = ENTRY.replace("TOKENS", str(tokens)).replace("DIM", str(dim))
            entry = entry.replace("OUT", str(out)).replace("REPEATS", str(repeats))
            ep = root / "entry.ub"
            ep.write_text(entry)
            source = bundle(ep)
            if source.count(projection(new)) != 1:
                raise SystemExit("Cannot locate projection source")
            for label, content in (("base", source.replace(projection(new), projection(old))), ("new", source)):
                # Export only in the temporary benchmark bundle.
                content = content.replace("fn infer_linear_rows(", "pub fn infer_linear_rows(")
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
                print(tokens, dim, out, order, elapsed, flush=True)
            if len(checksums) != 1:
                raise SystemExit(f"Checksum mismatch: {checksums}")
            print(tokens, dim, out, "checksum", checksums.pop(), "median new/base",
                  statistics.median(ratios), "range", (min(ratios), max(ratios)), flush=True)


if __name__ == "__main__":
    main()
