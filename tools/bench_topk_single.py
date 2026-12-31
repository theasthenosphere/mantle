#!/usr/bin/env python3
"""Compare single-result top-k selection with a revision on synthetic score orders."""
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
    let mut i: usize = 0;
    while i < @N@ {
        let mut value: f64 = ((i * 7919) % @N@) as f64;
        if PATTERN == 1 { value = i as f64; }
        if PATTERN == 2 { value = (@N@ - i) as f64; }
        x.push(value);
        i = i + 1;
    }
    let mut rep: usize = 0;
    let mut checksum: u64 = 0;
    while rep < REPEATS {
        match native_inference::infer_top_k(&x, @K@) {
            Some(ids) => {
                i = 0;
                while i < ids.len() {
                    checksum = (checksum + ids[i] as u64) % 251;
                    i = i + 1;
                }
            },
            None => { return 255; },
        }
        rep = rep + 1;
    }
    checksum as i32
}"""


def topk(source):
    start = source.index("pub fn infer_top_k(")
    end = source.index("\n// Two dense layers", start)
    return source[start:end]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", required=True, type=Path)
    p.add_argument("--baseline", required=True)
    p.add_argument("--pairs", type=int, default=9)
    args = p.parse_args()
    if args.pairs < 2:
        p.error("at least two pairs required")
    path = "ubeloer_primitives/native_inference/inference.ub"
    old = subprocess.check_output(["git", "-C", str(ROOT), "show", f"{args.baseline}:{path}"], text=True)
    new = (ROOT / path).read_text()
    rng = random.Random(33)
    with tempfile.TemporaryDirectory(prefix="mantle-topk-binary-") as td:
        root = Path(td)
        for n, k, pattern, repeats in ((32768, 1, 0, 1024), (32768, 1, 1, 1024),
                                      (32768, 1, 2, 1024), (32768, 8, 0, 512)):
            entry = ENTRY.replace("REPEATS", str(repeats)).replace("PATTERN", str(pattern))
            entry = entry.replace("@N@", str(n)).replace("@K@", str(k))
            ep = root / "entry.ub"
            ep.write_text(entry)
            source = bundle(ep)
            def qualified(text):
                return text.replace("return infer_top_one(", "return native_inference::infer_top_one(")
            if source.count(qualified(topk(new))) != 1:
                raise SystemExit("Cannot locate top-k source")
            for label, content in (("base", source.replace(qualified(topk(new)), qualified(topk(old)))), ("new", source)):
                unit, binary = root / (label + ".ub"), root / label
                unit.write_text(content)
                subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True)
                binary.chmod(0o700)
            ratios, checksums = [], set()
            for _ in range(args.pairs):
                order = ["base", "new"]
                rng.shuffle(order)
                times = {}
                for label in order:
                    start = time.perf_counter()
                    result = subprocess.run([str(root / label)])
                    times[label] = time.perf_counter() - start
                    if not 0 <= result.returncode < 251:
                        raise SystemExit(f"{label} failed: {result.returncode}")
                    checksums.add(result.returncode)
                ratios.append(times["new"] / times["base"])
                print(n, k, pattern, order, times, flush=True)
            if len(checksums) != 1:
                raise SystemExit(f"Checksum mismatch: {checksums}")
            print(n, k, pattern, "checksum", checksums.pop(), "median new/base",
                  statistics.median(ratios), "range", (min(ratios), max(ratios)), flush=True)


if __name__ == "__main__":
    main()
