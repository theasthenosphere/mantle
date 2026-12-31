#!/usr/bin/env python3
"""Paired synthetic full-softmax timing against a Git baseline."""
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
    while i < @SIZE@ {
        let mut v: f64 = 7.0;
        if @PATTERN@ == 1 && i == @SIZE@ - 1 { v = 8.0; }
        if @PATTERN@ == 2 && i == 0 { v = 8.0; }
        x.push(v); i = i + 1;
    }
    let mut rep: usize = 0;
    let mut checksum: u64 = 0;
    while rep < @REPS@ {
        match native_inference::infer_softmax(&x) {
            Some(p) => { checksum = (checksum + ((p[0] * 10000.0) as u64)) % 251; },
            None => { return 255; },
        }
        rep = rep + 1;
    }
    checksum as i32
}"""


def section(source):
    a = source.index("pub fn infer_softmax(")
    b = source.index("\n// Return the first maximum", a)
    return source[a:b]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--compiler", type=Path, required=True)
    p.add_argument("--baseline", required=True)
    p.add_argument("--pairs", type=int, default=9)
    args = p.parse_args()
    if args.pairs < 2:
        p.error("at least two pairs required")
    path = "ubeloer_primitives/native_inference/inference.ub"
    old = subprocess.check_output(["git", "-C", str(ROOT), "show", f"{args.baseline}:{path}"], text=True)
    new = (ROOT / path).read_text()
    rng = random.Random(37)
    with tempfile.TemporaryDirectory(prefix="mantle-softmax-scan-") as td:
        root = Path(td)
        for size, reps, pattern in ((64, 32768, 0), (4096, 1024, 0),
                                    (64, 8192, 1), (64, 8192, 2)):
            ep = root / "entry.ub"
            ep.write_text(ENTRY.replace("@SIZE@", str(size)).replace("@REPS@", str(reps))
                          .replace("@PATTERN@", str(pattern)))
            source = bundle(ep)
            if source.count(section(new)) != 1:
                raise SystemExit("cannot locate softmax source")
            for label, content in (("base", source.replace(section(new), section(old))), ("new", source)):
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
                print(size, pattern, order, elapsed, flush=True)
            if len(checksums) != 1:
                raise SystemExit(f"checksum mismatch: {checksums}")
            print(size, pattern, "checksum", checksums.pop(), "median new/base",
                  statistics.median(ratios), "range", (min(ratios), max(ratios)), flush=True)


if __name__ == "__main__":
    main()
