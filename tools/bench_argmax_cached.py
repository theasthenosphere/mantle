#!/usr/bin/env python3
"""Compare cached-score argmax with a Git revision on synthetic logits."""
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
    while i < 32768 {
        let mut v: f64 = ((i * 7919) % 32768) as f64;
        if @PATTERN@ == 1 { v = i as f64; }
        if @PATTERN@ == 2 { v = (32768 - i) as f64; }
        x.push(v); i = i + 1;
    }
    let mut rep: usize = 0;
    let mut checksum: u64 = 0;
    while rep < 512 {
        match native_inference::infer_argmax(&x) {
            Some(id) => { checksum = (checksum + id as u64) % 251; },
            None => { return 255; },
        }
        rep = rep + 1;
    }
    checksum as i32
}"""


def section(source):
    a = source.index("pub fn infer_argmax(")
    b = source.index("\n// Return the IDs", a)
    return source[a:b]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, required=True)
    p.add_argument("--baseline", required=True)
    p.add_argument("--pairs", type=int, default=9)
    args = p.parse_args()
    if args.pairs < 2:
        p.error("at least two pairs required")
    path = "ubeloer_primitives/native_inference/inference.ub"
    old = subprocess.check_output(["git", "-C", str(ROOT), "show", f"{args.baseline}:{path}"], text=True)
    new = (ROOT / path).read_text()
    rng = random.Random(36)
    with tempfile.TemporaryDirectory(prefix="mantle-argmax-cached-") as td:
        root = Path(td)
        for pattern in (0, 1, 2):
            ep = root / "entry.ub"
            ep.write_text(ENTRY.replace("@PATTERN@", str(pattern)))
            source = bundle(ep)
            if source.count(section(new)) != 1:
                raise SystemExit("Cannot locate argmax source")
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
                print(pattern, order, elapsed, flush=True)
            if len(checksums) != 1:
                raise SystemExit(f"Checksum mismatch: {checksums}")
            print(pattern, "checksum", checksums.pop(), "median new/base",
                  statistics.median(ratios), "range", (min(ratios), max(ratios)), flush=True)


if __name__ == "__main__":
    main()
