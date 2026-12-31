#!/usr/bin/env python3
"""Compare singleton softmax and multi-element controls with a Git revision."""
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
    while i < @N@ { x.push(((i * 17 % 101) as f64) * 0.125); i = i + 1; }
    let mut rep: usize = 0;
    let mut checksum: u64 = 0;
    while rep < @REPEATS@ {
        match native_inference::infer_softmax(&x) {
            Some(out) => {
                checksum = (checksum + ((out[rep % out.len()] * 1000000000.0) as u64) % 251) % 251;
            },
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
    rng = random.Random(34)
    with tempfile.TemporaryDirectory(prefix="mantle-softmax-single-") as td:
        root = Path(td)
        for n, repeats in ((1, 200000), (8, 25000), (128, 2000)):
            ep = root / "entry.ub"
            ep.write_text(ENTRY.replace("@N@", str(n)).replace("@REPEATS@", str(repeats)))
            source = bundle(ep)
            if source.count(section(new)) != 1:
                raise SystemExit("Cannot locate softmax source")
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
                print(n, order, elapsed, flush=True)
            if len(checksums) != 1:
                raise SystemExit(f"Checksum mismatch: {checksums}")
            print(n, "checksum", checksums.pop(), "median new/base", statistics.median(ratios),
                  "range", (min(ratios), max(ratios)), flush=True)


if __name__ == "__main__":
    main()
