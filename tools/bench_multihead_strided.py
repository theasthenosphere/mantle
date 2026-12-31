#!/usr/bin/env python3
"""Compare strided multi-head attention with per-head tensor copies."""
import argparse
from pathlib import Path
import random
import re
import statistics
import subprocess
import tempfile
import time

from build_native_modules import ROOT, MODULES, bundle

ENTRY = """fn main() -> i32 {
    let mut q: Vec<f64> = Vec::new();
    let mut k: Vec<f64> = Vec::new();
    let mut v: Vec<f64> = Vec::new();
    let mut i: usize = 0;
    while i < TOKENS * DIM {
        q.push(((i * 17 % 31) as f64 - 15.0) * 0.125);
        k.push(((i * 13 % 29) as f64 - 14.0) * 0.125);
        v.push(((i * 19 % 37) as f64 - 18.0) * 0.125);
        i = i + 1;
    }
    let mut repeat: usize = 0;
    let mut checksum: u64 = 0;
    while repeat < REPEATS {
        match native_inference::infer_multihead_causal_attention(&q, &k, &v, DIM, HEADS) {
            Some(out) => {
                i = 0;
                while i < out.len() {
                    let mag: f64 = if out[i] < 0.0 { -out[i] } else { out[i] };
                    checksum = (checksum + (mag * 1000000.0) as u64) % 251;
                    i = i + 1;
                }
            }, None => { return 255; },
        }
        repeat = repeat + 1;
    }
    checksum as i32
}"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", required=True, type=Path)
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--pairs", type=int, default=9)
    parser.add_argument("--case", choices=("wide", "medium", "context", "multihead", "manyheads", "single"), action="append")
    parser.add_argument("--repeat-multiplier", type=int, default=1)
    args = parser.parse_args()
    if args.repeat_multiplier < 1:
        parser.error("repeat multiplier must be positive")
    if args.pairs < 2:
        parser.error("pairs must be at least two")
    path = "ubeloer_primitives/native_inference/inference.ub"
    old = subprocess.check_output(["git", "-C", str(ROOT), "show", f"{args.baseline}:{path}"], text=True)
    new = (ROOT / path).read_text()
    module = "\n".join((ROOT / f).read_text() for f in MODULES["native_inference"])
    names = re.findall(r"\bfn\s+(\w+)\s*\(", module)
    pattern = r"(?<![\w:])(?<!fn )\b(" + "|".join(map(re.escape, names)) + r")(?=\s*\()"

    def qualify(source):
        return re.sub(pattern, lambda m: "native_inference::" + m.group(1), source)

    rng = random.Random(23)
    with tempfile.TemporaryDirectory(prefix="mantle-multihead-single-") as tmp:
        root = Path(tmp)
        cases = (("wide", 1, 4096, 4, 256), ("medium", 4, 1024, 8, 32),
                 ("context", 32, 64, 1, 32), ("multihead", 32, 64, 4, 32),
                 ("manyheads", 16, 256, 8, 32), ("single", 4, 1024, 1, 128))
        for name, tokens, dim, heads, repeats in cases:
            if args.case and name not in args.case:
                continue
            repeats *= args.repeat_multiplier
            entry = ENTRY.replace("TOKENS", str(tokens)).replace("DIM", str(dim))
            entry = entry.replace("HEADS", str(heads)).replace("REPEATS", str(repeats))
            ep = root / "entry.ub"
            ep.write_text(entry)
            source = bundle(ep)
            if source.count(qualify(new)) != 1:
                raise SystemExit("Cannot locate inference source")
            for label, content in (("base", source.replace(qualify(new), qualify(old))), ("new", source)):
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
                print(tokens, dim, heads, order, elapsed, flush=True)
            if len(checksums) != 1:
                raise SystemExit(f"Checksum mismatch: {checksums}")
            print(tokens, dim, heads, "checksum", checksums.pop(), "median new/base",
                  statistics.median(ratios), "range", (min(ratios), max(ratios)), flush=True)


if __name__ == "__main__":
    main()
