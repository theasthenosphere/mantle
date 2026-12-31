#!/usr/bin/env python3
"""Compare packed stack inference with a Git revision on synthetic inputs."""
import argparse
from pathlib import Path
import random
import re
import statistics
import subprocess
import tempfile
import time

from build_native_modules import ROOT, bundle

ENTRY = """fn main() -> i32 {
    let mut x: Vec<f64> = Vec::new();
    let mut weights: Vec<f64> = Vec::new();
    let mut i: usize = 0;
    while i < @TOKENS@ * @DIM@ {
        x.push(((i * 17 % 31) as f64 - 15.0) * 0.125);
        i = i + 1;
    }
    i = 0;
    while i < @LAYERS@ * (4 * @DIM@ * @DIM@ + 2 * @FF@ * @DIM@) {
        weights.push(((i * 13 % 29) as f64 - 14.0) * 0.03125);
        i = i + 1;
    }
    let mut rep: usize = 0;
    let mut checksum: u64 = 0;
    while rep < @REPEATS@ {
        match native_inference::infer_multihead_stack(&x, &weights, @DIM@, @HEADS@, @FF@, @LAYERS@, 0.00001) {
            Some(out) => {
                i = 0;
                while i < out.len() {
                    let mag: f64 = if out[i] < 0.0 { -out[i] } else { out[i] };
                    checksum = (checksum + (mag * 1000000.0) as u64) % 251;
                    i = i + 1;
                }
            },
            None => { return 255; },
        }
        rep = rep + 1;
    }
    checksum as i32
}"""


def section(source):
    a = source.index("pub fn infer_multihead_block(")
    b = source.index("\n// UBELQ8 v1:", a)
    return source[a:b]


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
    names = re.findall(r"\bfn\s+(\w+)\s*\(", new)
    pattern = re.compile(r"(?<![\w:])(?<!fn )\b(" + "|".join(map(re.escape, names)) + r")(?=\s*\()")
    def qualify(source):
        return pattern.sub(lambda m: "native_inference::" + m.group(1), source)

    rng = random.Random(28)
    with tempfile.TemporaryDirectory(prefix="mantle-stack-offset-") as td:
        root = Path(td)
        for tokens, dim, heads, ff, layers, repeats in (
            (1, 32, 4, 64, 8, 16), (1, 64, 4, 128, 8, 4), (4, 32, 4, 64, 4, 8)
        ):
            repeats *= args.repeat_multiplier
            entry = ENTRY
            for key, value in (("TOKENS", tokens), ("DIM", dim), ("HEADS", heads), ("FF", ff),
                               ("LAYERS", layers), ("REPEATS", repeats)):
                entry = entry.replace(f"@{key}@", str(value))
            ep = root / "entry.ub"
            ep.write_text(entry)
            source = bundle(ep)
            if source.count(qualify(section(new))) != 1:
                raise SystemExit("Cannot locate stack source")
            for label, content in (("base", source.replace(qualify(section(new)), qualify(section(old)))), ("new", source)):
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
                print(tokens, dim, heads, ff, layers, order, times, flush=True)
            if len(checksums) != 1:
                raise SystemExit(f"Checksum mismatch: {checksums}")
            print(tokens, dim, heads, ff, layers, "checksum", checksums.pop(),
                  "median new/base", statistics.median(ratios), "range", (min(ratios), max(ratios)), flush=True)


if __name__ == "__main__":
    main()
