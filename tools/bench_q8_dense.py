#!/usr/bin/env python3
"""Compare Q8 dense matvec against a Git revision on synthetic shapes."""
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
    let mut x: Vec<f64> = Vec::new();
    let mut bias: Vec<f64> = Vec::new();
    let mut blob: Vec<u8> = Vec::new();
    blob.push(85u8); blob.push(66u8); blob.push(69u8); blob.push(76u8);
    blob.push(81u8); blob.push(56u8); blob.push(0u8); blob.push(1u8);
    blob.push(0u8); blob.push(0u8); blob.push(ROWS / 256u8); blob.push(ROWS_LOW);
    blob.push(0u8); blob.push(0u8); blob.push(COLS_HIGH); blob.push(COLS_LOW);
    blob.push(0u8); blob.push(0u8); blob.push(0u8); blob.push(127u8);
    let mut i: usize = 0;
    while i < COLS {
        x.push(((i * 17 % 31) as f64 - 15.0) * 0.125);
        i = i + 1;
    }
    i = 0;
    while i < ROWS {
        bias.push((i % 7) as f64 * 0.125);
        i = i + 1;
    }
    i = 0;
    while i < ROWS * COLS {
        blob.push(((i * 23 + 7) % 256) as u8);
        i = i + 1;
    }
    let mut repeat: usize = 0;
    let mut checksum: u64 = 0;
    while repeat < REPEATS {
        match native_inference::infer_q8_dense(&x, &blob, &bias) {
            Some(out) => {
                i = 0;
                while i < out.len() {
                    let mag: f64 = if out[i] < 0.0 { -out[i] } else { out[i] };
                    checksum = (checksum + (mag * 1000.0) as u64) % 251;
                    i = i + 1;
                }
            },
            None => { return 255; },
        }
        repeat = repeat + 1;
    }
    checksum as i32
}"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", required=True, type=Path)
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--pairs", type=int, default=7)
    args = parser.parse_args()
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

    rng = random.Random(19)
    with tempfile.TemporaryDirectory(prefix="mantle-q8-dense-bench-") as tmp:
        root = Path(tmp)
        for rows, cols, repeats in ((1, 4096, 4096), (256, 512, 128), (1024, 256, 64)):
            entry = ENTRY.replace("ROWS / 256u8", f"{rows // 256}u8")
            entry = entry.replace("ROWS_LOW", f"{rows % 256}u8")
            entry = entry.replace("COLS_HIGH", f"{cols // 256}u8").replace("COLS_LOW", f"{cols % 256}u8")
            entry = entry.replace("ROWS", str(rows)).replace("COLS", str(cols)).replace("REPEATS", str(repeats))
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
                print(rows, cols, "order", order, "seconds", elapsed, flush=True)
            if len(checksums) != 1:
                raise SystemExit(f"Checksum mismatch: {checksums}")
            print(rows, cols, "checksum", checksums.pop(), "median new/base",
                  statistics.median(ratios), "range", (min(ratios), max(ratios)), flush=True)


if __name__ == "__main__":
    main()
