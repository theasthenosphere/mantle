#!/usr/bin/env python3
"""Compare synthetic top-k inference with a Git revision."""
import argparse
from pathlib import Path
import statistics
import subprocess
import tempfile
import time

from build_native_modules import ROOT, bundle

ENTRY = """fn main() -> i32 {
    let mut x: Vec<f64> = Vec::new();
    let mut i: usize = 0;
    while i < 32768 {
        x.push(((i * 7919) % 32749) as f64 * 0.125);
        i = i + 1;
    }
    let mut repeat: usize = 0;
    let mut checksum: u64 = 0;
    while repeat < 256 {
        match native_inference::infer_top_k(&x, K) {
            Some(ids) => {
                i = 0;
                while i < ids.len() {
                    checksum = (checksum + ids[i] as u64) % 251;
                    i = i + 1;
                }
            },
            None => { return 255; },
        }
        repeat = repeat + 1;
    }
    checksum as i32
}"""


def topk(source):
    start = source.index("pub fn infer_top_k(")
    end = source.index("\n// Two dense layers", start)
    return source[start:end]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", required=True, type=Path)
    parser.add_argument("--baseline", required=True)
    args = parser.parse_args()
    path = "ubeloer_primitives/native_inference/inference.ub"
    old = subprocess.check_output(["git", "-C", str(ROOT), "show", f"{args.baseline}:{path}"], text=True)
    new = (ROOT / path).read_text()
    with tempfile.TemporaryDirectory(prefix="mantle-topk-bench-") as tmp:
        root = Path(tmp)
        entry = root / "entry.ub"
        entry.write_text(ENTRY.replace("K)", "32)"))
        source = bundle(entry)
        if source.count(topk(new)) != 1:
            raise SystemExit("Cannot locate top-k source")
        for label, content in (("base", source.replace(topk(new), topk(old))), ("new", source)):
            unit, binary = root / (label + ".ub"), root / label
            unit.write_text(content)
            subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True)
            binary.chmod(0o700)
        times = {"base": [], "new": []}
        checksums = set()
        for i in range(5):
            for label in (("base", "new") if i % 2 == 0 else ("new", "base")):
                start = time.perf_counter()
                result = subprocess.run([str(root / label)])
                times[label].append(time.perf_counter() - start)
                if not 0 <= result.returncode < 251:
                    raise SystemExit(f"{label} failed: {result.returncode}")
                checksums.add(result.returncode)
        if len(checksums) != 1:
            raise SystemExit(f"Checksum mismatch: {checksums}")
        print("checksum", checksums.pop(), "median seconds",
              {k: statistics.median(v) for k, v in times.items()})


if __name__ == "__main__":
    main()
