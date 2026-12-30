#!/usr/bin/env python3
"""Compare synthetic softmax at a Git revision. Timings include process startup."""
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
    while i < 8192 {
        let v: f64 = ((i * 17) % 101) as f64;
        if TAIL && i % 2 == 0 { x.push(-701.0 - v * 0.4); }
        else { x.push(-v * 0.1); }
        i = i + 1;
    }
    let mut repeat: usize = 0;
    let mut checksum: u64 = 0;
    while repeat < 100 {
        match native_inference::infer_softmax(&x) {
            Some(out) => {
                i = 0;
                while i < out.len() {
                    checksum = (checksum + ((out[i] * 1000000000.0) as u64) % 251) % 251;
                    i = i + 1;
                }
            },
            None => { return 255; },
        }
        repeat = repeat + 1;
    }
    checksum as i32
}"""


def softmax(source):
    start = source.index("pub fn infer_softmax(")
    end = source.index("\n// Return the first maximum", start)
    return source[start:end]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", required=True, type=Path)
    parser.add_argument("--baseline", required=True)
    args = parser.parse_args()
    path = "ubeloer_primitives/native_inference/inference.ub"
    old = subprocess.check_output(["git", "-C", str(ROOT), "show", f"{args.baseline}:{path}"], text=True)
    new = (ROOT / path).read_text()
    with tempfile.TemporaryDirectory(prefix="mantle-softmax-bench-") as tmp:
        root = Path(tmp)
        for tail in (False, True):
            entry = root / "entry.ub"
            entry.write_text(ENTRY.replace("TAIL", "true" if tail else "false"))
            source = bundle(entry)
            if source.count(softmax(new)) != 1:
                raise SystemExit("Cannot locate softmax source")
            for label, content in (("base", source.replace(softmax(new), softmax(old))), ("new", source)):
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
            print("tail", tail, "checksum", checksums.pop(), "median seconds",
                  {k: statistics.median(v) for k, v in times.items()}, flush=True)


if __name__ == "__main__":
    main()
