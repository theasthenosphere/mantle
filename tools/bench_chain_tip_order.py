#!/usr/bin/env python3
"""Compare synthetic chain tip comparison with a Git revision."""
import argparse
from pathlib import Path
import statistics
import subprocess
import tempfile
import time

from build_native_modules import ROOT, bundle

ENTRY = """fn main() -> i32 {
    let mut a: [u32; 8] = [0u32; 8];
    let mut b: [u32; 8] = [0u32; 8];
    b[INDEX] = 128u32;
    let mut i: u32 = 0u32;
    let mut checksum: u32 = 0u32;
    while i < 2000000u32 {
        a[INDEX] = (i * 17u32) & 255u32;
        if native_chain::chain_prefer_tip(9u64, &a, 9u64, &b) {
            checksum = (checksum + 1u32) % 251u32;
        }
        i = i + 1u32;
    }
    checksum as i32
}"""


def tip(source):
    start = source.index("pub fn chain_prefer_tip(")
    end = source.index("\n// Checkpoint wire format", start)
    return source[start:end]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", required=True, type=Path)
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--word", type=int, choices=range(8), default=7)
    args = parser.parse_args()
    path = "ubeloer_primitives/native_chain/state.ub"
    old = subprocess.check_output(["git", "-C", str(ROOT), "show", f"{args.baseline}:{path}"], text=True)
    new = (ROOT / path).read_text()
    with tempfile.TemporaryDirectory(prefix="mantle-tip-bench-") as tmp:
        root = Path(tmp)
        entry = root / "entry.ub"
        entry.write_text(ENTRY.replace("INDEX", str(args.word)))
        source = bundle(entry)
        if source.count(tip(new)) != 1:
            raise SystemExit("Cannot locate tip source")
        for label, content in (("base", source.replace(tip(new), tip(old))), ("new", source)):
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
