#!/usr/bin/env python3
"""Compare synthetic chain checkpoint decoding with a Git revision."""
import argparse
from pathlib import Path
import statistics
import subprocess
import tempfile
import time

from build_native_modules import ROOT, bundle

ENTRY = """fn main() -> i32 {
    let mut wire: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < 4096 { wire.push(((i * 37 + 11) % 256) as u8); i = i + 1; }
    let mut repeat: usize = 0;
    let mut checksum: u64 = 0;
    while repeat < 4096 {
        i = 0;
        while i < 4096 {
            let value: u64 = native_chain::chain_read_u64(&wire, i);
            checksum = (checksum + value % 251) % 251;
            i = i + 8;
        }
        repeat = repeat + 1;
    }
    checksum as i32
}"""


def decoder(source):
    start = source.index("fn chain_read_u64(")
    end = source.index("\n// Output vectors must be empty", start)
    return source[start:end]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", required=True, type=Path)
    parser.add_argument("--baseline", required=True)
    args = parser.parse_args()
    path = "ubeloer_primitives/native_chain/state.ub"
    old = subprocess.check_output(["git", "-C", str(ROOT), "show", f"{args.baseline}:{path}"], text=True)
    new = (ROOT / path).read_text()
    with tempfile.TemporaryDirectory(prefix="mantle-decode-bench-") as tmp:
        root = Path(tmp)
        entry = root / "entry.ub"
        entry.write_text(ENTRY)
        source = bundle(entry)
        if source.count(decoder(new)) != 1:
            raise SystemExit("Cannot locate decoder source")
        for label, content in (("base", source.replace(decoder(new), decoder(old))), ("new", source)):
            unit, binary = root / (label + ".ub"), root / label
            # Expose the private decoder only in the temporary benchmark unit.
            content = content.replace("fn chain_read_u64(", "pub fn chain_read_u64(", 1)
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
