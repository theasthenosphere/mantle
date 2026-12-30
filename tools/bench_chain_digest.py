#!/usr/bin/env python3
"""Compare synthetic chain digest decoding with a Git revision."""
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
    let mut checksum: u32 = 0u32;
    while repeat < 2048 {
        i = 0;
        while i < 4096 {
            let words = native_chain::chain_replay_words(&wire, i);
            checksum = (checksum + words[repeat % 8] % 251u32) % 251u32;
            i = i + 32;
        }
        repeat = repeat + 1;
    }
    checksum as i32
}"""


def decoder(source):
    start = source.index("fn chain_replay_words(")
    end = source.index("\n// Replay 1..64", start)
    return source[start:end]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", required=True, type=Path)
    parser.add_argument("--baseline", required=True)
    args = parser.parse_args()
    path = "ubeloer_primitives/native_chain/state.ub"
    old = subprocess.check_output(["git", "-C", str(ROOT), "show", f"{args.baseline}:{path}"], text=True)
    new = (ROOT / path).read_text()
    with tempfile.TemporaryDirectory(prefix="mantle-digest-bench-") as tmp:
        root = Path(tmp)
        entry = root / "entry.ub"
        entry.write_text(ENTRY)
        source = bundle(entry)
        if source.count(decoder(new)) != 1:
            raise SystemExit("Cannot locate decoder source")
        for label, content in (("base", source.replace(decoder(new), decoder(old))), ("new", source)):
            unit, binary = root / (label + ".ub"), root / label
            # Expose the private decoder only in the temporary benchmark unit.
            content = content.replace("fn chain_replay_words(", "pub fn chain_replay_words(", 1)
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
