#!/usr/bin/env python3
"""Compare compensated attention against a Git revision on synthetic inputs."""
import argparse
from pathlib import Path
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
    while i < 2048 {
        q.push(((i * 17 % 31) as f64 - 15.0) * 0.125);
        k.push(((i * 13 % 29) as f64 - 14.0) * 0.125);
        v.push(((i * 19 % 37) as f64 - 18.0) * 0.125);
        i = i + 1;
    }
    let mut repeat: usize = 0;
    let mut checksum: u64 = 0;
    while repeat < 32 {
        match native_inference::infer_causal_attention(&q, &k, &v, 32) {
            Some(out) => {
                i = 0;
                while i < out.len() {
                    let magnitude: f64 = if out[i] < 0.0 { -out[i] } else { out[i] };
                    checksum = (checksum + (magnitude * 1000000.0) as u64) % 251;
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
    args = parser.parse_args()
    path = "ubeloer_primitives/native_inference/inference.ub"
    old = subprocess.check_output(["git", "-C", str(ROOT), "show", f"{args.baseline}:{path}"], text=True)
    new = (ROOT / path).read_text()
    module = "\n".join((ROOT / f).read_text() for f in MODULES["native_inference"])
    names = re.findall(r"\bfn\s+(\w+)\s*\(", module)
    pattern = r"(?<![\w:])(?<!fn )\b(" + "|".join(map(re.escape, names)) + r")(?=\s*\()"

    def qualify(source):
        return re.sub(pattern, lambda m: "native_inference::" + m.group(1), source)

    with tempfile.TemporaryDirectory(prefix="mantle-attention-bench-") as tmp:
        root = Path(tmp)
        entry = root / "entry.ub"
        entry.write_text(ENTRY)
        source = bundle(entry)
        if source.count(qualify(new)) != 1:
            raise SystemExit("Cannot locate inference source")
        for label, content in (("base", source.replace(qualify(new), qualify(old))), ("new", source)):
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
