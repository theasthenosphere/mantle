#!/usr/bin/env python3
"""Compare isolated half decoding or packed matvec at a Git revision.

Timings include process startup. This benchmark does not measure a model.
"""
import argparse
from pathlib import Path
import re
import statistics
import subprocess
import tempfile
import time

from build_native_modules import ROOT, MODULES, bundle

DECODE = """fn main() -> i32 {
    let mut i: u32 = 0u32;
    let mut sum: u64 = 0u64;
    while i < 2000000u32 {
        let bits = (i * 17u32) & 65535u32;
        match native_inference::infer_f16_bits_to_f64(bits) {
            Some(v) => {
                let mag = if v < 0.0 { -v } else { v };
                sum = (sum + ((mag * 16777216.0) as u64) % 251) % 251;
            },
            None => { sum = (sum + 1) % 251; },
        }
        i = i + 1u32;
    }
    sum as i32
}"""
MATVEC = """fn main() -> i32 {
    let mut x: Vec<f64> = Vec::new();
    let mut w: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < 512 { x.push(((i % 17) as f64) * 0.125); i = i + 1; }
    let mut block: usize = 0;
    while block < 2048 {
        w.push((block % 256) as u8);
        w.push((32 + (block % 64)) as u8);
        i = 0;
        while i < 32 { w.push(((i * 37 + block * 19) % 256) as u8); i = i + 1; }
        block = block + 1;
    }
    let mut repeat: usize = 0;
    let mut sum: u64 = 0;
    while repeat < 512 {
        match native_inference::infer_q8_0_matmul_f64_slice(&x, &w, 0, 512, 128) {
            Some(y) => {
                i = 0;
                while i < 128 {
                    let mag = if y[i] < 0.0 { -y[i] } else { y[i] };
                    sum = (sum + (mag as u64) % 251) % 251; i = i + 1;
                }
            },
            None => { return 255; },
        }
        repeat = repeat + 1;
    }
    sum as i32
}"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--baseline", required=True)
    parser.add_argument("--workload", choices=("decode", "matvec", "quantized"), default="matvec")
    args = parser.parse_args()
    target = "ubeloer_primitives/native_inference/q8_0.ub"
    old = subprocess.check_output(["git", "-C", str(ROOT), "show", f"{args.baseline}:{target}"], text=True)
    new = (ROOT / target).read_text()
    all_source = "\n".join((ROOT / f).read_text() for f in MODULES["native_inference"])
    names = re.findall(r"\bfn\s+(\w+)\s*\(", all_source)
    pattern = r"(?<![\w:])(?<!fn )\b(" + "|".join(map(re.escape, names)) + r")(?=\s*\()"

    def qualify(source):
        return re.sub(pattern, lambda m: "native_inference::" + m.group(1), source)

    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        entry = directory / "entry.ub"
        workload = DECODE if args.workload == "decode" else MATVEC
        if args.workload == "quantized":
            workload = workload.replace("infer_q8_0_matmul_f64_slice", "infer_q8_0_matmul_slice")
        entry.write_text(workload)
        source = bundle(entry)
        if source.count(qualify(new)) != 1:
            raise SystemExit("Cannot locate bundled Q8 source")
        for label, content in (("base", source.replace(qualify(new), qualify(old))), ("new", source)):
            path = directory / (label + ".ub")
            path.write_text(content)
            subprocess.run([str(args.compiler.resolve()), str(path), str(directory / label)], check=True)
            (directory / label).chmod(0o700)
        times = {"base": [], "new": []}
        checksums = set()
        for i in range(5):
            for label in (("base", "new") if i % 2 == 0 else ("new", "base")):
                start = time.perf_counter()
                result = subprocess.run([str(directory / label)])
                times[label].append(time.perf_counter() - start)
                if not 0 <= result.returncode < 251:
                    raise SystemExit(f"{label} benchmark failed: {result.returncode}")
                checksums.add(result.returncode)
        if len(checksums) != 1:
            raise SystemExit(f"Checksum mismatch: {checksums}")
        print("checksum", next(iter(checksums)), "median seconds",
              {label: statistics.median(values) for label, values in times.items()})


if __name__ == "__main__":
    main()
