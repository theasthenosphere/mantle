#!/usr/bin/env python3
"""Compare Q8 continuation scoring to a Git baseline on a short synthetic prefix."""
import argparse
from pathlib import Path
import random
import re
import statistics
import subprocess
import tempfile
import time

from build_native_modules import MODULES, ROOT, bundle

ENTRY = """fn main() -> i32 {
    let mut cfg: Vec<usize> = Vec::new();
    cfg.push(32); cfg.push(32); cfg.push(1); cfg.push(1);
    cfg.push(1); cfg.push(4); cfg.push(8192); cfg.push(0);
    let mut weights: Vec<f64> = Vec::new();
    let mut i: usize = 0;
    while i < 7520 { weights.push(0.0); i = i + 1; }
    let mut q8: Vec<u8> = Vec::new();
    i = 0; while i < 7752 { q8.push(0u8); i = i + 1; }
    let mut ids: Vec<usize> = Vec::new();
    ids.push(1); ids.push(3); ids.push(0); ids.push(2);
    let mut rep: usize = 0;
    let mut checksum: u64 = 0;
    while rep < 16 {
        let scores = match native_inference::infer_llama2_score_q8_0(&ids, 1, &cfg, &weights, &q8) {
            Some(x) => x, None => { return 255; },
        };
        if scores.len() != 3 { return 255; }
        checksum = (checksum + ((-scores[0] * 1000.0) as u64)) % 251;
        rep = rep + 1;
    }
    checksum as i32
}"""


def qualify(text):
    source = "\n".join((ROOT / p).read_text() for p in MODULES["native_inference"])
    functions = re.findall(r"\bfn\s+(\w+)\s*\(", source)
    pattern = r"(?<![\w:])(?<!fn )\b(" + "|".join(map(re.escape, functions)) + r")(?=\s*\()"
    return re.sub(pattern, lambda match: "native_inference::" + match.group(1), text)


def section(source):
    return source[source.index("pub fn infer_llama2_score_q8_0("):].rstrip()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, required=True)
    p.add_argument("--baseline", required=True)
    p.add_argument("--pairs", type=int, default=9)
    a = p.parse_args()
    if a.pairs < 2:
        p.error("at least two pairs required")
    path = "ubeloer_primitives/native_inference/q8_0.ub"
    old = section(subprocess.check_output(["git", "-C", str(ROOT), "show", f"{a.baseline}:{path}"], text=True))
    new = section((ROOT / path).read_text())
    rng = random.Random(43)
    with tempfile.TemporaryDirectory(prefix="mantle-q8-score-bench-") as td:
        root = Path(td)
        entry = root / "entry.ub"
        entry.write_text(ENTRY)
        source = bundle(entry)
        if source.count(qualify(new)) != 1:
            raise SystemExit("cannot locate Q8 scoring function")
        for label, body in (("base", source.replace(qualify(new), qualify(old))), ("new", source)):
            unit, binary = root / (label + ".ub"), root / label
            unit.write_text(body)
            subprocess.run([str(a.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
            binary.chmod(0o700)
        ratios, checksums = [], set()
        for _ in range(a.pairs):
            order = ["base", "new"]
            rng.shuffle(order)
            times = {}
            for label in order:
                start = time.perf_counter()
                result = subprocess.run([str(root / label)], timeout=120)
                times[label] = time.perf_counter() - start
                if not 0 <= result.returncode < 251:
                    raise SystemExit(f"{label} failed: {result.returncode}")
                checksums.add(result.returncode)
            ratios.append(times["new"] / times["base"])
            print(order, times, flush=True)
        if len(checksums) != 1:
            raise SystemExit(f"checksum mismatch: {checksums}")
        print("checksum", checksums.pop(), "median new/base", statistics.median(ratios),
              "range", (min(ratios), max(ratios)))


if __name__ == "__main__":
    main()
