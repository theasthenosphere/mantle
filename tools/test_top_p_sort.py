#!/usr/bin/env python3
"""Check nucleus sampling on large, shuffled and tied candidate sets."""
import argparse
from pathlib import Path
import random
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec
from test_top_p_stability import sample


def source():
    rng = random.Random(616)
    shuffled = [(i - 512) / 256 for i in range(1025)]
    rng.shuffle(shuffled)
    vectors = [[(i - 512) / 256 for i in range(1025)], shuffled,
               [((i * 71) % 13) / 8 for i in range(513)]]
    checks = []
    for values in vectors:
        body = ["{", vec("x", [repr(v) for v in values])]
        for topp in (0.5, 0.95):
            for seed in (1, 42, 8248156242928091705):
                token, state = sample(values, 1.0, topp, seed)
                body.append(f"""{{
let mut state: u64 = {seed}u64;
match native_inference::infer_sample_top_p(&x, 1.0, {topp}, &mut state) {{
    Some(id) => {{ if id != {token} || state != {state}u64 {{ return false; }} }},
    None => {{ return false; }},
}}
}}""")
        body.append("}")
        checks.append("\n".join(body))
    return "fn check() -> bool {\n" + "\n".join(checks) + "\ntrue }\nfn main() -> i32 { if check() { 0 } else { 1 } }\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-nucleus-sort-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Nucleus sort: 18 seeded Python oracle comparisons passed")


if __name__ == "__main__":
    main()
