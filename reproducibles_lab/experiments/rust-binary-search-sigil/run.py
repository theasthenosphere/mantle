#!/usr/bin/env python3
"""Compare the Sigil search port against Rust's native slice::binary_search."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

VALUES = [-100, -64, -33, -9, -1, 0, 2, 4, 7, 12, 19, 31, 64, 127, 1000]
NEEDLES = [-101, -100, -99, -64, -34, -33, -10, -9, -1, 0, 1, 4, 6,
           7, 12, 18, 19, 32, 64, 126, 127, 128, 999, 1000, 1001]
SEED_SHA = "8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("mantle", "work", "receipt"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root = args.mantle.resolve()
    seed = root / "mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed"
    if hashlib.sha256(seed.read_bytes()).hexdigest() != SEED_SHA:
        raise ValueError("unexpected seed")
    port = (root / "reproducibles_lab/experiments/rust-binary-search-sigil/search.sigil").read_text()
    values = " ".join(f"values.push({v});" for v in VALUES)
    needles = " ".join(f"needles.push({v});" for v in NEEDLES)
    sigil = port + f"""
fn main() -> i32 {{
    let mut values: Vec<i64> = Vec::new(); {values}
    let mut needles: Vec<i64> = Vec::new(); {needles}
    let mut i: usize = 0;
    while i < needles.len() {{
        println!("{{}}", binary_search(&values, needles[i])); i = i + 1;
    }}
    0
}}
"""
    rust = ("fn main() { let values: Vec<i64> = vec![" + ",".join(map(str, VALUES)) +
            "]; let needles: Vec<i64> = vec![" + ",".join(map(str, NEEDLES)) +
            ']; for n in needles { println!("{}", values.binary_search(&n).map(|i| i as i64).unwrap_or(-1)); } }')
    with tempfile.TemporaryDirectory(dir=args.work) as tmp:
        tmp = Path(tmp)
        (tmp / "test.sigil").write_text(sigil)
        (tmp / "oracle.rs").write_text(rust)
        subprocess.run(["rustc", "-O", str(tmp / "oracle.rs"), "-o", str(tmp / "oracle")], check=True)
        subprocess.run(["python3", str(root / "tools/mantle_compile.py"), str(tmp / "test.sigil"),
                        "-o", str(tmp / "native"), "--compiler", str(seed)], check=True,
                       stdout=subprocess.PIPE)
        expected = subprocess.check_output([str(tmp / "oracle")])
        actual = subprocess.check_output([str(tmp / "native")])
    if actual != expected or len(expected.splitlines()) != len(NEEDLES):
        raise ValueError("Rust and Sigil outputs differ or are incomplete")
    args.receipt.write_text(json.dumps({"status": "pass", "checks": len(NEEDLES),
        "output_sha256": hashlib.sha256(actual).hexdigest(), "seed_sha256": SEED_SHA}, indent=2) + "\n")
    print(f"Rust/Sigil binary search: {len(NEEDLES)} cases match")


if __name__ == "__main__":
    main()
