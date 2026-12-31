#!/usr/bin/env python3
"""Compare the Sigil clamp port with Rust's native i64::clamp."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

EDGES = (-(2**63) + 1, -(2**31), -256, -1, 0, 1, 256, 2**31 - 1, 2**63 - 1)
COUNT = 33 * 17 * 18 // 2 + len(EDGES) ** 2 * (len(EDGES) + 1) // 2


def literal(n):
    return f"({n}i64)"


def main():
    parser = argparse.ArgumentParser()
    for name in ("mantle", "work", "receipt"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root = args.mantle.resolve()
    seed = root / "mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed"
    expected_seed = "8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299"
    if hashlib.sha256(seed.read_bytes()).hexdigest() != expected_seed:
        raise ValueError("unexpected seed")
    port = (root / "reproducibles_lab/experiments/rust-clamp-sigil/clamp.sigil").read_text()
    edge_calls = "".join(f"    emit({x}, {lo}, {hi});\n"
                         for x in EDGES for lo in EDGES for hi in EDGES if lo <= hi)
    sigil = port + """
fn emit(x: i64, lo: i64, hi: i64) {
    println!("{} {} {} {}", x, lo, hi, clamp(x, lo, hi));
}
fn main() -> i32 {
    let mut x: i64 = -16;
    while x <= 16 {
        let mut lo: i64 = -8;
        while lo <= 8 {
            let mut hi: i64 = lo;
            while hi <= 8 { emit(x, lo, hi); hi = hi + 1; }
            lo = lo + 1;
        }
        x = x + 1;
    }
""" + edge_calls + "    0\n}\n"
    rust = """
fn emit(x: i64, lo: i64, hi: i64) { println!("{x} {lo} {hi} {}", x.clamp(lo, hi)); }
fn main() {
    for x in -16i64..=16 { for lo in -8i64..=8 { for hi in lo..=8 { emit(x, lo, hi); } } }
    let edges: [i64; 9] = [""" + ",".join(map(str, EDGES)) + """];
    for x in edges { for lo in edges { for hi in edges { if lo <= hi { emit(x, lo, hi); } } } }
}
"""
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
    if len(expected.splitlines()) != COUNT or actual != expected:
        raise ValueError("Rust and Sigil outputs differ or are incomplete")
    receipt = {"status": "pass", "checks": COUNT, "output_sha256": hashlib.sha256(actual).hexdigest(),
               "seed_sha256": expected_seed}
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")
    print(f"Rust/Sigil clamp: {COUNT} cases match")


if __name__ == "__main__":
    main()
