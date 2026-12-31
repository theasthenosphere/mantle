#!/usr/bin/env python3
"""Differential test of TinyExpr's Euclidean GCD in C and Sigil."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
UPSTREAM = ROOT / "reproducibles_lab/experiments/tinyexpr-native-differential"
SEED = ROOT / "mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed"
HASHES = {
    UPSTREAM / "tinyexpr.c": "d98452135db9fbd7c233b23e66103450d785df5251067799ddf3cc6bbd96611a",
    UPSTREAM / "LICENSE": "773b6e9e22a9bde899f0c0bc4811528af95b94c7ad7820e47425e8bea222fd2d",
    SEED: "8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299",
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compare(actual, expected):
    if actual != expected:
        raise ValueError("native output differs from C oracle")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mantle", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()
    global ROOT, UPSTREAM, SEED, HASHES
    ROOT = args.mantle.resolve()
    UPSTREAM = ROOT / "reproducibles_lab/experiments/tinyexpr-native-differential"
    SEED = ROOT / "mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed"
    HASHES = {UPSTREAM / "tinyexpr.c": "d98452135db9fbd7c233b23e66103450d785df5251067799ddf3cc6bbd96611a",
              UPSTREAM / "LICENSE": "773b6e9e22a9bde899f0c0bc4811528af95b94c7ad7820e47425e8bea222fd2d",
              SEED: "8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299"}
    for path, expected in HASHES.items():
        if digest(path) != expected:
            raise ValueError(f"unexpected SHA-256: {path}")
    source = (UPSTREAM / "tinyexpr.c").read_text()
    match = re.search(r"^static unsigned long long int gcd\(.*?^\}", source, re.M | re.S)
    if not match:
        raise ValueError("upstream gcd missing")
    # Cross product of byte values and of selected full-width boundaries.
    edges = [0, 1, 2, 3, 255, 256, 65535, 65536, (1 << 32) - 1,
             1 << 32, (1 << 63) - 1, 1 << 63, (1 << 64) - 2, (1 << 64) - 1]
    c_edges = ",".join(str(n) + "ULL" for n in edges)
    sig_edges = "".join(f"    emit({a}u64, {b}u64);\n" for a in edges for b in edges)
    c = ("#include <stdio.h>\n#include <limits.h>\n"
         "_Static_assert(ULLONG_MAX == 18446744073709551615ULL, \"64-bit ULL required\");\n"
         + match.group() + "\n"
         'static void emit(unsigned long long a, unsigned long long b) { '
         'printf("%llu %llu %llu\\n", a, b, gcd(a,b)); }\n'
         "int main(void) {\n"
         "for (unsigned long long a=0;a<256;a++) for (unsigned long long b=0;b<256;b++) emit(a,b);\n"
         f"unsigned long long edges[] = {{{c_edges}}};\n"
         "for (unsigned i=0;i<sizeof(edges)/sizeof(edges[0]);i++) "
         "for (unsigned j=0;j<sizeof(edges)/sizeof(edges[0]);j++) emit(edges[i],edges[j]);\n"
         "return 0; }\n")
    sigil = ((HERE / "gcd.sigil").read_text() + """
fn emit(a: u64, b: u64) {
    println!("{} {} {}", a, b, gcd(a, b));
}
fn main() -> i32 {
    let mut a: u64 = 0;
    while a < 256 {
        let mut b: u64 = 0;
        while b < 256 {
            emit(a, b);
            b += 1;
        }
        a += 1;
    }
""" + sig_edges + "    0\n}\n")
    with tempfile.TemporaryDirectory(prefix=".gcd-test-", dir=args.work) as tmp:
        tmp = Path(tmp)
        (tmp / "oracle.c").write_text(c)
        (tmp / "test.sigil").write_text(sigil)
        subprocess.run(["cc", "-std=c11", "-O2", str(tmp / "oracle.c"), "-o", str(tmp / "oracle")], check=True)
        compile_result = subprocess.run(["python3", str(ROOT / "tools/anvil_compile.py"), str(tmp / "test.sigil"),
                                         "-o", str(tmp / "native"), "--compiler", str(SEED)],
                                        capture_output=True, text=True, timeout=120)
        if compile_result.returncode:
            raise RuntimeError(compile_result.stdout + compile_result.stderr)
        expected = subprocess.check_output([str(tmp / "oracle")], timeout=60)
        actual = subprocess.check_output([str(tmp / "native")], timeout=60)
    count = 256 * 256 + len(edges) ** 2
    if len(expected.splitlines()) != count:
        raise ValueError("incomplete C oracle")
    compare(actual, expected)
    for bad in (actual[:-1], actual.replace(b"0 0 0\n", b"0 0 1\n", 1)):
        if bad == actual:
            raise ValueError("negative control did not change output")
        try:
            compare(bad, expected)
        except ValueError:
            continue
        raise ValueError("corruption accepted")
    receipt = {"status": "pass", "checks": count, "cases": count, "negative_controls": 2,
               "output_sha256": hashlib.sha256(actual).hexdigest(),
               "sigil_sha256": digest(HERE / "gcd.sigil")}
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")
    print(f"{count}/{count} GCD cases match; 2/2 corruptions rejected")


if __name__ == "__main__":
    main()
