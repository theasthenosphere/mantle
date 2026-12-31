#!/usr/bin/env python3
"""Compare the Sigil port with the pinned upstream C escape_value."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
SOURCE_SHA = "5d1a59e5450020991e78191fda00069503fb7936f913fd134ab7f576790845ae"
LICENSE_SHA = "6353ccfe1715f8a0e8cf973f8ef3e60d940d39e76672888d1c36f0991a8447cc"
SEED_SHA = "8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_output(output, oracle):
    if output != oracle:
        raise ValueError("compiled Sigil output differs from upstream C")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mantle", required=True, type=Path)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--receipt", required=True, type=Path)
    args = parser.parse_args()
    root = args.mantle.resolve()
    seed = root / "ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed"
    for path, expected in ((HERE / "upstream-lexer.c", SOURCE_SHA),
                           (HERE / "LICENSE.upstream", LICENSE_SHA), (seed, SEED_SHA)):
        if digest(path) != expected:
            raise ValueError(f"unexpected hash: {path}")
    source = (HERE / "upstream-lexer.c").read_text()
    match = re.search(r"^static int escape_value\(char e\) \{.*?^\}", source, re.M | re.S)
    if not match:
        raise ValueError("upstream function missing")
    wrapper = ("#include <stdio.h>\n#include <limits.h>\n"
               "_Static_assert(CHAR_BIT == 8, \"8-bit bytes required\");\n"
               + match.group() + "\nint main(void) {\n"
               "  for (int i = 0; i < 256; ++i) "
               "printf(\"%d %d\\n\", i, escape_value((char)(unsigned char)i));\n"
               "  return 0;\n}\n")
    with tempfile.TemporaryDirectory(dir=args.work) as tmp:
        tmp = Path(tmp)
        c = tmp / "oracle.c"
        c.write_text(wrapper)
        subprocess.run(["cc", "-std=c11", "-O2", str(c), "-o", str(tmp / "oracle")],
                       check=True, timeout=120)
        subprocess.run(["python3", str(root / "tools/anvil_compile.py"),
                        str(HERE / "escape.sigil"), "-o", str(tmp / "native"),
                        "--compiler", str(seed)], check=True, timeout=120)
        oracle = subprocess.check_output([str(tmp / "oracle")], timeout=30)
        native = subprocess.check_output([str(tmp / "native")], timeout=30)
        if len(oracle.splitlines()) != 256:
            raise ValueError("incomplete oracle")
        check_output(native, oracle)
        # Ensure a changed result and a truncated stream are both rejected.
        for bad in (native.replace(b"0 -1\n", b"0 0\n", 1), native[:-1]):
            if bad == native:
                raise ValueError("corruption target missing")
            try:
                check_output(bad, oracle)
            except ValueError:
                continue
            raise ValueError("corruption accepted")
    receipt = dict(status="pass", checks=256, cases=256, negative_controls=2,
                   upstream_sha256=SOURCE_SHA, seed_sha256=SEED_SHA,
                   sigil_sha256=digest(HERE / "escape.sigil"),
                   output_sha256=hashlib.sha256(native).hexdigest())
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")
    print("256/256 byte values match; 2/2 corruptions rejected")


if __name__ == "__main__":
    main()
