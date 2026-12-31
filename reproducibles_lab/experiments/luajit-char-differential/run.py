#!/usr/bin/env python3
"""Compare the Sigil character classification port with pinned LuaJIT C."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
HASHES = {
    "lj_char.c": "1be9582f89b0209f7b7b0e7f31dd4aec957e25187434cf9751198822674a7dab",
    "lj_char.h": "3b86cfeaa81c37e05dc24c0799a38fa83b74f698314df5a5084ad6d2b1a0d917",
    "COPYRIGHT": "6cda3076a8c09b31bb1f90da614ea89e7ee194589626eeac613e522849604e47",
}
SEED_SHA = "8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def compare(actual, expected):
    if actual != expected:
        raise ValueError("native output differs from upstream C")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mantle", required=True, type=Path)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--receipt", required=True, type=Path)
    args = parser.parse_args()
    root = args.mantle.resolve()
    seed = root / "mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed"
    for name, expected in HASHES.items():
        if digest((HERE / name).read_bytes()) != expected:
            raise ValueError(f"unexpected upstream hash: {name}")
    if digest(seed.read_bytes()) != SEED_SHA:
        raise ValueError("unexpected compiler seed hash")
    with tempfile.TemporaryDirectory(dir=args.work) as tmp:
        tmp = Path(tmp)
        for name in ("lj_char.c", "lj_char.h", "oracle.c"):
            shutil.copyfile(HERE / name, tmp / name)
        # Supply only LuaJIT's data declaration macros and the byte type.
        (tmp / "lj_def.h").write_text(
            "#include <stdint.h>\n#define LJ_DATA extern\n#define LJ_DATADEF\n"
        )
        subprocess.run(["cc", "-std=c11", "-O2", str(tmp / "lj_char.c"),
                        str(tmp / "oracle.c"), "-o", str(tmp / "oracle")],
                       check=True, timeout=120)
        subprocess.run(["python3", str(root / "tools/anvil_compile.py"),
                        str(HERE / "char.sigil"), "-o", str(tmp / "native"),
                        "--compiler", str(seed)], check=True, timeout=120)
        oracle = subprocess.check_output([str(tmp / "oracle")], timeout=30)
        native = subprocess.check_output([str(tmp / "native")], timeout=30)
        if len(oracle.splitlines()) != 257:
            raise ValueError("incomplete oracle")
        compare(native, oracle)
        for bad in (native.replace(b"-1 0 -1 -1\n", b"-1 1 -1 -1\n", 1), native[:-1]):
            if bad == native:
                raise ValueError("corruption target missing")
            try:
                compare(bad, oracle)
            except ValueError:
                continue
            raise ValueError("corruption accepted")
    receipt = dict(status="pass", checks=771, cases=257, fields_per_case=3,
                   negative_controls=2, upstream_sha256=HASHES,
                   seed_sha256=SEED_SHA, sigil_sha256=digest((HERE / "char.sigil").read_bytes()),
                   output_sha256=digest(native))
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")
    print("257/257 inputs match (771 values); 2/2 corruptions rejected")


if __name__ == "__main__":
    main()
