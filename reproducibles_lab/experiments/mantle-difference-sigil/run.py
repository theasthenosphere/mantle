#!/usr/bin/env python3
"""Compare the repository's difference utility with its Sigil spelling."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

CASES = [(0, 0), (0, 1), (1, 0), (1, 1), (7, 3), (3, 7),
         (1000000, 0), (0, 1000000), (1000000, 1000000)]
SEED_SHA = "8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("mantle", "work", "receipt"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root = args.mantle.resolve()
    seed = root / "mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed"
    if hashlib.sha256(seed.read_bytes()).hexdigest() != SEED_SHA:
        raise ValueError("unexpected compiler seed")
    calls = "".join(f'println!("{{}}", difference({x}, {y}));' for x, y in CASES)
    with tempfile.TemporaryDirectory(dir=args.work) as tmp:
        tmp = Path(tmp)
        for name, source, extension in (
            ("original", root / "language_release/annotated/difference.ub", ".ub"),
            ("sigil", Path(__file__).with_name("difference.sigil"), ".sigil"),
        ):
            src = tmp / (name + extension)
            src.write_text(source.read_text() + "\nfn main() -> i32 { " + calls + " 0 }\n")
            subprocess.run(["python3", str(root / "tools/mantle_compile.py"), str(src),
                            "-o", str(tmp / name), "--compiler", str(seed)],
                           check=True, stdout=subprocess.PIPE)
        expected = subprocess.check_output([str(tmp / "original")])
        actual = subprocess.check_output([str(tmp / "sigil")])
    if actual != expected or len(actual.splitlines()) != len(CASES):
        raise ValueError("Mantle and Sigil outputs differ or are incomplete")
    args.receipt.write_text(json.dumps({"status": "pass", "checks": len(CASES),
        "output_sha256": hashlib.sha256(actual).hexdigest(), "seed_sha256": SEED_SHA}, indent=2) + "\n")
    print(f"Mantle/Sigil difference: {len(CASES)} cases match")


if __name__ == "__main__":
    main()
