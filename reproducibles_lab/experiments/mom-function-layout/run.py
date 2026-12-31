"""Replay bounded function layout and default byte parity checks."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("mantle", "work", "receipt"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    manifest = json.loads((HERE / "manifest.json").read_text())
    impl = manifest["implementation"]
    if hashlib.sha256((ROOT / impl["path"]).read_bytes()).hexdigest() != impl["sha256"]:
        raise ValueError("materializer hash mismatch")
    results = []
    for script in ("measure.py", "base_parity.py"):
        p = subprocess.run([sys.executable, "-B", str(HERE / script)], cwd=args.mantle,
                           capture_output=True, text=True, check=True, timeout=120)
        results.append(p.stdout)
    rows = [json.loads(line) for line in results[0].splitlines() if line.startswith("{")]
    parity = [line for line in results[1].splitlines() if line.endswith(" PASS")]
    if len(rows) != 8 or len(parity) != 8 or "PASS: native parity" not in results[0]:
        raise ValueError("incomplete layout evidence")
    receipt = dict(status="pass", checks=8, saved_bytes=[r["saved_bytes"] for r in rows],
                   default_parity_cases=len(parity), implementation_sha256=impl["sha256"])
    args.receipt.write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
