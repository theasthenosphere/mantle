#!/usr/bin/env python3
"""Run the pinned Q4_K host comparison inside the lab scratch directory."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

p = argparse.ArgumentParser()
p.add_argument("--mantle", required=True)
p.add_argument("--work", required=True)
p.add_argument("--receipt", required=True)
a = p.parse_args()
work = Path(a.work).resolve()
source = os.environ["MANTLE_LAB_INPUT_DINNERBELL_SOURCE"]
env = dict(os.environ, TMPDIR=str(work))
env.pop("PYTHONOPTIMIZE", None)
proc = subprocess.run(
    [sys.executable, str(Path(__file__).resolve().with_name("check.py")),
     "--mantle", str(Path(a.mantle).resolve()), "--source", source],
    cwd=work, env=env, capture_output=True, text=True, timeout=240,
)
if proc.returncode:
    print(proc.stderr, file=sys.stderr)
    raise SystemExit(proc.returncode)
result = json.loads(proc.stdout)
if (result.get("status") != "pass" or result.get("blocks") != 259
        or result.get("scale_pairs") != 2072 or result.get("lanes") != 66304
        or len(result.get("output_sha256", "")) != 64):
    raise SystemExit("Unexpected Q4_K comparison receipt")
result["checks"] = result["scale_pairs"] + result["lanes"]
result["unit"] = "scale/minimum pairs and lane coefficients"
Path(a.receipt).write_text(json.dumps(result, indent=2) + "\n")
