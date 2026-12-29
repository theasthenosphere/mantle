import argparse
import json
import pathlib
import shutil
import subprocess
import sys

p = argparse.ArgumentParser()
p.add_argument("--mantle", required=True)
p.add_argument("--work", required=True)
p.add_argument("--receipt", required=True)
a = p.parse_args()

w = pathlib.Path(a.work)
h = pathlib.Path(__file__).parent
shutil.copyfile(h / "check.py", w / "check.py")
subprocess.run([sys.executable, str(w / "check.py"), a.mantle, str(w)], check=True)
data = json.loads((w / "result.json").read_text())
expected_ids = [
    "historical_parse_error",
    "historical_borrow_error",
    "historical_type_error",
    "historical_unresolved_symbol",
    "unchanged_warm_fast_path",
]
assert [c["id"] for c in data["cases"]] == expected_ids, data
assert all(c["passed"] for c in data["cases"]), data
assert data["schema_version"] == 3, data
pathlib.Path(a.receipt).write_text(json.dumps({
    "status": "pass",
    "checks": len(data["cases"]),
    "schema_version": data["schema_version"],
    "cases": data["cases"],
}, indent=2))
