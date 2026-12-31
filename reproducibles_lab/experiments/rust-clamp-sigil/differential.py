"""Independent differential oracle for the Rust clamp -> Sigil conversion."""
from pathlib import Path
import subprocess

ROOT = Path(__file__).parent
OUT = ROOT / "clamp.native"
cases = [(-20, -10, 10), (-10, -10, 10), (0, -10, 10), (10, -10, 10), (20, -10, 10)]
expected = [str(max(low, min(x, high))) for x, low, high in cases]
subprocess.run(
    ["python3", "tools/mantle_compile.py", str(ROOT / "clamp.sigil"), "-o", str(OUT), "--force"],
    check=True,
    stdout=subprocess.PIPE,
    text=True,
)
actual = subprocess.run([str(OUT)], check=True, capture_output=True, text=True).stdout.splitlines()
assert actual == expected, {"expected": expected, "actual": actual}
print(f"PASS cases={len(cases)} expected={expected}")
