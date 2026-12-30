#!/usr/bin/env python3
"""Run named and ordinal-only exports of a compiled PE32+ DLL in MantleOS."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ubeloer_primitives.self_compiler.mom.pe_lifter import parse_pe32plus

SOURCE = """typedef long long i64;
i64 named_add(i64 a, i64 b) { return a + b; }
i64 hidden_sub(i64 a, i64 b) { return a - b; }
"""
EXPORTS = """LIBRARY ordinal_fixture
EXPORTS
    named_add @1
    hidden_sub @3 NONAME
"""


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_fixture(out: Path) -> Path:
    source, exports = out / "fixture.c", out / "fixture.def"
    obj, binary = out / "fixture.obj", out / "input.dll"
    source.write_text(SOURCE)
    exports.write_text(EXPORTS)
    subprocess.run(["clang", "--target=x86_64-pc-windows-msvc", "-O2", "-c", str(source), "-o", str(obj)],
                   check=True, timeout=30)
    subprocess.run(["lld-link", "/dll", "/noentry", "/nodefaultlib", "/machine:x64",
                    f"/def:{exports}", f"/out:{binary}", str(obj)], check=True, timeout=30)
    image = parse_pe32plus(binary.read_bytes())
    if [(e.name, e.ordinal) for e in image.exports] != [("named_add", 1), ("ordinal_3", 3)]:
        raise ValueError("compiled DLL lacks the expected named and ordinal-only exports")
    if image.imports:
        raise ValueError("fixture unexpectedly imports external functions")
    return binary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--os-root", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="new output directory")
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    report = {"passed": False, "cases": []}
    try:
        report["kernel_sha256"] = digest(args.kernel)
        binary = build_fixture(out)
        report["input_sha256"] = digest(binary)
        base = [sys.executable, str(ROOT / "tools/test_mantleos_binary_vertical.py"),
                "--os-root", str(args.os_root.resolve()), "--kernel", str(args.kernel.resolve()),
                "--input-binary", str(binary)]
        for entry, a, b, expected in (("named_add", 10, 25, 35), ("ordinal_3", 25, 10, 15),
                                      ("ordinal_3", 0x10000000C, 7, 0x100000005)):
            run = out / f"boot-{len(report['cases'])}"
            expected_hex = (expected & ((1 << 64) - 1)).to_bytes(8, "little").hex()
            command = [*base, "--input-entry", entry, f"--input-arg={a}", f"--input-arg={b}",
                       "--expect-exit", str(expected & 0xffffffff), "--expect-output-hex", expected_hex,
                       "--out", str(run)]
            proc = subprocess.run(command, capture_output=True, text=True, timeout=300)
            case = {"entry": entry, "args": [a, b], "expected": expected, "exit": proc.returncode}
            report["cases"].append(case)
            if proc.returncode:
                raise ValueError(f"guest gate failed for {entry}: {proc.stdout[-1000:]} {proc.stderr[-1000:]}")
            guest = json.loads((run / "report.json").read_text())
            artifact = run / "dropped-in.elf"
            if not (guest["passed"] and guest["shell_challenge_ok"] and guest["kernel_resumed"]
                    and guest["entry_ok"] and guest["faults"] == 0
                    and guest["kernel_sha256"] == report["kernel_sha256"]
                    and guest["observed_exit"] == expected & 0xffffffff
                    and guest["output_observed"] and guest["expected_output_hex"] == expected_hex
                    and guest["dropin"]["input_sha256"] == report["input_sha256"]
                    and guest["dropin"]["entry"] == entry
                    and guest["dropin"]["args"] == [str(a), str(b)]
                    and guest["artifact_sha256"] == digest(artifact)
                    and guest["sidecar_sha256"] == digest(run / "guest.side")):
                raise ValueError(f"guest evidence mismatch for {entry}")
            case["artifact_sha256"] = digest(artifact)
            case["report"] = str(run / "report.json")
        # The missing ordinal must fail materialization before a guest launches.
        rejected = out / "missing-ordinal"
        proc = subprocess.run([*base, "--input-entry", "ordinal_2", "--out", str(rejected)],
                              capture_output=True, text=True, timeout=30)
        failure = json.loads((rejected / "dropin-materialize.log").read_text())
        if (proc.returncode == 0 or failure.get("error_type") != "MaterializeError"
                or "Entry function 'ordinal_2' not found" not in failure.get("error", "")
                or (rejected / "dropped-in.elf").exists() or (rejected / "guest.side").exists()):
            raise ValueError("empty ordinal was not rejected before launch")
        report["missing_ordinal_rejected"] = True
        report["passed"] = True
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        report["error"] = str(exc)
    finally:
        (out / "probe-report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"passed": report["passed"], "report": str(out / "probe-report.json"),
                      "error": report.get("error")}, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
