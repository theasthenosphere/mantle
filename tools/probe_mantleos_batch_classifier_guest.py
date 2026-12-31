#!/usr/bin/env python3
"""Run three classifier passes in one bounded MantleOS process."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.build_mantleos_pinned_kernel import KERNEL_SHA256
from tools.probe_mantleos_process_start_guest import digest, validate_input
from tools.probe_mantleos_writev_guest import observed_chunks

SOURCE = ROOT / "tools/fixtures/mantleos_batch_classifier.S"
CASES = (("3", "0", "0", "0"), ("0", "1", "3", "0"),
         ("0", "0", "0", "3"), ("-1", "-3", "-3", "-2"),
         ("0", "0", "0", "0"), ("3", "0", "0"),
         ("4", "0", "0", "0"), ("-", "0", "0", "0"),
         ("01", "0", "0", "0"), ("-0", "0", "0", "0"))


def oracle(args):
    """Return the process exit and exact stdout bytes for canonical argv."""
    if len(args) != 4 or any(v not in ("-3", "-2", "-1", "0", "1", "2", "3") for v in args):
        return 9, b""
    a, b, c, d = map(int, args)
    views = ((a, b, c, d), (b, c, d, a), (-a, -b, -c, -d))
    records = [classify(view) for view in views]
    return sum(record & 255 for record in records), b"".join(
        record.to_bytes(8, "little") for record in records)


def classify(values):
    a, b, c, d = values
    h0, h1, h2 = max(0, 2*a-b), max(0, b+2*c), max(0, d-c)
    scores = (3*h0+h2, 2*h1+h0, 4*h2+h1)
    winner = max(range(3), key=lambda i: (scores[i], -i))
    packed = 40 + winner + sum(s << (8 * (i+1)) for i, s in enumerate(scores))
    return packed


def check_evidence(guest, run, kernel_hash, input_hash, argv, expected, payload):
    tail = (run / "serial.log").read_bytes()[guest["serial_before_offset"]:]
    chunks = (payload,) if payload else ()
    return bool(guest["passed"] and guest["entry_ok"] and guest["kernel_resumed"]
                and guest["shell_challenge_ok"] and guest["faults"] == 0
                and guest["observed_exit"] == expected
                and guest["kernel_sha256"] == kernel_hash
                and guest["output_observed"]
                and guest["expected_output_hex"] == payload.hex()
                and guest["dropin"]["input_sha256"] == input_hash
                and guest["dropin"]["entry"] == "_start"
                and guest["dropin"]["process_argv"] == list(argv)
                and digest(run / "dropped-in.bin") == input_hash
                and guest["artifact_sha256"] == digest(run / "dropped-in.elf")
                and guest["sidecar_sha256"] == digest(run / "guest.side")
                and observed_chunks(tail, chunks))


def run(out, os_root, kernel):
    out.mkdir(parents=True, exist_ok=False)
    report = {"passed": False, "commands": [], "cases": []}
    try:
        report.update(source_sha256=digest(SOURCE), kernel_sha256=digest(kernel))
        if report["kernel_sha256"] != KERNEL_SHA256:
            raise ValueError("kernel differs from pinned build")
        def command(argv, log):
            report["commands"].append(argv)
            with (out / log).open("wb") as f:
                subprocess.run(argv, cwd=ROOT, stdout=f, stderr=subprocess.STDOUT,
                               check=True, timeout=180)

        binary = out / "input.elf"
        clang = shutil.which("clang")
        if not clang:
            raise ValueError("clang not found")
        compiler = Path(clang).resolve()
        report["compiler_sha256"] = digest(compiler)
        report["compiler_version"] = subprocess.check_output(
            [str(compiler), "--version"], text=True, timeout=30).splitlines()[0]
        command([str(compiler), "-nostdlib", "-static", "-Wl,--build-id=none,-e,_start",
                 str(SOURCE), "-o", str(binary)], "compile.log")
        validate_input(binary.read_bytes())
        report["input_sha256"] = digest(binary)
        for i, args in enumerate(CASES):
            argv = ("fixture", *args)
            expected, payload = oracle(args)
            guest = out / f"guest-{i}"
            command(["python3", "tools/test_mantleos_binary_vertical.py",
                     "--os-root", str(os_root), "--kernel", str(kernel),
                     "--input-binary", str(binary), "--input-entry", "_start",
                     *[f"--input-process-arg={v}" for v in argv],
                     "--expect-exit", str(expected), "--expect-output-hex", payload.hex(),
                     "--out", str(guest)], f"guest-{i}.log")
            evidence = json.loads((guest / "report.json").read_text())
            if not check_evidence(evidence, guest, report["kernel_sha256"],
                                  report["input_sha256"], argv, expected, payload):
                raise ValueError(f"guest {i} evidence mismatch")
            report["cases"].append({"argv": argv, "expected_exit": expected,
                                    "output_hex": payload.hex(),
                                    "artifact_sha256": evidence["artifact_sha256"],
                                    "sidecar_sha256": evidence["sidecar_sha256"]})
        if (digest(SOURCE) != report["source_sha256"] or digest(kernel) != report["kernel_sha256"]
                or digest(binary) != report["input_sha256"] or digest(compiler) != report["compiler_sha256"]):
            raise ValueError("inputs changed during probe")
        report["passed"] = True
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        report["error"] = str(exc)
    (out / "probe-report.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("os-root", "kernel", "out"):
        p.add_argument("--" + name, required=True, type=Path)
    a = p.parse_args()
    report = run(a.out.resolve(), a.os_root.resolve(), a.kernel.resolve())
    print(json.dumps({"passed": report["passed"], "error": report.get("error")}, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
