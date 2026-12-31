#!/usr/bin/env python3
"""Run bounded signal trend as a dropped-in MantleOS guest."""
import argparse
import json
from pathlib import Path
from fractions import Fraction
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.build_mantleos_pinned_kernel import COMPILER_SHA256, KERNEL_SHA256
from tools.probe_mantleos_compiled_console_guest import digest
from tools.probe_mantleos_writev_guest import observed_chunks
from ubeloer_primitives.self_compiler.mom.elf_lifter import parse_elf64

SOURCE = ROOT / "tools/fixtures/mantleos_signal_trend.ub"
SEED = ROOT / "ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed"
# Include boundary values and out-of-range rejection.
CASES = ((1, -2, 3, 0), (-3, -3, -3, -3), (3, 3, 3, 3),
         (-3, 3, -2, 2), (0, 0, 0, 0), (-4, 0, 0, 0), (0, 0, 0, 4))


def oracle(values):
    if len(values) != 4 or any(type(v) is not int or not -3 <= v <= 3 for v in values):
        return 255
    # Solve the normal equations independently using rational arithmetic.
    mean_x = Fraction(3, 2)
    mean_y = Fraction(sum(values), 4)
    slope = sum((i - mean_x)*(v - mean_y) for i, v in enumerate(values)) / \
        sum((i - mean_x)**2 for i in range(4))
    intercept = mean_y - slope * mean_x
    error = sum((v - intercept - slope*i)**2 for i, v in enumerate(values))
    fields = (10*slope + 24, 20*intercept + 132, 400*error)
    if any(v.denominator != 1 for v in fields):
        raise ValueError("nonintegral scaled fit")
    return int(fields[0]) + 256*int(fields[1]) + 16777216*int(fields[2])



def check_extracted(path):
    image = parse_elf64(path.read_bytes())
    sections = [s for s in image.sections if s.index and s.sh_flags & 2 and s.sh_size]
    functions = [s for s in image.symbols if s.st_type == 2]
    if len(sections) != 1 or len(functions) != 1:
        raise ValueError("expected one allocated section and one function symbol")
    text, fn = sections[0], functions[0]
    if (text.name != ".text" or not text.sh_flags & 4 or fn.name != "signal_trend4"
            or fn.st_shndx != text.index or fn.st_size <= 0
            or fn.st_value < text.sh_addr
            or fn.st_size > text.sh_size - (fn.st_value - text.sh_addr)):
        raise ValueError("signal_trend4 must occupy a bounded executable text range")


def check_evidence(guest, run, kernel_hash, input_hash, values, expected):
    tail = (run / "serial.log").read_bytes()[guest["serial_before_offset"]:]
    return bool(guest["passed"] and guest["entry_ok"] and guest["kernel_resumed"]
                and guest["shell_challenge_ok"] and guest["faults"] == 0
                and guest["observed_exit"] == (expected & 0xffffffff) and guest["kernel_sha256"] == kernel_hash
                and guest["output_observed"]
                and guest["expected_output_hex"] == expected.to_bytes(8, "little").hex()
                and guest["dropin"]["input_sha256"] == input_hash
                and guest["dropin"]["entry"] == "signal_trend4"
                and guest["dropin"]["args"] == [str(v) for v in values]
                and digest(run / "dropped-in.bin") == input_hash
                and guest["artifact_sha256"] == digest(run / "dropped-in.elf")
                and guest["sidecar_sha256"] == digest(run / "guest.side")
                and observed_chunks(tail, (expected.to_bytes(8, "little"),)))


def run(out, os_root, kernel):
    out.mkdir(parents=True, exist_ok=False)
    report = {"passed": False, "commands": [], "cases": []}
    try:
        report.update(source_sha256=digest(SOURCE), compiler_sha256=digest(SEED),
                      kernel_sha256=digest(kernel))
        if report["compiler_sha256"] != COMPILER_SHA256 or report["kernel_sha256"] != KERNEL_SHA256:
            raise ValueError("compiler or kernel differs from pinned build")

        def command(argv, log):
            report["commands"].append(argv)
            with (out / log).open("wb") as f:
                subprocess.run(argv, cwd=ROOT, stdout=f, stderr=subprocess.STDOUT,
                               check=True, timeout=180)

        compiled, extracted = out / "compiled.elf", out / "signal_trend4.elf"
        command(["python3", "tools/anvil_compile.py", str(SOURCE), "-o", str(compiled),
                 "--compiler", str(SEED)], "compile.log")
        command(["objcopy", "--only-section=.text", "--strip-symbol=_start",
                 "--strip-symbol=main", str(compiled), str(extracted)], "extract.log")
        check_extracted(extracted)
        report["compiled_sha256"], report["extracted_sha256"] = digest(compiled), digest(extracted)
        for index, values in enumerate(CASES):
            expected = oracle(values)
            guest = out / f"guest-{index}"
            argv = ["python3", "tools/test_mantleos_binary_vertical.py",
                    "--os-root", str(os_root), "--kernel", str(kernel),
                    "--input-binary", str(extracted), "--input-entry", "signal_trend4",
                    *[f"--input-arg={v}" for v in values],
                    "--expect-exit", str(expected & 0xffffffff), "--expect-output-hex",
                    expected.to_bytes(8, "little").hex(),
                    "--out", str(guest)]
            command(argv, f"guest-{index}.log")
            evidence = json.loads((guest / "report.json").read_text())
            if not check_evidence(evidence, guest, report["kernel_sha256"],
                                  report["extracted_sha256"], values, expected):
                raise ValueError("guest evidence mismatch")
            report["cases"].append({"inputs": values, "expected_exit": expected & 0xffffffff,
                                    "expected_value": expected,
                                    "artifact_sha256": evidence["artifact_sha256"],
                                    "sidecar_sha256": evidence["sidecar_sha256"]})
        if (digest(SOURCE) != report["source_sha256"] or digest(SEED) != report["compiler_sha256"]
                or digest(kernel) != report["kernel_sha256"] or digest(extracted) != report["extracted_sha256"]):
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
