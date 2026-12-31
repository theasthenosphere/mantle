#!/usr/bin/env python3
"""Run the native bounded i8 projection kernel in a MantleOS classifier."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.build_mantleos_pinned_kernel import COMPILER_SHA256, KERNEL_SHA256
from tools.probe_mantleos_compiled_console_guest import digest
from tools.probe_mantleos_writev_guest import observed_chunks
from ubeloer_primitives.self_compiler.mom.elf_lifter import parse_elf64

NATIVE = ROOT / "ubeloer_primitives/native_inference/inference.ub"
SOURCE = ROOT / "tools/fixtures/mantleos_i8_classifier.ub"
SEED = ROOT / "ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed"
CASES = ((1, -2, 3, 0), (3, 0, -3, 1), (-3, 3, 0, -2), (0, 0, 0, 0),
         (-4, 0, 0, 0), (0, 0, 0, 4))


def oracle(values):
    if len(values) != 4 or any(type(v) is not int or not -3 <= v <= 3 for v in values):
        return 255
    matrix = ((2, -1, 3, 0), (-3, 2, 0, 1), (1, -2, -1, 3))
    scores = [sum(x*w for x, w in zip(values, row)) + bias
              for row, bias in zip(matrix, (1, -2, 3))]
    winner = max(range(3), key=lambda i: (scores[i], -i))
    return winner + sum((s + 128) << (8 * (i + 1)) for i, s in enumerate(scores))


def unit_source():
    source = NATIVE.read_text()
    start = source.index("pub fn infer_i8_dot4(")
    end = source.index("// Reference CPU inference operations", start)
    return "mod native_inference {\n" + source[start:end] + "\n}\n" + SOURCE.read_text()


def check_extracted(path):
    image = parse_elf64(path.read_bytes())
    sections = [s for s in image.sections if s.index and s.sh_flags & 2 and s.sh_size]
    functions = [s for s in image.symbols if s.st_type == 2]
    if len(sections) != 1 or {s.name for s in functions} != {
            "native_inference::infer_i8_dot4", "i8_classifier4"} or len(functions) != 2:
        raise ValueError("expected exactly the projection and classifier in text")
    text = sections[0]
    if text.name != ".text" or not text.sh_flags & 4:
        raise ValueError("expected executable text")
    for fn in functions:
        if (fn.st_shndx != text.index or fn.st_size <= 0 or fn.st_value < text.sh_addr
                or fn.st_size > text.sh_size - (fn.st_value - text.sh_addr)):
            raise ValueError("function outside executable text")


def check_evidence(guest, run, kernel_hash, input_hash, values, expected):
    tail = (run / "serial.log").read_bytes()[guest["serial_before_offset"]:]
    return bool(guest["passed"] and guest["entry_ok"] and guest["kernel_resumed"]
                and guest["shell_challenge_ok"] and guest["faults"] == 0
                and guest["observed_exit"] == expected and guest["kernel_sha256"] == kernel_hash
                and guest["output_observed"]
                and guest["expected_output_hex"] == expected.to_bytes(8, "little").hex()
                and guest["dropin"]["input_sha256"] == input_hash
                and guest["dropin"]["entry"] == "i8_classifier4"
                and guest["dropin"]["args"] == [str(v) for v in values]
                and digest(run / "dropped-in.bin") == input_hash
                and guest["artifact_sha256"] == digest(run / "dropped-in.elf")
                and guest["sidecar_sha256"] == digest(run / "guest.side")
                and observed_chunks(tail, (expected.to_bytes(8, "little"),)))


def run(out, os_root, kernel):
    out.mkdir(parents=True, exist_ok=False)
    report = {"passed": False, "commands": [], "cases": []}
    try:
        report.update(source_sha256=digest(SOURCE), native_sha256=digest(NATIVE),
                      compiler_sha256=digest(SEED), kernel_sha256=digest(kernel))
        if report["compiler_sha256"] != COMPILER_SHA256 or report["kernel_sha256"] != KERNEL_SHA256:
            raise ValueError("compiler or kernel differs from pinned build")

        def command(argv, log):
            report["commands"].append(argv)
            with (out / log).open("wb") as f:
                subprocess.run(argv, cwd=ROOT, stdout=f, stderr=subprocess.STDOUT,
                               check=True, timeout=180)

        unit, compiled, extracted = out / "unit.ub", out / "compiled.elf", out / "classifier.elf"
        unit.write_text(unit_source())
        command(["python3", "tools/anvil_compile.py", str(unit), "-o", str(compiled),
                 "--compiler", str(SEED)], "compile.log")
        command(["objcopy", "--only-section=.text", "--strip-symbol=_start",
                 "--strip-symbol=main", str(compiled), str(extracted)], "extract.log")
        check_extracted(extracted)
        report["unit_sha256"] = digest(unit)
        report["compiled_sha256"], report["extracted_sha256"] = digest(compiled), digest(extracted)
        for index, values in enumerate(CASES):
            expected = oracle(values)
            guest = out / f"guest-{index}"
            command(["python3", "tools/test_mantleos_binary_vertical.py",
                     "--os-root", str(os_root), "--kernel", str(kernel),
                     "--input-binary", str(extracted), "--input-entry", "i8_classifier4",
                     *[f"--input-arg={v}" for v in values], "--expect-exit", str(expected),
                     "--expect-output-hex", expected.to_bytes(8, "little").hex(),
                     "--out", str(guest)], f"guest-{index}.log")
            evidence = json.loads((guest / "report.json").read_text())
            if not check_evidence(evidence, guest, report["kernel_sha256"],
                                  report["extracted_sha256"], values, expected):
                raise ValueError("guest evidence mismatch")
            report["cases"].append({"inputs": values, "expected": expected,
                                    "artifact_sha256": evidence["artifact_sha256"],
                                    "sidecar_sha256": evidence["sidecar_sha256"]})
        if (digest(SOURCE) != report["source_sha256"] or digest(NATIVE) != report["native_sha256"]
                or digest(SEED) != report["compiler_sha256"] or digest(kernel) != report["kernel_sha256"]
                or digest(extracted) != report["extracted_sha256"] or digest(unit) != report["unit_sha256"]):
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
