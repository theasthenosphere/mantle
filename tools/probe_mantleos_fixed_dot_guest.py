#!/usr/bin/env python3
"""Compile a bounded Sigil linear score, lift it, and run it in MantleOS."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.probe_mantleos_compiled_console_guest import digest
from tools.build_mantleos_pinned_kernel import COMPILER_SHA256, KERNEL_SHA256
from ubeloer_primitives.self_compiler.mom.elf_lifter import parse_elf64

SOURCE = ROOT / "tools/fixtures/mantleos_fixed_dot.ub"
SEED = ROOT / "ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed"
CASES = ((1, 2, 3, 4), (2, 1, 0, 4))


def score(values):
    a, b, c, d = values
    return a * 3 - b * 2 + c * 5 + d * 7


def check_extracted(path):
    image = parse_elf64(path.read_bytes())
    sections = [s for s in image.sections if s.index and s.sh_flags & 2 and s.sh_size]
    functions = [s for s in image.symbols if s.st_type == 2]
    if len(sections) != 1 or len(functions) != 1:
        raise ValueError("expected one allocated section and one function symbol")
    text, fn = sections[0], functions[0]
    if (text.name != ".text" or not text.sh_flags & 4 or fn.name != "dot4"
            or fn.st_shndx != text.index or fn.st_size <= 0
            or fn.st_value < text.sh_addr
            or fn.st_size > text.sh_size - (fn.st_value - text.sh_addr)):
        raise ValueError("dot4 must occupy a bounded range in executable text")



def run(out, os_root, kernel):
    out.mkdir(parents=True, exist_ok=False)
    report = {"passed": False, "commands": [], "cases": [],
              "source_sha256": digest(SOURCE), "compiler_sha256": digest(SEED),
              "kernel_sha256": digest(kernel)}
    if report["compiler_sha256"] != COMPILER_SHA256 or report["kernel_sha256"] != KERNEL_SHA256:
        raise ValueError("compiler or kernel differs from pinned build")
    def command(argv, log):
        report["commands"].append(argv)
        with (out / log).open("wb") as f:
            subprocess.run(argv, cwd=ROOT, stdout=f, stderr=subprocess.STDOUT,
                           check=True, timeout=180)
    try:
        compiled, extracted = out / "compiled.elf", out / "dot4.elf"
        command(["python3", "tools/anvil_compile.py", str(SOURCE), "-o", str(compiled),
                 "--compiler", str(SEED)], "compile.log")
        command(["objcopy", "--only-section=.text", "--strip-symbol=_start",
                 "--strip-symbol=main", str(compiled), str(extracted)], "extract.log")
        check_extracted(extracted)
        report["compiled_sha256"] = digest(compiled)
        report["extracted_sha256"] = digest(extracted)
        for index, values in enumerate(CASES):
            expected = score(values)
            guest = out / f"guest-{index}"
            argv = ["python3", "tools/test_mantleos_binary_vertical.py",
                    "--os-root", str(os_root), "--kernel", str(kernel),
                    "--input-binary", str(extracted), "--input-entry", "dot4",
                    *[f"--input-arg={v}" for v in values],
                    "--expect-exit", str(expected), "--expect-output-hex", "",
                    "--out", str(guest)]
            command(argv, f"guest-{index}.log")
            evidence = json.loads((guest / "report.json").read_text())
            if not (evidence["passed"] and evidence["kernel_resumed"]
                    and evidence["shell_challenge_ok"] and evidence["faults"] == 0
                    and evidence["observed_exit"] == expected
                    and evidence["kernel_sha256"] == report["kernel_sha256"]
                    and evidence["dropin"]["input_sha256"] == report["extracted_sha256"]):
                raise ValueError("guest evidence mismatch")
            report["cases"].append({"inputs": values, "expected": expected,
                                    "artifact_sha256": evidence["artifact_sha256"]})
        if digest(SOURCE) != report["source_sha256"] or digest(SEED) != report["compiler_sha256"] or digest(kernel) != report["kernel_sha256"]:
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
