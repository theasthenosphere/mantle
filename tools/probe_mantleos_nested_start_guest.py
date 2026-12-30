#!/usr/bin/env python3
"""Exercise nested calls and SysV stack alignment in a dropped-in static ELF."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ubeloer_primitives.self_compiler.mom.elf_lifter import parse_elf64

SOURCE = """.global _start
.type _start,@function
.text
_start:
    mov %rsp,%rax
    and $15,%rax
    jne fail
    mov 16(%rsp),%rdi
    call outer
    test %rax,%rax
    jz fail
    sub $16,%rsp
    mov %rax,(%rsp)
    mov %rsp,%rsi
    mov $8,%edx
    mov $1,%edi
    mov $1,%eax
    syscall
    cmp $8,%rax
    jne fail
    mov $42,%edi
    mov $60,%eax
    syscall
fail:
    mov $9,%edi
    mov $60,%eax
    syscall
.size _start,.-_start
.type outer,@function
outer:
    mov %rsp,%rax
    and $15,%rax
    cmp $8,%rax
    jne bad
    sub $8,%rsp
    call inner
    add $8,%rsp
    add $1,%rax
    ret
bad:
    mov $0,%rax
    ret
.size outer,.-outer
.type inner,@function
inner:
    mov %rsp,%rax
    and $15,%rax
    cmp $8,%rax
    jne bad_inner
    mov (%rdi),%rax
    xor $0x20202020,%rax
    ret
bad_inner:
    mov $0,%rax
    ret
.size inner,.-inner
"""

def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def expected(value: str) -> bytes:
    word = int.from_bytes(value.encode("ascii"), "little")
    return (((word ^ 0x20202020) + 1) & ((1 << 64) - 1)).to_bytes(8, "little")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--os-root", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    report = {"passed": False, "cases": []}
    try:
        report["kernel_sha256"] = digest(args.kernel)
        binaries = {}
        for misaligned in (False, True):
            source, binary = (out / (str(int(misaligned)) + suffix) for suffix in (".S", ".elf"))
            text = SOURCE
            if misaligned:
                text = text.replace("    call outer\n", "    sub $8,%rsp\n    call outer\n    add $8,%rsp\n")
            source.write_text(text)
            subprocess.run(["clang", "-nostdlib", "-static", "-Wl,-e,_start",
                            str(source), "-o", str(binary)], check=True, timeout=30)
            image = parse_elf64(binary.read_bytes())
            symbols = {s.name: s.st_value for s in image.symbols}
            if image.e_type != 2 or symbols.get("_start") != image.e_entry or not {"outer", "inner"} <= symbols.keys():
                raise ValueError("fixture lacks linked static functions")
            dis = subprocess.run(["objdump", "-d", str(binary)], check=True,
                                 capture_output=True, text=True, timeout=30).stdout
            (out / (str(int(misaligned)) + ".disassembly.txt")).write_text(dis)
            if len(re.findall(r"\bcall\s", dis)) != 2:
                raise ValueError("fixture lacks two direct calls")
            binaries[misaligned] = binary
        for i, (value, misaligned) in enumerate((("ABCDEFGH", False), ("JKLM1234", False), ("ABCDEFGH", True))):
            binary = binaries[misaligned]
            output = b"" if misaligned else expected(value)
            exit_code = 9 if misaligned else 42
            run = out / f"boot-{i}"
            command = [sys.executable, str(ROOT / "tools/test_mantleos_binary_vertical.py"),
                       "--os-root", str(args.os_root.resolve()), "--kernel", str(args.kernel.resolve()),
                       "--input-binary", str(binary), "--input-entry", "_start",
                       "--input-process-arg=fixture", f"--input-process-arg={value}",
                       "--input-process-auxv", "--expect-exit", str(exit_code),
                       "--expect-output-hex", output.hex(), "--out", str(run)]
            proc = subprocess.run(command, capture_output=True, text=True, timeout=180)
            case = {"value": value, "misaligned": misaligned, "command": command,
                    "input_sha256": digest(binary), "gate_exit": proc.returncode}
            report["cases"].append(case)
            if proc.returncode:
                raise ValueError(f"guest gate failed: {proc.stdout[-1000:]} {proc.stderr[-1000:]}")
            guest = json.loads((run / "report.json").read_text())
            artifact = run / "dropped-in.elf"
            if not (guest["passed"] and guest["kernel_resumed"] and guest["shell_challenge_ok"]
                    and guest["entry_ok"] and guest["faults"] == 0 and guest["observed_exit"] == exit_code
                    and guest["output_observed"] and guest["kernel_sha256"] == report["kernel_sha256"]
                    and guest["dropin"]["input_sha256"] == digest(binary)
                    and guest["artifact_sha256"] == digest(artifact)
                    and guest["sidecar_sha256"] == digest(run / "guest.side")):
                raise ValueError("guest evidence mismatch")
            case["artifact_sha256"] = digest(artifact)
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
