#!/usr/bin/env python3
"""Exercise initialized and zero-filled data in one dropped-in static ELF."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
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
    mov value(%rip),%rax
    add $7,%rax
    mov %rax,value(%rip)
    mov value(%rip),%r8
    cmp %r8,%rax
    jne fail
    mov zero(%rip),%rcx
    test %rcx,%rcx
    jne fail
    mov %r8,zero(%rip)
    lea zero(%rip),%rsi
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
.data
.balign 8
value: .quad {initial}
.bss
.balign 8
zero: .skip 8
"""

LINKER = """ENTRY(_start)
PHDRS { code PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
 . = 0x04000000;
 .text : { *(.text .text.*) } :code
 . = 0x04100000;
 .data : { *(.data .data.*) } :data
 .bss : { *(.bss .bss.*) *(COMMON) } :data
 /DISCARD/ : { *(.eh_frame*) *(.note*) *(.comment*) }
}
"""


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_input(path: Path, initial: int) -> None:
    image = parse_elf64(path.read_bytes())
    data, bss = image.sections_by_name[".data"], image.sections_by_name[".bss"]
    if not (image.e_type == 2 and data.sh_addr == 0x04100000
            and data.data == struct.pack("<q", initial)
            and bss.sh_type == 8 and bss.sh_addr == data.sh_addr + 8
            and bss.sh_size == 8):
        raise ValueError("fixture lacks expected initialized data and zero-filled BSS")


def check_generated(path: Path, initial: int) -> None:
    raw = path.read_bytes()
    phoff = struct.unpack_from("<Q", raw, 32)[0]
    size, count = struct.unpack_from("<HH", raw, 54)
    if size != 56 or phoff + size * count > len(raw):
        raise ValueError("invalid generated program headers")
    for i in range(count):
        typ, flags, offset, va, _, filesz, memsz, _ = struct.unpack_from(
            "<IIQQQQQQ", raw, phoff + i * size)
        if (typ == 1 and flags == 6 and va == 0x04100000 and filesz >= 16
                and memsz >= filesz
                and raw[offset:offset + 16] == struct.pack("<qQ", initial, 0)):
            return
    raise ValueError("generated writable load lacks expected initial bytes")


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
        script = out / "fixture.ld"
        script.write_text(LINKER)
        for i, initial in enumerate((35, -17)):
            source, obj, binary = (out / f"fixture-{i}.{ext}" for ext in ("S", "o", "elf"))
            source.write_text(SOURCE.format(initial=initial))
            subprocess.run(["clang", "-c", str(source), "-o", str(obj)], check=True, timeout=30)
            subprocess.run(["ld", "-T", str(script), "-o", str(binary), str(obj)],
                           check=True, timeout=30)
            check_input(binary, initial)
            expected = ((initial + 7) & ((1 << 64) - 1)).to_bytes(8, "little")
            run = out / f"boot-{i}"
            command = [sys.executable, str(ROOT / "tools/test_mantleos_binary_vertical.py"),
                       "--os-root", str(args.os_root.resolve()), "--kernel", str(args.kernel.resolve()),
                       "--input-binary", str(binary), "--input-entry", "_start",
                       "--input-data-base", "0x04100000", "--input-process-arg=fixture",
                       "--input-process-auxv", "--expect-exit", "42",
                       "--expect-output-hex", expected.hex(), "--out", str(run)]
            proc = subprocess.run(command, capture_output=True, text=True, timeout=180)
            case = {"initial": initial, "expected_hex": expected.hex(), "command": command,
                    "input_sha256": digest(binary), "gate_exit": proc.returncode}
            report["cases"].append(case)
            if proc.returncode:
                raise ValueError(f"guest gate failed: {proc.stdout[-1000:]} {proc.stderr[-1000:]}")
            guest = json.loads((run / "report.json").read_text())
            artifact = run / "dropped-in.elf"
            check_generated(artifact, initial)
            if not (guest["passed"] and guest["kernel_resumed"] and guest["shell_challenge_ok"]
                    and guest["entry_ok"] and guest["faults"] == 0 and guest["observed_exit"] == 42
                    and guest["output_observed"] and guest["kernel_sha256"] == report["kernel_sha256"]
                    and guest["dropin"]["input_sha256"] == digest(binary)
                    and guest["artifact_sha256"] == digest(artifact)
                    and guest["sidecar_sha256"] == digest(run / "guest.side")):
                raise ValueError("guest evidence mismatch")
            case["artifact_sha256"] = digest(artifact)
        report["passed"] = True
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, struct.error) as exc:
        report["error"] = str(exc)
    finally:
        (out / "probe-report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"passed": report["passed"], "report": str(out / "probe-report.json"),
                      "error": report.get("error")}, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
