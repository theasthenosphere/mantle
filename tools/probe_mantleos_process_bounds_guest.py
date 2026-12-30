#!/usr/bin/env python3
"""Opt-in guest probe for bounded static process startup strings."""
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

ARGV = [f"ARG{i}" + "a" * 56 + f"A{i:03}" for i in range(8)]
ENV = [f"E{i}=x" + "b" * 56 + f"E{i:03}" for i in range(8)]


def fixture_source() -> str:
    # Independently check the beginning and end of each maximum-length string.
    lines = [".global _start", ".type _start,@function", "_start:",
             "    cmpq $8,(%rsp)", "    jne fail"]
    for offset, value in ([(8 + 8*i, value) for i, value in enumerate(ARGV)]
                          + [(80 + 8*i, value) for i, value in enumerate(ENV)]):
        first = int.from_bytes(value[:4].encode(), "little")
        last = int.from_bytes(value[-4:].encode(), "little")
        lines.extend([f"    mov {offset}(%rsp),%rsi", "    test %rsi,%rsi",
                      "    jz fail", f"    cmpl ${first},(%rsi)", "    jne fail",
                      f"    cmpl ${last},60(%rsi)", "    jne fail"])
    lines.extend(["    cmpq $0,72(%rsp)", "    jne fail",
                  "    cmpq $0,144(%rsp)", "    jne fail",
                  "    cmpq $6,152(%rsp)", "    jne fail",
                  "    cmpq $4096,160(%rsp)", "    jne fail",
                  "    cmpq $0,168(%rsp)", "    jne fail",
                  "    cmpq $0,176(%rsp)", "    jne fail",
                  "    mov 136(%rsp),%rsi", "    mov $4,%edx",
                  "    mov $1,%edi", "    mov $1,%eax", "    syscall",
                  "    cmp $4,%rax", "    jne fail", "    mov $42,%edi",
                  "    mov $60,%eax", "    syscall", "fail:",
                  "    mov $9,%edi", "    mov $60,%eax", "    syscall",
                  ".size _start,.-_start"])
    return "\n".join(lines) + "\n"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def validate_input(data: bytes) -> None:
    image = parse_elf64(data)
    if image.e_type != 2:
        raise ValueError("expected static ET_EXEC")
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phsize, phnum = struct.unpack_from("<HH", data, 54)
    if phsize != 56 or phoff + phsize * phnum > len(data):
        raise ValueError("invalid program headers")
    if any(struct.unpack_from("<I", data, phoff + i * phsize)[0] in (2, 3)
           for i in range(phnum)):
        raise ValueError("dynamic or interpreter input unsupported")
    entry = next((s for s in image.symbols if s.name == "_start"), None)
    if entry is None or entry.st_value != image.e_entry:
        raise ValueError("ELF entry must be the _start symbol")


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
        source, binary = out / "fixture.S", out / "input.elf"
        source.write_text(fixture_source())
        subprocess.run(["clang", "-nostdlib", "-static", "-Wl,-e,_start",
                        str(source), "-o", str(binary)], check=True, timeout=30)
        validate_input(binary.read_bytes())
        report["input_sha256"] = digest(binary)
        dis = subprocess.run(["objdump", "-d", str(binary)], check=True,
                             capture_output=True, text=True, timeout=30).stdout
        (out / "input.disassembly.txt").write_text(dis)
        if dis.count("syscall") != 3:
            raise ValueError("expected three source syscall sites")
        for i, oversized in enumerate((False, True)):
            run = out / f"case-{i}"
            env = ENV.copy()
            if oversized:
                env[-1] += "!"
            cmd = [sys.executable, str(ROOT / "tools/test_mantleos_binary_vertical.py"),
                   "--os-root", str(args.os_root.resolve()), "--kernel", str(args.kernel.resolve()),
                   "--input-binary", str(binary), "--input-entry", "_start",
                   "--input-process-auxv", "--expect-exit", "42",
                   "--expect-output-hex", b"E7=x".hex(), "--out", str(run)]
            cmd.extend(f"--input-process-arg={value}" for value in ARGV)
            cmd.extend(f"--input-process-env={value}" for value in env)
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
            case = {"oversized": oversized, "command": cmd, "gate_exit": proc.returncode}
            report["cases"].append(case)
            guest = json.loads((run / "report.json").read_text())
            if oversized:
                materialize = json.loads((run / "dropin-materialize.log").read_text())
                if not (proc.returncode != 0 and not guest["passed"]
                        and materialize["error_type"] == "MaterializeError"
                        and materialize["error"] == "process_env strings must be at most 64 bytes"
                        and not (run / "serial.log").exists()
                        and not (run / "dropped-in.elf").exists()):
                    raise ValueError("oversized input was not rejected before launch")
            else:
                artifact = run / "dropped-in.elf"
                case["artifact_sha256"] = digest(artifact)
                if not (proc.returncode == 0 and guest["passed"] and guest["shell_challenge_ok"]
                        and guest["kernel_resumed"] and guest["entry_ok"] and guest["faults"] == 0
                        and guest["kernel_sha256"] == report["kernel_sha256"]
                        and guest["dropin"]["input_sha256"] == report["input_sha256"]
                        and guest["dropin"]["process_argv"] == ARGV
                        and guest["dropin"]["process_env"] == ENV
                        and guest["artifact_sha256"] == digest(artifact)
                        and guest["sidecar_sha256"] == digest(run / "guest.side")
                        and guest["observed_exit"] == 42 and guest["output_observed"]):
                    raise ValueError("guest evidence mismatch")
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
