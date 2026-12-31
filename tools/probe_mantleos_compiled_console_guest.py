#!/usr/bin/env python3
"""Boot a freestanding C console session through the dropped-in ELF path."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ubeloer_primitives.self_compiler.mom.elf_lifter import parse_elf64
from tools.probe_mantleos_writev_guest import observed_chunks

FIXTURES = ROOT / "tools/fixtures"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_input(path):
    raw = path.read_bytes()
    image = parse_elf64(raw)
    phoff = struct.unpack_from("<Q", raw, 32)[0]
    phsize, phnum = struct.unpack_from("<HH", raw, 54)
    if phsize != 56 or phnum != 2 or phoff + phsize * phnum > len(raw):
        raise ValueError("unexpected static ELF program headers")
    loads = [struct.unpack_from("<IIQQQQQQ", raw, phoff + i * phsize) for i in range(phnum)]
    if not (loads[0][0:2] == (1, 5) and loads[1][0:2] == (1, 6)
            and loads[0][3] <= image.e_entry < loads[0][3] + loads[0][6]
            and loads[1][3] == 0x04100000):
        raise ValueError("unexpected static ELF load layout")
    sections = image.sections_by_name
    data, bss = sections[".data"], sections[".bss"]
    symbols = {s.name: s.st_value for s in image.symbols}
    seed = symbols["seed"] - data.sh_addr
    if not (image.e_type == 2 and symbols["_start"] == image.e_entry
            and data.sh_addr == 0x04100000 and data.sh_type == 1
            and 0 <= seed <= len(data.data) - 4 and data.data[seed:seed + 4] == b"OS32"
            and bss.sh_type == 8 and bss.sh_size == 16 and symbols["state"] == bss.sh_addr):
        raise ValueError("unexpected static ELF data/BSS layout")


def build_input(out, commands_log):
    obj, elf = out / "session.o", out / "session.elf"
    commands = [
        ["clang", "-O1", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
         "-fno-pie", "-fno-asynchronous-unwind-tables", "-mno-sse", "-mno-sse2",
         "-mno-red-zone", "-c", str(FIXTURES / "mantleos_console_session.c"), "-o", str(obj)],
        ["ld", "-T", str(FIXTURES / "mantleos_console_session.ld"), "-o", str(elf), str(obj)],
    ]
    for command in commands:
        commands_log.append(command)
        subprocess.run(command, check=True, timeout=30)
    return elf


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("os-root", "kernel", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    report = {"passed": False, "commands": []}
    try:
        report["kernel_sha256"] = digest(args.kernel)
        elf = build_input(out, report["commands"])
        check_input(elf)
        report["input_sha256"] = digest(elf)
        run = out / "boot"
        command = [sys.executable, str(ROOT / "tools/test_mantleos_binary_vertical.py"),
                   "--os-root", str(args.os_root.resolve()), "--kernel", str(args.kernel.resolve()),
                   "--input-binary", str(elf), "--input-entry", "_start",
                   "--input-data-base", "0x04100000", "--input-process-arg=fixture",
                   "--input-process-auxv", "--expect-exit", "42", "--expect-output-hex", "4f53",
                   "--out", str(run)]
        report["commands"].append(command)
        proc = subprocess.run(command, capture_output=True, text=True, timeout=180)
        report["gate_exit"] = proc.returncode
        if proc.returncode:
            raise ValueError("guest gate failed: " + proc.stdout[-1000:] + proc.stderr[-1000:])
        guest = json.loads((run / "report.json").read_text())
        artifact = run / "dropped-in.elf"
        tail = (run / "serial.log").read_bytes()[guest["serial_before_offset"]:]
        if not (guest["passed"] and guest["kernel_resumed"] and guest["shell_challenge_ok"]
                and guest["entry_ok"] and guest["faults"] == 0 and guest["observed_exit"] == 42
                and guest["kernel_sha256"] == report["kernel_sha256"]
                and guest["dropin"]["input_sha256"] == report["input_sha256"]
                and guest["artifact_sha256"] == digest(artifact)
                and guest["sidecar_sha256"] == digest(run / "guest.side")
                and observed_chunks(tail, (b"OS", b"32", b"!"))):
            raise ValueError("compiled guest evidence mismatch")
        report["artifact_sha256"] = digest(artifact)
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
