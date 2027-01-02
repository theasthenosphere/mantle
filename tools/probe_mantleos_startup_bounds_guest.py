#!/usr/bin/env python3
"""Boot the maximum supported static process startup frame in MantleOS."""
import argparse
import json
import shutil
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.build_mantleos_pinned_kernel import build as rebuild_kernel, FAT_SYSCALL_KERNEL_SHA256
from tools.probe_mantleos_compiled_console_guest import digest
from tools.probe_mantleos_writev_guest import observed_chunks
from tools.probe_mantleos_compiled_startup_guest import check_input

ARGS = ["a" * 63 + str(i) for i in range(8)]
ENV = [f"K{i}=" + "v" * 61 for i in range(8)]
RANDOM = bytes(range(16)).hex()
EXECFN = "x" * 64


def check_evidence(guest, run, kernel_hash, input_hash):
    if not isinstance(guest, dict):
        return False
    drop = guest.get("dropin", {})
    if not isinstance(drop, dict):
        return False
    serial = (run / "serial.log").read_bytes()
    offset = guest.get("serial_before_offset")
    if type(offset) is not int or not 0 <= offset <= len(serial):
        return False
    tail = serial[offset:]
    return bool(guest.get("passed") is True and guest.get("entry_ok") is True
                and guest.get("kernel_resumed") is True
                and guest.get("shell_challenge_ok") is True and guest.get("faults") == 0
                and guest.get("observed_exit") == 42 and guest.get("kernel_sha256") == kernel_hash
                and drop.get("input_sha256") == input_hash
                and digest(run / "dropped-in.bin") == input_hash
                and drop.get("process_argv") == ARGS and drop.get("process_env") == ENV
                and drop.get("process_auxv") is True and drop.get("process_image_auxv") is True
                and drop.get("process_execfn") == EXECFN and drop.get("process_random_hex") == RANDOM
                and guest.get("artifact_sha256") == digest(run / "dropped-in.elf")
                and guest.get("sidecar_sha256") == digest(run / "guest.side")
                and observed_chunks(tail, (b"BOUND",)))


def tool_version(path):
    version = subprocess.check_output([str(path), "--version"], text=True,
                                      encoding="utf-8", errors="replace", timeout=30)
    lines = version.splitlines()
    if not lines or not lines[0].strip():
        raise ValueError(f"{path.name} returned an empty version")
    return lines[0]


def run(os_root, kernel, compiler, out):
    out.mkdir(parents=True, exist_ok=False)
    report = {"passed": False, "commands": []}
    try:
        if digest(kernel) != FAT_SYSCALL_KERNEL_SHA256:
            raise ValueError("kernel differs from pinned FAT syscall build")
        receipt = rebuild_kernel(os_root, compiler, out / "kernel-build", kernel,
                                 fat_read_syscall=True)
        if not receipt["verified"]:
            raise ValueError("kernel rebuild failed: " + receipt.get("error", "unknown"))
        kernel = out / "kernel-build/kern_v22k/kernel.elf"
        source = ROOT / "tools/fixtures/mantleos_startup_bounds.c"
        elf = out / "input.elf"
        obj = out / "input.o"
        report["toolchain"] = {}
        for tool in ("clang", "ld"):
            executable = shutil.which(tool)
            if executable is None:
                raise ValueError(f"{tool} not found")
            path = Path(executable).resolve()
            report["toolchain"][tool] = {"sha256": digest(path), "version": tool_version(path)}
        report["linker_script_sha256"] = digest(ROOT / "tools/fixtures/mantleos_startup_session.ld")
        commands = [
            ["clang", "-O1", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
             "-fno-pie", "-fno-asynchronous-unwind-tables", "-mno-sse", "-mno-sse2",
             "-mno-red-zone", "-c", str(source), "-o", str(obj)],
            ["ld", "-T", str(ROOT / "tools/fixtures/mantleos_startup_session.ld"),
             "-o", str(elf), str(obj)],
        ]
        for cmd in commands:
            report["commands"].append(cmd)
            subprocess.run(cmd, check=True, timeout=30)
        check_input(elf)
        report.update(source_sha256=digest(source), input_sha256=digest(elf),
                      kernel_sha256=digest(kernel))
        guest_dir = out / "guest"
        cmd = [sys.executable, str(ROOT / "tools/test_mantleos_binary_vertical.py"),
               "--os-root", str(os_root), "--kernel", str(kernel),
               "--input-binary", str(elf), "--input-entry", "_start",
               "--input-data-base", "0x04100000",
               *[f"--input-process-arg={a}" for a in ARGS],
               *[f"--input-process-env={e}" for e in ENV],
               "--input-process-auxv", "--input-process-image-auxv",
               "--input-process-execfn=" + EXECFN, "--input-process-random-hex=" + RANDOM,
               "--expect-exit", "42", "--expect-output-hex", b"BOUND".hex(),
               "--out", str(guest_dir)]
        report["commands"].append(cmd)
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", timeout=180)
        (out / "guest.stdout").write_text(proc.stdout, encoding="utf-8")
        (out / "guest.stderr").write_text(proc.stderr, encoding="utf-8")
        if proc.returncode:
            raise ValueError(f"guest gate exit {proc.returncode}")
        guest = json.loads((guest_dir / "report.json").read_text())
        if not check_evidence(guest, guest_dir, report["kernel_sha256"], report["input_sha256"]):
            raise ValueError("guest evidence mismatch")
        report["passed"] = True
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        report["error"] = str(exc)
    (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("os-root", "kernel", "compiler", "out"):
        p.add_argument("--" + name, type=Path, required=True)
    a = p.parse_args()
    result = run(a.os_root.resolve(), a.kernel.resolve(), a.compiler.resolve(), a.out.resolve())
    print(json.dumps({"passed": result["passed"], "error": result.get("error")}))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
