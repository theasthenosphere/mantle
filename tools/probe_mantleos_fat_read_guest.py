#!/usr/bin/env python3
"""Exercise the bounded FAT read syscall from a disk-loaded native guest."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.build_mantleos_pinned_kernel import FAT_SYSCALL_KERNEL_SHA256
from tools.probe_mantleos_compiled_console_guest import digest
from tools.probe_mantleos_fat_exec_guest import fat32_first_sector, wait_for_shell, write_read_fault_config
from tools.probe_mantleos_respawn_guest import validate_output_path
from tools.test_mantleos_binary_vertical import (
    QMP, evaluate_guest_evidence, guest_run_done, shell_liveness_challenge,
    validate_elf_admission, verify_os_inputs, wait_for, wait_for_kernel_resume,
)

ASM = ROOT / "tools/fixtures/mantleos_fat_read.S"
LINK = ROOT / "tools/fixtures/mantleos_fat_read.ld"
FILES = {"MODEL.BIN": bytes(range(40)), "SMALL.BIN": b"xyz",
         "EMPTY.BIN": b"", "BIG.BIN": bytes(range(256)) * 4}


def evidence(tail, entry):
    launch = b"\n> run app.elf\n"
    if tail.count(launch) != 1 or b"F V=" in tail:
        return False
    rest = tail.partition(launch)[2]
    output, marker, _ = rest.partition(b"SP E=")
    # The injected second-sector failure can emit the AHCI status line.
    pattern = rb"[.!]*EF [0-9A-Fa-f]{8}" + bytes([10]) + rb"[.!]*FAT30_OK[.!]*"
    if not marker or re.fullmatch(pattern, output) is None:
        return False
    flat = tail.translate(None, b".!")
    if len(re.findall(rb"SP E=[0-9A-Fa-f]+ X=[0-9A-Fa-f]+ K=1", flat)) != 1:
        return False
    return bool(evaluate_guest_evidence(b"", tail, b"FAT30_OK", 42, entry)["passed"])


def run(out, os_root, kernel):
    validate_output_path(out)
    out.mkdir(parents=True, exist_ok=False)
    report = {"passed": False, "commands": []}
    proc = client = err = None
    try:
        report["kernel_sha256"] = digest(kernel)
        if report["kernel_sha256"] != FAT_SYSCALL_KERNEL_SHA256:
            raise ValueError("kernel differs from pinned FAT syscall build")
        report["kernel_inputs_manifest"], _ = verify_os_inputs(os_root)
        report["assembly_sha256"], report["linker_sha256"] = digest(ASM), digest(LINK)

        def command(argv, log):
            report["commands"].append(argv)
            with (out / log).open("wb") as f:
                subprocess.run(argv, stdout=f, stderr=subprocess.STDOUT, check=True, timeout=120)

        obj, elf = out / "fixture.o", out / "app.elf"
        command(["as", "--64", str(ASM), "-o", str(obj)], "assemble.log")
        command(["ld", "-T", str(LINK), "-o", str(elf), str(obj)], "link.log")
        entry = int(validate_elf_admission(elf.read_bytes())["entry"])
        report["elf_sha256"] = digest(elf)
        image = out / "disk.img"
        with image.open("xb") as f:
            f.truncate(64 * 1024 * 1024)
        command(["mkfs.vfat", "-F", "32", str(image)], "mkfs.log")
        command(["mcopy", "-i", str(image), str(elf), "::APP.ELF"], "app-copy.log")
        for name, data in FILES.items():
            src = out / name
            src.write_bytes(data)
            command(["mcopy", "-i", str(image), str(src), "::" + name], name + "-copy.log")
            readback = out / (name + ".readback")
            command(["mcopy", "-i", str(image), "::" + name, str(readback)], name + "-readback.log")
            if readback.read_bytes() != data:
                raise ValueError("FAT readback differs")
        command(["mmd", "-i", str(image), "::DIR"], "mkdir.log")
        sector = fat32_first_sector(image, b"BIG     BIN")
        with image.open("rb") as f:
            f.seek(sector * 512)
            if f.read(1024) != FILES["BIG.BIN"]:
                raise ValueError("BIG.BIN is not contiguous at the fault sector")
        config = out / "read-fault.conf"
        write_read_fault_config(config, sector + 1)
        report.update(fault_sector=sector + 1, fault_config_sha256=digest(config),
                      disk_sha256=digest(image))
        serial, sock = out / "serial.log", out / "q.sock"
        kvm = os.access("/dev/kvm", os.W_OK)
        cmd = ["qemu-system-x86_64", "-machine", "q35", "-accel", "kvm" if kvm else "tcg",
               "-cpu", "Skylake-Client" if kvm else "qemu64", "-m", "512",
               "-display", "none", "-vga", "std", "-no-reboot", "-kernel", str(kernel),
               "-drive", f"id=d0,file=blkdebug:{config}:{image},if=none,format=raw,rerror=report",
               "-device", "ide-hd,drive=d0,bus=ide.0", "-serial", f"file:{serial}",
               "-qmp", f"unix:{sock},server=on,wait=off"]
        report["qemu_command"] = cmd
        err = (out / "qemu.err").open("wb")
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=err, start_new_session=True)
        wait_for_shell(proc, serial)
        client = QMP(sock)
        client.key("f9")
        ok, _, _, _ = shell_liveness_challenge(client, serial, 20)
        if not ok:
            raise ValueError("initial shell challenge failed")
        before = serial.stat().st_size
        client.type_text("fatinit")
        data = wait_for(proc, serial, lambda b: b"FA OK" in b[before:] or b"FA ER" in b[before:],
                        30, "FAT mount")
        if b"\n> fatinit\n" not in data[before:] or b"FA OK" not in data[before:]:
            raise ValueError("FAT mount failed")
        before = serial.stat().st_size
        client.type_text("run app.elf")
        data = wait_for(proc, serial, lambda b: guest_run_done(b[before:]), 30, "native guest exit")
        if not evidence(data[before:], entry):
            raise ValueError("native guest assertion or exit failed")
        resumed, state, error = wait_for_kernel_resume(client, 5)
        if not resumed:
            raise ValueError("kernel resume failed: " + error)
        ok, nonce, _, challenge = shell_liveness_challenge(client, serial, 20)
        tail = serial.read_bytes()[before:]
        if not ok or not evidence(tail, entry) or b"F V=" in serial.read_bytes():
            raise ValueError("guest evidence or shell recovery failed")
        if digest(image) != report["disk_sha256"] or digest(kernel) != FAT_SYSCALL_KERNEL_SHA256:
            raise ValueError("kernel or disk changed")
        if digest(ASM) != report["assembly_sha256"] or digest(LINK) != report["linker_sha256"]:
            raise ValueError("fixture changed")
        report.update(passed=True, entry=entry, serial_before=before, kernel_state=state,
                      challenge_nonce=nonce, challenge_state=challenge,
                      serial_sha256=hashlib.sha256(tail).hexdigest())
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as exc:
        report["error"] = str(exc)
    finally:
        if client is not None:
            client.close()
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
                proc.wait(timeout=5)
            except ProcessLookupError:
                pass
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=5)
        if err is not None:
            err.close()
        (out / "probe-report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("os-root", "kernel", "out"):
        p.add_argument("--" + name, type=Path, required=True)
    args = p.parse_args()
    report = run(args.out.resolve(), args.os_root.resolve(), args.kernel.resolve())
    print(json.dumps({"passed": report["passed"], "error": report.get("error")}, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
