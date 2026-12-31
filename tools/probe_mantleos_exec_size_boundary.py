#!/usr/bin/env python3
"""Exercise the pinned FAT executable loader's size boundary and recovery."""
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
from mantle_primitives.self_compiler.mom.native_dropin import materialize_dropin_binary
from tools.build_mantleos_pinned_kernel import FAT_SYSCALL_KERNEL_SHA256
from tools.probe_mantleos_fat_exec_guest import launch_evidence, wait_for_shell
from tools.probe_mantleos_mom_fat_read_guest import IMPLEMENTATION
from tools.probe_mantleos_respawn_guest import validate_output_path
from tools.test_mantleos_binary_vertical import (
    QMP, guest_run_done, shell_liveness_challenge, validate_elf_admission,
    verify_os_inputs, wait_for, wait_for_kernel_resume,
)

ASM = ROOT / "tools/fixtures/mantleos_mom_admission.S"
LIMIT = 1 << 20


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def size_variants(image):
    """Pad only after the valid ELF; the loadable contents remain identical."""
    validate_elf_admission(image)
    if not 64 <= len(image) < LIMIT - 1:
        raise ValueError("expected small admitted ELF")
    return {"max.elf": image.ljust(LIMIT - 1, b"\0"),
            "over.elf": image.ljust(LIMIT, b"\0"), "empty.elf": b"", "good.elf": image}


def quiet_rejection(tail, name):
    """The size guard returns to the shell without starting a process."""
    launch = b"\n> run " + name.encode("ascii") + b"\n"
    if tail.count(launch) != 1 or b"F V=" in tail:
        return False
    rest = tail.partition(launch)[2]
    # Serial heartbeat dots and exclamation marks are emitted between keys.
    pattern = rb"[.!]*\? run " + re.escape(name.encode("ascii")) + rb"\r?\n[.!\r\n ]*RDY>"
    return re.match(pattern, rest) is not None and b"SP E=" not in rest


def run(out, os_root, kernel):
    validate_output_path(out)
    out.mkdir(parents=True, exist_ok=False)
    report = {"passed": False, "commands": [], "events": []}
    proc = client = err = None
    try:
        if digest(kernel) != FAT_SYSCALL_KERNEL_SHA256:
            raise ValueError("kernel differs from pinned FAT syscall build")
        report["kernel_sha256"] = digest(kernel)
        report["kernel_inputs_manifest"], _ = verify_os_inputs(os_root)
        inputs = (*IMPLEMENTATION, ASM, Path(__file__).resolve(),
                  ROOT / "tools/build_mantleos_pinned_kernel.py",
                  ROOT / "tools/probe_mantleos_respawn_guest.py",
                  ROOT / "tools/probe_mantleos_mom_fat_read_guest.py",
                  ROOT / "tools/probe_mantleos_fat_exec_guest.py",
                  ROOT / "tools/test_mantleos_binary_vertical.py")
        hashes = {str(p.relative_to(ROOT)): digest(p) for p in inputs}
        report["input_sha256"] = hashes

        def command(argv, log):
            argv = list(map(str, argv))
            report["commands"].append(argv)
            with (out / log).open("wb") as f:
                subprocess.run(argv, stdout=f, stderr=subprocess.STDOUT, check=True, timeout=120)

        obj, src, app = out / "app.o", out / "input.elf", out / "materialized.elf"
        command(["as", "--64", ASM, "-o", obj], "as.log")
        command(["ld", "-e", "admission_check", "-o", src, obj], "ld.log")
        command([sys.executable, ROOT / "tools/mantle_dropin.py", "materialize", src,
                 "--entry", "admission_check", "--os-profile", "mantleos", "--output", app,
                 "--json"], "lift.log")
        image = app.read_bytes()
        if image != materialize_dropin_binary(src.read_bytes(), "admission_check", os_profile="mantleos"):
            raise ValueError("CLI and API materialization differ")
        entry = validate_elf_admission(image)["entry"]
        variants = size_variants(image)
        report["files"] = {name: {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
                           for name, data in variants.items()}
        disk = out / "disk.img"
        with disk.open("xb") as f:
            f.truncate(64 * 1024 * 1024)
        command(["mkfs.vfat", "-F", "32", disk], "mkfs.log")
        for name, data in variants.items():
            path = out / name
            path.write_bytes(data)
            command(["mcopy", "-i", disk, path, "::" + name], name + "-copy.log")
            readback = out / (name + ".readback")
            command(["mcopy", "-i", disk, "::" + name, readback], name + "-readback.log")
            if readback.read_bytes() != data:
                raise ValueError("FAT readback mismatch: " + name)
        report["disk_sha256"] = digest(disk)
        serial, sock = out / "serial.log", out / "q.sock"
        kvm = os.access("/dev/kvm", os.W_OK)
        cmd = ["qemu-system-x86_64", "-machine", "q35", "-accel", "kvm" if kvm else "tcg",
               "-cpu", "Skylake-Client" if kvm else "qemu64", "-m", "512", "-display", "none",
               "-vga", "std", "-no-reboot", "-kernel", str(kernel), "-drive",
               f"id=d0,file={disk},if=none,format=raw", "-device", "ide-hd,drive=d0,bus=ide.0",
               "-serial", f"file:{serial}", "-qmp", f"unix:{sock},server=on,wait=off"]
        report["qemu_command"] = cmd
        err = (out / "qemu.err").open("wb")
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=err, start_new_session=True)
        wait_for_shell(proc, serial)
        client = QMP(sock)
        client.key("f9")
        live, _, _, _ = shell_liveness_challenge(client, serial, 20)
        if not live:
            raise ValueError("initial shell challenge failed")
        before = serial.stat().st_size
        client.type_text("fatinit")
        data = wait_for(proc, serial, lambda b: b"FA OK" in b[before:] or b"FA ER" in b[before:], 30, "FAT mount")
        if b"\n> fatinit\n" not in data[before:] or b"FA OK" not in data[before:]:
            raise ValueError("FAT mount failed")

        def execute(name, accepted):
            before = serial.stat().st_size
            client.type_text("run " + name)
            if accepted:
                data = wait_for(proc, serial, lambda b: guest_run_done(b[before:]), 120, "guest exit")
                predicate = lambda tail: launch_evidence(tail, name, (42).to_bytes(8, "little"), entry)
            else:
                data = wait_for(proc, serial, lambda b: b"RDY>" in b[before:] and
                                b"\n> run " + name.encode() + b"\n" in b[before:], 30, "size rejection")
                predicate = lambda tail: quiet_rejection(tail, name)
            if not predicate(data[before:]):
                raise ValueError("guest evidence mismatch: " + name)
            resumed, state, error = wait_for_kernel_resume(client, 5)
            if not resumed:
                raise ValueError("kernel did not resume: " + error)
            live, nonce, _, challenge = shell_liveness_challenge(client, serial, 20)
            tail = serial.read_bytes()[before:]
            if not live or not predicate(tail):
                raise ValueError("late evidence or shell challenge failed: " + name)
            report["events"].append({"name": name, "accepted": accepted, "serial_before": before,
                                     "serial_sha256": hashlib.sha256(tail).hexdigest(),
                                     "kernel_state": state, "challenge_nonce": nonce,
                                     "challenge_state": challenge})

        for name, accepted in (("good.elf", True), ("empty.elf", False), ("good.elf", True),
                               ("over.elf", False), ("good.elf", True), ("max.elf", True)):
            execute(name, accepted)
        if digest(disk) != report["disk_sha256"] or digest(kernel) != FAT_SYSCALL_KERNEL_SHA256 or any(
                digest(ROOT / name) != value for name, value in hashes.items()):
            raise ValueError("disk, kernel or source changed")
        report["passed"] = True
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
        if report["passed"]:
            try:
                if b"F V=" in (out / "serial.log").read_bytes():
                    raise ValueError("fault in complete guest serial log")
            except (OSError, ValueError) as exc:
                report.update(passed=False, error=str(exc))
        (out / "probe-report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("os-root", "kernel", "out"):
        p.add_argument("--" + name, type=Path, required=True)
    a = p.parse_args()
    report = run(a.out.resolve(), a.os_root.resolve(), a.kernel.resolve())
    print(json.dumps({"passed": report["passed"], "error": report.get("error")}, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
