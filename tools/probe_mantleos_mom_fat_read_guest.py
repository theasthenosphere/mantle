#!/usr/bin/env python3
"""Boot real MOM-lifted ELF functions that read a FAT root file."""
import argparse
import hashlib
import json
import os
import re
import struct
from pathlib import Path
import signal
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from mantle_primitives.self_compiler.mom.native_dropin import materialize_dropin_binary
from tools.build_mantleos_pinned_kernel import FAT_SYSCALL_KERNEL_SHA256
from tools.probe_mantleos_compiled_console_guest import digest
from tools.probe_mantleos_fat_exec_guest import wait_for_shell, launch_evidence
from tools.probe_mantleos_respawn_guest import validate_output_path
from tools.test_mantleos_binary_vertical import (
    QMP, guest_run_done, shell_liveness_challenge, validate_elf_admission,
    verify_os_inputs, wait_for, wait_for_kernel_resume,
)

ASM = ROOT / "tools/fixtures/mantleos_mom_fat_read.S"
IMPLEMENTATION = tuple(ROOT / name for name in (
    "mantle_primitives/self_compiler/mom/elf_lifter.py",
    "mantle_primitives/self_compiler/mom/dropin_runner.py",
    "mantle_primitives/self_compiler/mom/microop.py",
    "mantle_primitives/self_compiler/mom/native_dropin.py",
    "mantle_primitives/self_compiler/mom/native_materialize.py",
    "tools/mantle_dropin.py",
))


def guard_trap_address(blob):
    """Locate the unique native-number rejection UD2 in an executable load."""
    pattern = bytes.fromhex("48 83 f8 1e 74 02 0f 0b")
    hits = [m.start() + 6 for m in re.finditer(re.escape(pattern), blob)]
    if len(hits) != 1:
        raise ValueError("cannot identify FAT syscall guard")
    offset = hits[0]
    phoff = struct.unpack_from("<Q", blob, 32)[0]
    size, count = struct.unpack_from("<HH", blob, 54)
    if size != 56 or phoff + count * size > len(blob):
        raise ValueError("invalid ELF program headers")
    addresses = []
    for i in range(count):
        kind, flags, start, va, _, filesz, _, _ = struct.unpack_from("<IIQQQQQQ", blob, phoff + i * size)
        if kind == 1 and flags & 1 and start <= offset and offset + 2 <= start + filesz:
            addresses.append(va + offset - start)
    if len(addresses) != 1:
        raise ValueError("guard is not in one executable load")
    return addresses[0]


def run(out, os_root, kernel):
    validate_output_path(out)
    out.mkdir(parents=True, exist_ok=False)
    report = {"passed": False, "commands": [], "launches": []}
    proc = client = err = None
    try:
        report["kernel_sha256"] = digest(kernel)
        if report["kernel_sha256"] != FAT_SYSCALL_KERNEL_SHA256:
            raise ValueError("kernel differs from pinned FAT syscall build")
        report["kernel_inputs_manifest"], _ = verify_os_inputs(os_root)
        report["assembly_sha256"] = digest(ASM)
        report["implementation_sha256"] = {str(p.relative_to(ROOT)): digest(p) for p in IMPLEMENTATION}

        def command(argv, name):
            argv = list(map(str, argv))
            report["commands"].append(argv)
            with (out / name).open("wb") as log:
                subprocess.run(argv, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=120)

        prepared = []
        for name, flags, expected in (("ok", [], 42), ("miss", ["--defsym", "MISSING=1"], 43),
                                      ("bad", ["--defsym", "BAD_NR=1"], None)):
            obj, src, app = out / (name + ".o"), out / (name + "-input.elf"), out / (name + ".elf")
            command(["as", "--64", *flags, ASM, "-o", obj], name + "-as.log")
            command(["ld", "-e", "fat_check", "-o", src, obj], name + "-ld.log")
            command([sys.executable, ROOT / "tools/mantle_dropin.py", "materialize", src,
                     "--entry", "fat_check", "--os-profile", "mantleos",
                     "--source-abi", "mantleos-fat-v1", "--output", app, "--json"], name + "-lift.log")
            expected_bytes = materialize_dropin_binary(
                src.read_bytes(), "fat_check", os_profile="mantleos", source_abi="mantleos-fat-v1"
            )
            if app.read_bytes() != expected_bytes:
                raise ValueError("CLI and API materialization differ")
            entry = int(validate_elf_admission(expected_bytes)["entry"])
            prepared.append((name + ".elf", app, entry, expected))
            report.setdefault("inputs", {})[name] = {
                "input_sha256": digest(src), "materialized_sha256": digest(app), "entry": entry,
            }

        disk = out / "disk.img"
        with disk.open("xb") as f:
            f.truncate(64 * 1024 * 1024)
        command(["mkfs.vfat", "-F", "32", disk], "mkfs.log")
        model = out / "M.BIN"
        model.write_bytes(bytes(range(40)))
        for name, path in [(name.upper(), app) for name, app, _, _ in prepared] + [("M.BIN", model)]:
            command(["mcopy", "-i", disk, path, "::" + name], name + "-copy.log")
            readback = out / (name + ".readback")
            command(["mcopy", "-i", disk, "::" + name, readback], name + "-readback.log")
            if readback.read_bytes() != path.read_bytes():
                raise ValueError("FAT readback mismatch: " + name)
        report["disk_sha256"] = digest(disk)
        serial, sock = out / "serial.log", out / "q.sock"
        kvm = os.access("/dev/kvm", os.W_OK)
        cmd = ["qemu-system-x86_64", "-machine", "q35", "-accel", "kvm" if kvm else "tcg",
               "-cpu", "Skylake-Client" if kvm else "qemu64", "-m", "512",
               "-display", "none", "-vga", "std", "-no-reboot", "-kernel", str(kernel),
               "-drive", f"id=d0,file={disk},if=none,format=raw", "-device", "ide-hd,drive=d0,bus=ide.0",
               "-serial", f"file:{serial}", "-qmp", f"unix:{sock},server=on,wait=off"]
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
        for name, _, entry, expected in prepared:
            before = serial.stat().st_size
            client.type_text("run " + name)
            data = wait_for(proc, serial, lambda b: guest_run_done(b[before:]), 30, "guest exit")
            tail = data[before:]
            if expected is None:
                # An unsupported native number must trap before entering the kernel.
                trap = guard_trap_address((out / name).read_bytes())
                faults = re.findall(rb"F V=([0-9A-Fa-f]{2}) E=([0-9A-Fa-f]{16}) "
                                    rb"RIP=([0-9A-Fa-f]{16}) CR2=([0-9A-Fa-f]{16})\n", tail)
                launch = b"\n> run " + name.encode("ascii") + b"\n"
                if not (tail.count(launch) == 1 and b"SP E=" not in tail
                        and tail.partition(launch)[2].partition(b"F V=")[0].strip(b".!") == b""
                        and tail.count(b"F V=") == 1 and len(faults) == 1
                        and faults[0][0] == b"06" and int(faults[0][1], 16) == 0
                        and int(faults[0][2], 16) == trap and int(faults[0][3], 16) == 0):
                    raise ValueError("unsupported syscall did not fault at the guard")
                report["negative"] = {"name": name, "trap_address": trap,
                                      "serial_sha256": hashlib.sha256(tail).hexdigest()}
                continue
            payload = expected.to_bytes(8, "little")
            if not launch_evidence(tail, name, payload, entry):
                raise ValueError("guest evidence mismatch: " + name)
            resumed, state, error = wait_for_kernel_resume(client, 5)
            if not resumed:
                raise ValueError("kernel resume failed: " + error)
            ok, nonce, _, challenge = shell_liveness_challenge(client, serial, 20)
            tail = serial.read_bytes()[before:]
            if not ok or not launch_evidence(tail, name, payload, entry):
                raise ValueError("shell or final evidence mismatch: " + name)
            report["launches"].append({"name": name, "exit": expected, "entry": entry,
                                       "serial_sha256": hashlib.sha256(tail).hexdigest(),
                                       "kernel_state": state, "challenge_nonce": nonce,
                                       "challenge_state": challenge})
        if (digest(disk) != report["disk_sha256"] or digest(kernel) != FAT_SYSCALL_KERNEL_SHA256
                or digest(ASM) != report["assembly_sha256"]
                or any(digest(p) != report["implementation_sha256"][str(p.relative_to(ROOT))]
                       for p in IMPLEMENTATION)):
            raise ValueError("guest inputs changed")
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
