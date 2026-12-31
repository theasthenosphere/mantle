#!/usr/bin/env python3
"""Exercise structural ELF rejection and recovery through the FAT loader."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import struct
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
CASES = ("wx", "window", "filesz", "overlap", "entry", "interp", "offset", "note")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def malformed_images(image):
    """Mutate one admission property at a time in an admitted MOM ELF."""
    validate_elf_admission(image)
    phoff = struct.unpack_from("<Q", image, 32)[0]
    entsize, count = struct.unpack_from("<HH", image, 54)
    headers = [(phoff + i * entsize, *struct.unpack_from("<IIQQQQQQ", image, phoff + i * entsize))
               for i in range(count)]
    executable = [h for h in headers if h[1] == 1 and h[2] & 1]
    writable = [h for h in headers if h[1] == 1 and h[2] & 2]
    notes = [h for h in headers if h[1] == 4]
    if len(executable) != 1 or len(writable) != 1 or len(notes) != 1:
        raise ValueError("expected one executable load, writable load and ABI note")
    code, data, note = executable[0], writable[0], notes[0]
    mutations = {
        "wx": (code[0] + 4, "<I", code[2] | 2),
        "window": (data[0] + 16, "<Q", 0xffffffffffffffff),
        "filesz": (code[0] + 40, "<Q", 0),
        "overlap": (data[0] + 16, "<Q", code[4] + 8),
        "entry": (24, "<Q", data[4]),
        "interp": (note[0], "<I", 3),
        "offset": (code[0] + 8, "<Q", 0xffffffffffffffff),
        "note": (note[0], "<I", 0),
    }
    for name in CASES:
        pos, fmt, value = mutations[name]
        bad = bytearray(image)
        struct.pack_into(fmt, bad, pos, value)
        bad = bytes(bad)
        try:
            validate_elf_admission(bad)
        except ValueError as exc:
            diagnostic = b"NUB" if name == "note" else b"ELBAD"
            if (b"NUB" in str(exc).encode()) != (diagnostic == b"NUB"):
                raise ValueError("unexpected host rejection class: " + name) from exc
            yield name, bad, diagnostic
        else:
            raise ValueError("mutation unexpectedly admitted: " + name)


def rejection_evidence(tail, name, diagnostic):
    """Require a fresh rejection, no launch result and a restored prompt."""
    launch = b"\n> run " + name.encode("ascii") + b"\n"
    if tail.count(launch) != 1 or b"F V=" in tail:
        return False
    rest = tail.partition(launch)[2].translate(None, b".!")
    marker = diagnostic + b"\n"
    other = b"ELBAD" if diagnostic == b"NUB" else b"NUB"
    return (rest.startswith(marker) and rest.count(marker) == 1 and other not in rest
            and b"SP E=" not in rest and b"RDY>" in rest.partition(marker)[2])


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

        def command(argv, name):
            argv = list(map(str, argv))
            report["commands"].append(argv)
            with (out / name).open("wb") as f:
                subprocess.run(argv, stdout=f, stderr=subprocess.STDOUT, check=True, timeout=120)

        obj, src, app = out / "app.o", out / "input.elf", out / "good.elf"
        command(["as", "--64", ASM, "-o", obj], "as.log")
        command(["ld", "-e", "admission_check", "-o", src, obj], "ld.log")
        command([sys.executable, ROOT / "tools/mantle_dropin.py", "materialize", src,
                 "--entry", "admission_check", "--os-profile", "mantleos", "--output", app,
                 "--json"], "lift.log")
        image = app.read_bytes()
        if image != materialize_dropin_binary(src.read_bytes(), "admission_check", os_profile="mantleos"):
            raise ValueError("CLI and API materialization differ")
        entry = validate_elf_admission(image)["entry"]
        report.update(executable_sha256=digest(app), input_elf_sha256=digest(src), entry=entry)
        disk = out / "disk.img"
        with disk.open("xb") as f:
            f.truncate(64 * 1024 * 1024)
        command(["mkfs.vfat", "-F", "32", disk], "mkfs.log")
        files = [("good.elf", image)]
        diagnostics = {}
        for name, bad, diagnostic in malformed_images(image):
            filename = name + ".elf"
            files.append((filename, bad))
            diagnostics[filename] = diagnostic
        for name, contents in files:
            path = out / name
            if name != "good.elf":
                path.write_bytes(contents)
            command(["mcopy", "-i", disk, path, "::" + name.upper()], name + "-copy.log")
            readback = out / (name + ".readback")
            command(["mcopy", "-i", disk, "::" + name.upper(), readback], name + "-readback.log")
            if readback.read_bytes() != contents:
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
        data = wait_for(proc, serial, lambda b: b"FA OK" in b[before:] or b"FA ER" in b[before:],
                        30, "FAT mount")
        if b"\n> fatinit\n" not in data[before:] or b"FA OK" not in data[before:]:
            raise ValueError("FAT mount failed")

        def execute(name, diagnostic=None):
            before = serial.stat().st_size
            client.type_text("run " + name)
            if diagnostic is None:
                data = wait_for(proc, serial, lambda b: guest_run_done(b[before:]), 30, "guest exit")
                predicate = lambda tail: launch_evidence(tail, name, (42).to_bytes(8, "little"), entry)
            else:
                data = wait_for(proc, serial, lambda b: (
                    diagnostic in b[before:] and b"RDY>" in b[before:].partition(diagnostic)[2]
                ), 30, "admission rejection")
                predicate = lambda tail: rejection_evidence(tail, name, diagnostic)
            if not predicate(data[before:]):
                raise ValueError("guest evidence mismatch: " + name)
            resumed, state, error = wait_for_kernel_resume(client, 5)
            if not resumed:
                raise ValueError("kernel did not resume: " + error)
            live, nonce, _, challenge = shell_liveness_challenge(client, serial, 20)
            tail = serial.read_bytes()[before:]
            if not live or not predicate(tail):
                raise ValueError("late evidence or shell challenge failed: " + name)
            report["events"].append({"name": name, "diagnostic": diagnostic.decode() if diagnostic else None,
                                     "serial_before": before, "serial_sha256": hashlib.sha256(tail).hexdigest(),
                                     "kernel_state": state, "challenge_nonce": nonce, "challenge_state": challenge})

        for name, diagnostic in diagnostics.items():
            execute(name, diagnostic)
            execute("good.elf")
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
