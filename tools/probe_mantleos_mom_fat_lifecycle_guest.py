#!/usr/bin/env python3
"""Exercise FAT load failure, recovery and retry for MOM-materialized ELFs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from mantle_primitives.self_compiler.mom.native_dropin import materialize_dropin_binary
from tools.build_mantleos_pinned_kernel import FAT_SYSCALL_KERNEL_SHA256
from tools.probe_mantleos_fat_exec_guest import (
    fat32_first_sector, launch_evidence, rejection_evidence, wait_for_shell,
    write_read_fault_config,
)
from tools.probe_mantleos_mom_fat_read_guest import ASM, IMPLEMENTATION
from tools.probe_mantleos_respawn_guest import validate_output_path
from tools.test_mantleos_binary_vertical import (
    QMP, guest_run_done, shell_liveness_challenge, validate_elf_admission,
    verify_os_inputs, wait_for, wait_for_kernel_resume,
)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def malformed_elf(data):
    """Corrupt only the ELF magic of an otherwise admitted executable."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise ValueError("expected ELF64 input")
    return b"BAD!" + data[4:]


def fault_target(disk):
    """Select the alternate ELF's first data sector, outside other files."""
    sector = fat32_first_sector(disk, b"ALT     ELF")
    others = [fat32_first_sector(disk, n) for n in
              (b"OK      ELF", b"BAD     ELF", b"M       BIN")]
    if sector in others:
        raise ValueError("fault target overlaps another file")
    with disk.open("rb") as f:
        f.seek(sector * 512)
        if f.read(4) != b"\x7fELF":
            raise ValueError("fault target is not an ELF header")
    return sector


def verify_serial_faults(serial):
    """Reject faults anywhere in the complete, stopped guest's serial log."""
    if b"F V=" in serial.read_bytes():
        raise ValueError("fault in complete guest serial log")


def run(out, os_root, kernel):
    validate_output_path(out)
    out.mkdir(parents=True, exist_ok=False)
    report = {"passed": False, "commands": [], "launches": [], "rejections": []}
    proc = client = err = None
    try:
        if digest(kernel) != FAT_SYSCALL_KERNEL_SHA256:
            raise ValueError("kernel differs from pinned FAT syscall build")
        report["kernel_sha256"] = digest(kernel)
        report["kernel_inputs_manifest"], _ = verify_os_inputs(os_root)
        inputs = (*IMPLEMENTATION, ASM, Path(__file__).resolve(),
                  ROOT / "tools/probe_mantleos_fat_exec_guest.py",
                  ROOT / "tools/probe_mantleos_mom_fat_read_guest.py",
                  ROOT / "tools/test_mantleos_binary_vertical.py")
        hashes = {str(p.relative_to(ROOT)): digest(p) for p in inputs}
        report["input_sha256"] = hashes

        def command(argv, log):
            argv = list(map(str, argv))
            report["commands"].append(argv)
            with (out / log).open("wb") as f:
                subprocess.run(argv, stdout=f, stderr=subprocess.STDOUT, check=True, timeout=120)

        apps = {}
        for name, flags, result in (("ok", [], 42), ("alt", ["--defsym", "MISSING=1"], 43)):
            obj, src, app = out / (name + ".o"), out / (name + "-input.elf"), out / (name + ".elf")
            command(["as", "--64", *flags, ASM, "-o", obj], name + "-as.log")
            command(["ld", "-e", "fat_check", "-o", src, obj], name + "-ld.log")
            command([sys.executable, ROOT / "tools/mantle_dropin.py", "materialize", src,
                     "--entry", "fat_check", "--os-profile", "mantleos",
                     "--source-abi", "mantleos-fat-v1", "--output", app, "--json"], name + "-lift.log")
            if app.read_bytes() != materialize_dropin_binary(
                    src.read_bytes(), "fat_check", os_profile="mantleos", source_abi="mantleos-fat-v1"):
                raise ValueError("CLI and API materialization differ")
            entry = validate_elf_admission(app.read_bytes())["entry"]
            apps[name + ".elf"] = (app, entry, result)
            report.setdefault("artifacts", {})[name] = {
                "input_sha256": digest(src), "elf_sha256": digest(app), "entry": entry,
            }

        malformed = out / "bad.elf"
        malformed.write_bytes(malformed_elf(apps["ok.elf"][0].read_bytes()))
        model = out / "M.BIN"
        model.write_bytes(bytes(range(40)))
        disk = out / "disk.img"
        with disk.open("xb") as f:
            f.truncate(64 * 1024 * 1024)
        command(["mkfs.vfat", "-F", "32", disk], "mkfs.log")
        files = [(name.upper(), item[0]) for name, item in apps.items()]
        files += [("BAD.ELF", malformed), ("M.BIN", model)]
        for name, path in files:
            command(["mcopy", "-i", disk, path, "::" + name], name + "-copy.log")
            readback = out / (name + ".readback")
            command(["mcopy", "-i", disk, "::" + name, readback], name + "-readback.log")
            if readback.read_bytes() != path.read_bytes():
                raise ValueError("FAT readback mismatch: " + name)

        sector = fault_target(disk)
        config = out / "read-fault.conf"
        write_read_fault_config(config, sector)
        report.update(fault_sector=sector, fault_config_sha256=digest(config),
                      disk_sha256=digest(disk), malformed_sha256=digest(malformed))
        serial, sock = out / "serial.log", out / "q.sock"
        kvm = os.access("/dev/kvm", os.W_OK)
        cmd = ["qemu-system-x86_64", "-machine", "q35", "-accel", "kvm" if kvm else "tcg",
               "-cpu", "Skylake-Client" if kvm else "qemu64", "-m", "512", "-display", "none",
               "-vga", "std", "-no-reboot", "-kernel", str(kernel),
               "-drive", f"id=d0,file=blkdebug:{config}:{disk},if=none,format=raw,rerror=report",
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

        def recovered(before, predicate, name):
            resumed, state, error = wait_for_kernel_resume(client, 5)
            if not resumed:
                raise ValueError("kernel resume failed: " + error)
            live, nonce, _, challenge = shell_liveness_challenge(client, serial, 20)
            tail = serial.read_bytes()[before:]
            if not live or not predicate(tail):
                raise ValueError("late evidence or shell challenge failed: " + name)
            return {"serial_before": before, "serial_sha256": hashlib.sha256(tail).hexdigest(),
                    "kernel_state": state, "challenge_nonce": nonce, "challenge_state": challenge}

        def execute(name):
            app, entry, result = apps[name]
            before = serial.stat().st_size
            client.type_text("run " + name)
            data = wait_for(proc, serial, lambda b: guest_run_done(b[before:]), 30, "guest exit")
            payload = result.to_bytes(8, "little")
            predicate = lambda tail: launch_evidence(tail, name, payload, entry)
            if not predicate(data[before:]):
                raise ValueError("guest exit evidence failed: " + name)
            record = recovered(before, predicate, name)
            record.update(name=name, entry=entry, exit=result, elf_sha256=digest(app))
            report["launches"].append(record)

        def reject(name, diagnostic):
            before = serial.stat().st_size
            client.type_text("run " + name)
            data = wait_for(proc, serial, lambda b: (
                diagnostic in b[before:] and b"RDY>" in b[before:].partition(diagnostic)[2]
            ), 30, "load rejection")
            predicate = lambda tail: rejection_evidence(tail, name, diagnostic)
            if not predicate(data[before:]):
                raise ValueError("load rejection evidence failed: " + name)
            record = recovered(before, predicate, name)
            record.update(name=name, diagnostic=diagnostic.decode())
            report["rejections"].append(record)

        def reject_missing(name):
            """An absent root entry must recover to a usable shell prompt."""
            before = serial.stat().st_size
            client.type_text("run " + name)
            marker = b"? run " + name.encode()
            data = wait_for(proc, serial, lambda b: (
                marker in b[before:] and b"RDY>" in b[before:].partition(marker)[2]
            ), 30, "missing executable recovery")
            tail = data[before:]
            live, nonce, _, challenge = shell_liveness_challenge(client, serial, 20)
            if not live or marker not in tail or b"RDY>" not in tail.partition(marker)[2]:
                raise ValueError("missing executable did not recover shell")
            report["rejections"].append({
                "name": name, "diagnostic": "none (prompt recovery)",
                "serial_before": before, "serial_sha256": hashlib.sha256(tail).hexdigest(),
                "challenge_nonce": nonce, "challenge_state": challenge,
            })

        execute("ok.elf")
        reject_missing("missing.elf")
        reject("bad.elf", b"ELBAD")
        reject("alt.elf", b"IOERR")
        # The injected fault is one-shot. The exact same ELF must now run.
        execute("alt.elf")
        # A recovered shell must also support a second clean execution of an
        # already admitted image; this catches stale loader/scratch state.
        execute("ok.elf")
        if digest(disk) != report["disk_sha256"] or digest(kernel) != FAT_SYSCALL_KERNEL_SHA256:
            raise ValueError("disk or kernel changed")
        if digest(config) != report["fault_config_sha256"] or any(
                digest(ROOT / path) != h for path, h in hashes.items()):
            raise ValueError("source or fault configuration changed")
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
        # Check after QEMU stops so faults outside the individual launch
        # slices, including late faults, cannot leave a passing receipt.
        if report["passed"]:
            try:
                verify_serial_faults(out / "serial.log")
            except (OSError, ValueError) as exc:
                report["passed"] = False
                report["error"] = str(exc)
        (out / "probe-report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("os-root", "kernel", "out"):
        p.add_argument("--" + name, type=Path, required=True)
    args = p.parse_args()
    result = run(args.out.resolve(), args.os_root.resolve(), args.kernel.resolve())
    print(json.dumps({"passed": result["passed"], "error": result.get("error")}, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
