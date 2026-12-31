#!/usr/bin/env python3
"""Cold-start authenticated chain replay from a FAT-loaded checkpoint."""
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
from tools.build_native_modules import MODULES, bundle
from tools.build_mantleos_pinned_kernel import COMPILER_SHA256, FAT_SYSCALL_KERNEL_SHA256
from tools.probe_mantleos_chain_signed_guest import SEED, prepare_heap, vector_fn, vectors
from tools.probe_mantleos_chain_fat_signed_guest import launch_evidence
from tools.probe_mantleos_fat_exec_guest import wait_for_shell
from tools.probe_mantleos_respawn_guest import validate_output_path
from tools.test_native_modules import words
from tools.test_mantleos_binary_vertical import (
    QMP, guest_run_done, shell_liveness_challenge, validate_elf_admission,
    verify_os_inputs, wait_for, wait_for_kernel_resume,
)

SOURCE = ROOT / "tools/fixtures/mantleos_chain_fat_checkpoint_guest.ub"
CASES = (("app.elf", "GOOD", 0), ("cp.elf", "BADCP", 1), ("sig.elf", "BADSIG", 2))
MARKERS = (b"CKP_GOOD", b"CKP_BADH", b"CKP_BADS")
CHECKPOINT_SIZE = 125


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def vectors_checkpoint():
    initial, head, record, registry = vectors()
    cp = b"UBEL-CKPT-v1\0" + struct.pack(">QQQ", 77, 0, 100) + initial
    cp += struct.pack(">Q6Q", 3, 100, 0, 0, 0, 0, 0)
    if len(cp) != CHECKPOINT_SIZE or len(record) != 216:
        raise ValueError("unexpected checkpoint or record layout")
    return cp, record, registry, head


def case_bytes(data, case):
    if case not in (0, 1, 2):
        raise ValueError("unknown checkpoint case")
    cp, record, _, _ = data
    raw = bytearray(cp + record)
    if case == 1:
        raw[84] ^= 1  # A balance byte, preserving checkpoint framing.
    elif case == 2:
        raw[CHECKPOINT_SIZE + 184] ^= 1  # Canonical signature scalar.
    return bytes(raw)


def fixture_source(case, data):
    cp, _, registry, head = data
    wire_hash = hashlib.sha256(case_bytes(data, case)).digest()
    trusted = hashlib.sha256(cp).digest()
    name = int.from_bytes(CASES[case][1].encode().ljust(8, b"\0"), "little")
    marker = int.from_bytes(MARKERS[case], "little")
    return vector_fn("registry", registry) + SOURCE.read_text() + f"""
fn main() -> i32 {{
    let registry = make_registry();
    let mut wire: Vec<u8> = Vec::with_capacity(341);
    let mut i: usize = 0;
    while i < 341 {{ wire.push(0u8); i = i + 1; }}
    let name: u64 = {name}u64;
    let name_ptr: usize = &name as usize;
    let dest: usize = __ubeloer_volatile_read64(&wire as usize);
    if __ubeloer_syscall3(30, name_ptr, dest, 341) != 341 {{ return 11; }}
    let wire_hash: [u32; 8] = {words(wire_hash)};
    if !native_ledger::ledger_equal(&native_ledger::sha256(&wire), &wire_hash) {{ return 12; }}
    let mut cp: Vec<u8> = Vec::with_capacity(125);
    let mut records: Vec<u8> = Vec::with_capacity(216);
    i = 0;
    while i < 125 {{ cp.push(wire[i]); i = i + 1; }}
    i = 0;
    while i < 216 {{ records.push(wire[i + 125]); i = i + 1; }}
    let trusted: [u32; 8] = {words(trusted)};
    let expected: [u32; 8] = {words(head)};
    if !chain_checkpoint_guest({case}, &cp, &records, &registry, &trusted, &expected) {{ return 13; }}
    let marker: u64 = {marker}u64;
    let addr: usize = &marker as usize;
    if __ubeloer_syscall3(1, 1, addr, 8) != 8 {{ return 14; }}
    {42 + case}
}}
"""


def run(out, os_root, kernel):
    validate_output_path(out)
    out.mkdir(parents=True, exist_ok=False)
    report = {"passed": False, "commands": [], "launches": []}
    proc = client = err = None
    try:
        report.update(kernel_sha256=digest(kernel), compiler_sha256=digest(SEED))
        if (report["kernel_sha256"] != FAT_SYSCALL_KERNEL_SHA256
                or report["compiler_sha256"] != COMPILER_SHA256):
            raise ValueError("kernel or compiler differs from pinned build")
        report["kernel_inputs_manifest"], _ = verify_os_inputs(os_root)
        inputs = [SOURCE, Path(__file__).resolve(),
                  ROOT / "tools/probe_mantleos_chain_signed_guest.py",
                  ROOT / "tools/probe_mantleos_chain_fat_signed_guest.py",
                  ROOT / "tools/test_chain_finality_certificate.py",
                  ROOT / "tools/test_native_modules.py", ROOT / "tools/build_native_modules.py",
                  ROOT / "tools/test_mantleos_binary_vertical.py",
                  ROOT / "tools/probe_mantleos_fat_exec_guest.py",
                  ROOT / "tools/probe_mantleos_respawn_guest.py",
                  ROOT / "tools/build_mantleos_pinned_kernel.py",
                  ROOT / "mantle_primitives/self_compiler/mom/elf_lifter.py"]
        inputs += [ROOT / name for files in MODULES.values() for name in files]
        hashes = {str(p.relative_to(ROOT)): digest(p) for p in inputs}
        report["source_sha256"] = hashes
        data = vectors_checkpoint()
        disk_files = {name: case_bytes(data, case) for _, name, case in CASES}

        def command(argv, log):
            report["commands"].append(argv)
            with (out / log).open("wb") as f:
                subprocess.run(argv, cwd=ROOT, stdout=f, stderr=subprocess.STDOUT,
                               check=True, timeout=180)

        image = out / "disk.img"
        with image.open("xb") as f:
            f.truncate(64 * 1024 * 1024)
        command(["mkfs.vfat", "-F", "32", str(image)], "mkfs.log")
        entries = {}
        for filename, name, case in CASES:
            entry, unit = out / f"entry-{case}.ub", out / f"unit-{case}.ub"
            original, artifact = out / f"original-{case}.elf", out / f"guest-{case}.elf"
            entry.write_text(fixture_source(case, data))
            unit.write_text(bundle(entry))
            command([str(SEED), str(unit), str(original), "--os"], f"compile-{case}.log")
            artifact.write_bytes(prepare_heap(original.read_bytes()))
            entries[filename] = int(validate_elf_admission(artifact.read_bytes())["entry"])
            disk_files[filename.upper()] = artifact.read_bytes()
        for name, content in disk_files.items():
            src, readback = out / ("src-" + name), out / ("readback-" + name)
            src.write_bytes(content)
            command(["mcopy", "-i", str(image), str(src), "::" + name], name + "-copy.log")
            command(["mcopy", "-i", str(image), "::" + name, str(readback)], name + "-readback.log")
            if readback.read_bytes() != content:
                raise ValueError("FAT readback differs: " + name)
        report["files_sha256"] = {name: hashlib.sha256(content).hexdigest()
                                  for name, content in disk_files.items()}
        report["disk_sha256"] = digest(image)
        serial, sock = out / "serial.log", out / "q.sock"
        kvm = os.access("/dev/kvm", os.W_OK)
        cmd = ["qemu-system-x86_64", "-machine", "q35", "-accel", "kvm" if kvm else "tcg",
               "-cpu", "Skylake-Client" if kvm else "qemu64", "-m", "512",
               "-display", "none", "-vga", "std", "-no-reboot", "-kernel", str(kernel),
               "-drive", f"id=d0,file={image},if=none,format=raw",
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
        for filename, name, case in CASES:
            ok, _, _, _ = shell_liveness_challenge(client, serial, 20)
            if not ok:
                raise ValueError("pre-launch shell challenge failed")
            before = serial.stat().st_size
            client.type_text("run " + filename)
            data = wait_for(proc, serial, lambda b: guest_run_done(b[before:]), 180, "checkpoint guest exit")
            marker = MARKERS[case]
            if not launch_evidence(data[before:], filename, marker, 42 + case, entries[filename]):
                raise ValueError("guest evidence failed: " + filename)
            resumed, state, error = wait_for_kernel_resume(client, 5)
            if not resumed:
                raise ValueError("kernel resume failed: " + error)
            ok, nonce, _, challenge = shell_liveness_challenge(client, serial, 20)
            tail = serial.read_bytes()[before:]
            if not ok or not launch_evidence(tail, filename, marker, 42 + case, entries[filename]):
                raise ValueError("late guest evidence failed: " + filename)
            report["launches"].append({"file": filename, "data_file": name, "entry": entries[filename],
                "exit": 42 + case, "serial_before": before, "serial_sha256": hashlib.sha256(tail).hexdigest(),
                "kernel_state": state, "challenge_nonce": nonce, "challenge_state": challenge})
        if (b"F V=" in serial.read_bytes() or digest(image) != report["disk_sha256"]
                or digest(kernel) != FAT_SYSCALL_KERNEL_SHA256 or digest(SEED) != COMPILER_SHA256
                or any(digest(ROOT / p) != h for p, h in hashes.items())):
            raise ValueError("fault or changed pinned input")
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
