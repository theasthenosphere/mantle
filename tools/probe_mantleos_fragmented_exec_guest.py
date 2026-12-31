#!/usr/bin/env python3
"""Run a MOM executable whose FAT data spans a deliberately fragmented chain."""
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
from tools.probe_mantleos_fat_exec_guest import fat32_first_sector, launch_evidence, wait_for_shell
from tools.probe_mantleos_mom_fat_read_guest import IMPLEMENTATION
from tools.probe_mantleos_respawn_guest import validate_output_path
from tools.test_mantleos_binary_vertical import (
    QMP, guest_run_done, shell_liveness_challenge, validate_elf_admission,
    verify_os_inputs, wait_for, wait_for_kernel_resume,
)

ASM = ROOT / "tools/fixtures/mantleos_mom_fragmented_exec.S"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fragment_final_cluster(disk, first_sector, size):
    """Move the final cluster and poison its old location in a fresh test disk."""
    with disk.open("r+b") as f:
        image_size = os.fstat(f.fileno()).st_size
        boot = f.read(512)
        if (image_size > 256 * 1024 * 1024 or len(boot) != 512 or boot[510:] != b"\x55\xaa"
                or struct.unpack_from("<H", boot, 11)[0] != 512):
            raise ValueError("invalid FAT32 boot sector")
        spc, reserved, copies = boot[13], struct.unpack_from("<H", boot, 14)[0], boot[16]
        fat_sectors = struct.unpack_from("<I", boot, 36)[0]
        data_start = reserved + copies * fat_sectors
        if (not spc or spc > 128 or spc & (spc - 1) or not reserved or copies not in (1, 2)
                or not 0 < fat_sectors <= 4096 or data_start * 512 >= image_size):
            raise ValueError("invalid FAT32 geometry")
        cluster_bytes = spc * 512
        count = (size + cluster_bytes - 1) // cluster_bytes
        if count < 3 or count > 128 or first_sector < data_start or (first_sector - data_start) % spc:
            raise ValueError("expected 3..128 aligned file clusters")
        first = 2 + (first_sector - data_start) // spc
        entries = min(fat_sectors * 128, 2 + (image_size // 512 - data_start) // spc)
        if entries < 4 or entries > 2**24:
            raise ValueError("unsupported FAT size")
        tables = []
        for i in range(copies):
            f.seek((reserved + i * fat_sectors) * 512)
            table = bytearray(f.read(fat_sectors * 512))
            if len(table) != fat_sectors * 512 or (tables and table != tables[0]):
                raise ValueError("inconsistent FAT copies")
            tables.append(table)

        def get(c):
            if not 2 <= c < entries:
                raise ValueError("cluster outside image")
            return struct.unpack_from("<I", tables[0], c * 4)[0] & 0x0fffffff

        chain, c = [], first
        for _ in range(count):
            if c in chain:
                raise ValueError("cyclic FAT chain")
            chain.append(c)
            c = get(c)
        if c < 0x0ffffff8:
            raise ValueError("FAT chain length differs from file size")
        if any(b != a + 1 for a, b in zip(chain, chain[1:])):
            raise ValueError("expected initially contiguous file")
        spare = next((n for n in range(max(chain) + 16, entries) if get(n) == 0), None)
        if spare is None:
            raise ValueError("no separated free cluster")
        old, predecessor = chain[-1], chain[-2]
        def offset(cluster):
            return (data_start + (cluster - 2) * spc) * 512

        f.seek(offset(old))
        contents = f.read(cluster_bytes)
        if len(contents) != cluster_bytes:
            raise ValueError("short cluster read")
        f.seek(offset(spare))
        f.write(contents)
        # A loader ignoring the FAT links must see incorrect final data.
        f.seek(offset(old))
        f.write(bytes([0xa5]) * cluster_bytes)
        for i, table in enumerate(tables):
            for cluster, value in ((predecessor, spare), (spare, c), (old, 0)):
                prior = struct.unpack_from("<I", table, cluster * 4)[0]
                struct.pack_into("<I", table, cluster * 4, (prior & 0xf0000000) | value)
            f.seek((reserved + i * fat_sectors) * 512)
            f.write(table)
        f.flush()
        f.seek(first_sector * 512 + (count - 1) * cluster_bytes)
        if f.read(cluster_bytes) != bytes([0xa5]) * cluster_bytes:
            raise ValueError("contiguous read did not encounter poisoned cluster")
        return {"original_chain": chain, "fragmented_chain": [*chain[:-1], spare],
                "poisoned_cluster": old, "cluster_bytes": cluster_bytes}


def elf_byte_at(image, address):
    """Read one file-backed ELF64 PT_LOAD byte independently of MOM."""
    if len(image) < 64 or image[:6] != b"\x7fELF\x02\x01":
        raise ValueError("expected little-endian ELF64")
    phoff = struct.unpack_from("<Q", image, 32)[0]
    entsize, count = struct.unpack_from("<HH", image, 54)
    if entsize != 56 or phoff + count * entsize > len(image):
        raise ValueError("invalid ELF program headers")
    offsets = []
    for i in range(count):
        kind, _, offset, va, _, filesz, _, _ = struct.unpack_from("<IIQQQQQQ", image, phoff + i * entsize)
        if kind == 1 and va <= address < va + filesz:
            offsets.append(offset + address - va)
    if len(offsets) != 1 or offsets[0] >= len(image):
        raise ValueError("expected one file-backed byte")
    return image[offsets[0]], offsets[0]


def run(out, os_root, kernel):
    validate_output_path(out)
    out.mkdir(parents=True, exist_ok=False)
    report = {"passed": False, "commands": [], "launches": []}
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

        apps = []
        for name, flags, expected in (("app", [], 42), ("ctrl", ["--defsym", "BAD_VALUE=1"], 43)):
            obj, src, app = out / (name + ".o"), out / (name + "-input.elf"), out / (name + ".elf")
            command(["as", "--64", *flags, ASM, "-o", obj], name + "-as.log")
            command(["ld", "--section-start=.rodata=0x4100000", "-e", "fragment_check", "-o", src, obj],
                    name + "-ld.log")
            command([sys.executable, ROOT / "tools/mantle_dropin.py", "materialize", src,
                     "--entry", "fragment_check", "--os-profile", "mantleos", "--output", app, "--json"],
                    name + "-lift.log")
            if app.read_bytes() != materialize_dropin_binary(src.read_bytes(), "fragment_check", os_profile="mantleos"):
                raise ValueError("CLI and API materialization differ")
            entry = validate_elf_admission(app.read_bytes())["entry"]
            source_byte, _ = elf_byte_at(src.read_bytes(), 0x4100000 + 8191)
            output_byte, offset = elf_byte_at(app.read_bytes(), 0x4100000 + 8191)
            if source_byte != expected or output_byte != source_byte or offset != app.stat().st_size - 1:
                raise ValueError("oracle byte must occupy the last executable file byte")
            apps.append((name + ".elf", app, entry, source_byte))
        disk = out / "disk.img"
        with disk.open("xb") as f:
            f.truncate(64 * 1024 * 1024)
        command(["mkfs.vfat", "-F", "32", disk], "mkfs.log")
        for name, app, _, _ in apps:
            command(["mcopy", "-i", disk, app, "::" + name], name + "-copy.log")
        first = fat32_first_sector(disk, b"APP     ELF")
        report["fragment"] = fragment_final_cluster(disk, first, apps[0][1].stat().st_size)
        for name, app, _, _ in apps:
            readback = out / (name + ".readback")
            command(["mcopy", "-i", disk, "::" + name, readback], name + "-readback.log")
            if readback.read_bytes() != app.read_bytes():
                raise ValueError("FAT readback mismatch")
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
        for name, app, entry, expected in apps:
            before = serial.stat().st_size
            client.type_text("run " + name)
            data = wait_for(proc, serial, lambda b: guest_run_done(b[before:]), 30, "guest exit")
            predicate = lambda tail: launch_evidence(tail, name, expected.to_bytes(8, "little"), entry)
            if not predicate(data[before:]):
                raise ValueError("guest result mismatch: " + name)
            resumed, state, error = wait_for_kernel_resume(client, 5)
            live, nonce, _, challenge = shell_liveness_challenge(client, serial, 20) if resumed else (False, "", "", {})
            tail = serial.read_bytes()[before:]
            if not resumed or not live or not predicate(tail):
                raise ValueError("guest did not resume cleanly: " + error)
            report["launches"].append({"name": name, "exit": expected, "entry": entry,
                                       "elf_sha256": digest(app), "serial_before": before,
                                       "serial_sha256": hashlib.sha256(tail).hexdigest(),
                                       "kernel_state": state, "challenge_nonce": nonce,
                                       "challenge_state": challenge})
        if digest(disk) != report["disk_sha256"] or digest(kernel) != FAT_SYSCALL_KERNEL_SHA256 or any(
                digest(ROOT / path) != h for path, h in hashes.items()):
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
        if report["passed"] and b"F V=" in (out / "serial.log").read_bytes():
            report.update(passed=False, error="fault in complete guest serial log")
        (out / "probe-report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("os-root", "kernel", "out"):
        p.add_argument("--" + name, type=Path, required=True)
    a = p.parse_args()
    result = run(a.out.resolve(), a.os_root.resolve(), a.kernel.resolve())
    print(json.dumps({"passed": result["passed"], "error": result.get("error")}, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
