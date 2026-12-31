#!/usr/bin/env python3
"""Load and execute two compiled Mantle programs from a guest FAT32 disk."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import struct
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.build_mantleos_pinned_kernel import (
    COMPILER_SHA256, FAT_READ_KERNEL_SHA256, RECOVERY_KERNEL_SHA256,
)
from tools.probe_mantleos_signal_stats_guest import SOURCE, SEED, check_extracted, oracle
from tools.probe_mantleos_respawn_guest import validate_output_path
from tools.probe_mantleos_compiled_console_guest import digest
from tools.test_mantleos_binary_vertical import (
    QMP, evaluate_guest_evidence, guest_run_done, materialize_guest_input,
    shell_liveness_challenge, validate_elf_admission, verify_os_inputs,
    wait_for, wait_for_kernel_resume,
)

CASES = (("app.elf", (1, -2, 3, 0)), ("alt.elf", (-3, 3, -2, 2)))


def launch_evidence(tail, filename, payload, entry):
    """Attribute exactly one fresh exit and exact payload to the named run."""
    launch = b"\n> run " + filename.encode("ascii") + b"\n"
    if tail.count(launch) != 1:
        return False
    _, _, rest = tail.partition(launch)
    output, marker, _ = rest.partition(b"SP E=")
    if not marker or re.fullmatch(rb"[.!]*" + re.escape(payload) + rb"[.!]*", output) is None:
        return False
    flat = tail.replace(b".", b"").replace(b"!", b"")
    if len(re.findall(rb"SP E=[0-9A-Fa-f]+ X=[0-9A-Fa-f]+ K=1", flat)) != 1:
        return False
    result = evaluate_guest_evidence(b"", tail, payload, int.from_bytes(payload, "little") & 0xffffffff, entry)
    return bool(result["passed"])


def rejection_evidence(tail, filename, diagnostic=b"ELBAD"):
    """Require a fresh admission rejection and a subsequent shell prompt."""
    launch = b"\n> run " + filename.encode("ascii") + b"\n"
    if tail.count(launch) != 1 or b"F V=" in tail:
        return False
    rest = tail.partition(launch)[2]
    flat = rest.translate(None, b".!")
    marker = diagnostic + b"\n"
    # The AHCI driver may print its error status before IOERR.
    if diagnostic == b"IOERR":
        flat = re.sub(rb"^EF [0-9A-Fa-f]{8}" + bytes([10]), b"", flat, count=1)
    return (flat.startswith(marker) and flat.count(marker) == 1 and b"NUB" not in flat
            and b"SP E=" not in flat and b"RDY>" in flat.partition(marker)[2])


def fat32_first_sector(image, short_name):
    """Find a root directory 8.3 file's first data sector in this FAT32 image."""
    if len(short_name) != 11:
        raise ValueError("expected an 11-byte FAT short name")
    size = image.stat().st_size
    with image.open("rb") as f:
        boot = f.read(512)
        if (len(boot) != 512 or boot[510:512] != bytes((0x55, 0xaa))
                or struct.unpack_from("<H", boot, 11)[0] != 512):
            raise ValueError("invalid FAT boot sector")
        spc = boot[13]
        reserved = struct.unpack_from("<H", boot, 14)[0]
        fats = boot[16]
        fat_size, root = struct.unpack_from("<II", boot, 36)[0], struct.unpack_from("<I", boot, 44)[0]
        if (not spc or spc > 128 or spc & (spc - 1) or not reserved
                or fats not in (1, 2) or not fat_size or root < 2):
            raise ValueError("invalid FAT32 geometry")
        data_start = reserved + fats * fat_size

        def sector(cluster):
            lba = data_start + (cluster - 2) * spc
            if cluster < 2 or (lba + spc) * 512 > size:
                raise ValueError("FAT cluster outside image")
            return lba

        f.seek(sector(root) * 512)
        directory = f.read(spc * 512)
        matches = []
        for offset in range(0, len(directory), 32):
            entry = directory[offset:offset + 32]
            if entry[0] == 0:
                break
            if entry[0] == 0xe5 or entry[11] & 0x18 or entry[11] == 0x0f:
                continue
            if entry[:11] == short_name:
                hi = struct.unpack_from("<H", entry, 20)[0]
                lo = struct.unpack_from("<H", entry, 26)[0]
                matches.append(sector(((hi << 16) | lo) & 0x0fffffff))
        if len(matches) != 1:
            raise ValueError("expected one root directory file")
        return matches[0]


def write_read_fault_config(path, sector):
    if type(sector) is not int or sector < 1:
        raise ValueError("invalid fault sector")
    path.write_text(chr(10).join((
        "[inject-error]", 'event = "read_aio"', 'errno = "5"',
        f'sector = "{sector}"', 'once = "on"', 'immediately = "on"', "",
    )))


def wait_for_shell(proc, serial):
    # The pinned kernel runs boot diagnostics before entering its interactive
    # shell when no SIDE initrd is supplied. Wait for its prompt to settle.
    last = b""
    changed = time.monotonic()

    def ready(data):
        nonlocal last, changed
        meaningful = data.translate(None, b".! ")
        if meaningful != last:
            last, changed = meaningful, time.monotonic()
        return (len(data) > 1500 and b"RDY>" in meaningful
                and meaningful.rfind(b"RDY>") > meaningful.rfind(b"\n> ")
                and time.monotonic() - changed >= 2)

    return wait_for(proc, serial, ready, 90, "interactive kernel shell")


def run(out, os_root, kernel, fat_read_error=False):
    validate_output_path(out)
    out.mkdir(parents=True, exist_ok=False)
    report = {"passed": False, "commands": [], "launches": []}
    proc = client = err = None
    try:
        report.update(kernel_sha256=digest(kernel), compiler_sha256=digest(SEED), source_sha256=digest(SOURCE))
        expected_kernel = FAT_READ_KERNEL_SHA256 if fat_read_error else RECOVERY_KERNEL_SHA256
        if report["kernel_sha256"] != expected_kernel or report["compiler_sha256"] != COMPILER_SHA256:
            raise ValueError("kernel or compiler differs from pinned build")
        report["kernel_inputs_manifest"], _ = verify_os_inputs(os_root)

        def command(argv, name):
            report["commands"].append(argv)
            with (out / name).open("wb") as log:
                subprocess.run(argv, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=180)

        compiled, extracted = out / "compiled.elf", out / "signal_stats4.elf"
        command([sys.executable, "tools/anvil_compile.py", str(SOURCE), "-o", str(compiled),
                 "--compiler", str(SEED)], "compile.log")
        command(["objcopy", "--only-section=.text", "--strip-symbol=_start",
                 "--strip-symbol=main", str(compiled), str(extracted)], "extract.log")
        check_extracted(extracted)
        report.update(compiled_sha256=digest(compiled), extracted_sha256=digest(extracted))
        image = out / "disk.img"
        with image.open("xb") as f:
            f.truncate(64 * 1024 * 1024)
        command(["mkfs.vfat", "-F", "32", str(image)], "mkfs.log")
        prepared = []
        for filename, values in CASES:
            directory = out / filename.split(".")[0]
            directory.mkdir()
            artifact, provenance = materialize_guest_input(
                extracted, "signal_stats4", [str(v) for v in values], "0x04100000", directory)
            if artifact is None or provenance["input_sha256"] != report["extracted_sha256"]:
                raise ValueError("materialization failed or input changed")
            entry = validate_elf_admission(artifact.read_bytes())["entry"]
            command(["mcopy", "-i", str(image), str(artifact), "::" + filename.upper()],
                    filename + "-copy.log")
            copied = directory / "readback.elf"
            command(["mcopy", "-i", str(image), "::" + filename.upper(), str(copied)],
                    filename + "-readback.log")
            if digest(copied) != digest(artifact):
                raise ValueError("FAT file differs from materialized ELF")
            prepared.append((filename, values, artifact, copied, int(entry)))
        bad = out / "bad.elf"
        bad.write_bytes(bytes(64))
        command(["mcopy", "-i", str(image), str(bad), "::BAD.ELF"], "bad-copy.log")
        bad_readback = out / "bad-readback.elf"
        command(["mcopy", "-i", str(image), "::BAD.ELF", str(bad_readback)], "bad-readback.log")
        if digest(bad_readback) != digest(bad):
            raise ValueError("malformed FAT file differs from source")
        report["rejected_file_sha256"] = digest(bad)
        report["disk_sha256"] = digest(image)
        drive = f"id=d0,file={image},if=none,format=raw"
        if fat_read_error:
            target = fat32_first_sector(image, b"ALT     ELF")
            other = fat32_first_sector(image, b"APP     ELF")
            if target == other:
                raise ValueError("fault target overlaps another executable")
            config = out / "read-fault.conf"
            write_read_fault_config(config, target)
            drive = f"id=d0,file=blkdebug:{config}:{image},if=none,format=raw,rerror=report"
            report.update(fault_sector=target, fault_config_sha256=digest(config))
        serial, sock = out / "serial.log", out / "q.sock"
        kvm = os.access("/dev/kvm", os.W_OK)
        cmd = ["qemu-system-x86_64", "-machine", "q35", "-accel", "kvm" if kvm else "tcg",
               "-cpu", "Skylake-Client" if kvm else "qemu64", "-m", "512", "-display", "none",
               "-vga", "std", "-no-reboot", "-kernel", str(kernel),
               "-drive", drive,
               "-device", "ide-hd,drive=d0,bus=ide.0", "-serial", f"file:{serial}",
               "-qmp", f"unix:{sock},server=on,wait=off"]
        report["qemu_command"] = cmd
        err = (out / "qemu.err").open("wb")
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=err, start_new_session=True)
        wait_for_shell(proc, serial)
        client = QMP(sock)
        client.key("f9")
        ok, nonce, _, _ = shell_liveness_challenge(client, serial, 20)
        if not ok:
            raise ValueError("initial shell challenge failed")
        before = serial.stat().st_size
        client.type_text("fatinit")
        data = wait_for(proc, serial, lambda b: b"FA OK" in b[before:] or b"FA ER" in b[before:],
                        30, "FAT mount")
        if b"\n> fatinit\n" not in data[before:] or b"FA OK" not in data[before:]:
            raise ValueError("FAT mount failed")
        report["mount_challenge_nonce"] = nonce
        for index, (filename, values, artifact, copied, entry) in enumerate(prepared):
            ok, _, _, _ = shell_liveness_challenge(client, serial, 20)
            if not ok:
                raise ValueError("shell challenge after mount or previous launch failed")
            before = serial.stat().st_size
            client.type_text("run " + filename)
            data = wait_for(proc, serial, lambda b: guest_run_done(b[before:]), 30, "disk guest exit")
            payload = oracle(values).to_bytes(8, "little")
            if not launch_evidence(data[before:], filename, payload, entry):
                raise ValueError(f"disk guest evidence failed for {filename}")
            resumed, state, error = wait_for_kernel_resume(client, 5)
            if not resumed:
                raise ValueError(f"kernel did not resume: {error}")
            ok, nonce, _, challenge = shell_liveness_challenge(client, serial, 20)
            if not ok:
                raise ValueError("shell challenge after guest failed")
            final = serial.read_bytes()[before:]
            if not launch_evidence(final, filename, payload, entry):
                raise ValueError("late guest evidence mismatch")
            report["launches"].append({"file": filename, "inputs": values, "entry": entry,
                                       "payload_hex": payload.hex(), "elf_sha256": digest(artifact),
                                       "readback_sha256": digest(copied), "serial_before": before,
                                       "serial_sha256": hashlib.sha256(final).hexdigest(),
                                       "kernel_state": state, "challenge_nonce": nonce,
                                       "challenge_state": challenge})
            if index == 0:
                before = serial.stat().st_size
                client.type_text("run bad.elf")
                data = wait_for(proc, serial, lambda b: (
                    b"ELBAD" in b[before:] and b"RDY>" in b[before:].partition(b"ELBAD")[2]
                ), 30, "malformed ELF rejection")
                if not rejection_evidence(data[before:], "bad.elf"):
                    raise ValueError("malformed ELF rejection evidence failed")
                resumed, state, error = wait_for_kernel_resume(client, 5)
                if not resumed:
                    raise ValueError(f"kernel did not resume after rejection: {error}")
                ok, nonce, _, challenge = shell_liveness_challenge(client, serial, 20)
                if not ok or not rejection_evidence(serial.read_bytes()[before:], "bad.elf"):
                    raise ValueError("shell recovery after rejection failed")
                report["rejection"] = {
                    "file": "bad.elf", "sha256": digest(bad), "serial_before": before,
                    "kernel_state": state, "challenge_nonce": nonce, "challenge_state": challenge,
                    "serial_sha256": hashlib.sha256(serial.read_bytes()[before:]).hexdigest(),
                }
                if fat_read_error:
                    before = serial.stat().st_size
                    client.type_text("run alt.elf")
                    data = wait_for(proc, serial, lambda b: (
                        b"IOERR" in b[before:] and b"RDY>" in b[before:].partition(b"IOERR")[2]
                    ), 30, "FAT read error")
                    if not rejection_evidence(data[before:], "alt.elf", b"IOERR"):
                        raise ValueError("FAT read error evidence failed")
                    resumed, state, error = wait_for_kernel_resume(client, 5)
                    if not resumed:
                        raise ValueError(f"kernel did not resume after read error: {error}")
                    ok, nonce, _, challenge = shell_liveness_challenge(client, serial, 20)
                    final = serial.read_bytes()[before:]
                    if not ok or not rejection_evidence(final, "alt.elf", b"IOERR"):
                        raise ValueError("shell recovery after read error failed")
                    report["read_error"] = {
                        "file": "alt.elf", "serial_before": before, "kernel_state": state,
                        "challenge_nonce": nonce, "challenge_state": challenge,
                        "serial_sha256": hashlib.sha256(final).hexdigest(),
                    }
        if b"F V=" in serial.read_bytes():
            raise ValueError("kernel fault observed during boot or execution")
        if digest(image) != report["disk_sha256"] or digest(kernel) != expected_kernel:
            raise ValueError("disk or kernel changed during execution")
        if digest(SOURCE) != report["source_sha256"] or digest(SEED) != COMPILER_SHA256:
            raise ValueError("compiler inputs changed during execution")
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
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("os-root", "kernel", "out"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--fat-read-error", action="store_true",
                        help="inject one FAT data read error and verify recovery and retry")
    args = parser.parse_args()
    report = run(args.out.resolve(), args.os_root.resolve(), args.kernel.resolve(), args.fat_read_error)
    print(json.dumps({"passed": report["passed"], "error": report.get("error")}, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
