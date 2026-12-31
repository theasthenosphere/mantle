#!/usr/bin/env python3
"""Export a replayed snapshot from a guest and cold-resume it from FAT."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.build_native_modules import MODULES, bundle
from tools.build_mantleos_pinned_kernel import COMPILER_SHA256, FAT_SYSCALL_KERNEL_SHA256
from tools.probe_mantleos_chain_signed_guest import SEED, prepare_heap
from tools.probe_mantleos_chain_fat_sequential_guest import batch_vectors
from tools.probe_mantleos_chain_fat_signed_guest import launch_evidence
from tools.probe_mantleos_fat_exec_guest import wait_for_shell
from tools.probe_mantleos_respawn_guest import validate_output_path
from tools.test_chain_snapshot_range import snapshot
from tools.test_native_modules import words
from tools.test_mantleos_binary_vertical import (
    QMP, guest_run_done, shell_liveness_challenge, validate_elf_admission,
    verify_os_inputs, wait_for, wait_for_kernel_resume,
)

SOURCE = ROOT / "tools/fixtures/mantleos_chain_persist_guest.ub"
SNAP_SIZE = 242
FRAME_BEGIN = b"PERSIST_BEGIN"
FRAME_END = b"PERSIST_END"
MARKERS = (b"EXP_GOOD", b"RES_GOOD", b"RES_BAD!")
NAMES = ("export.elf", "resume.elf", "reject.elf")


def sha(data):
    return hashlib.sha256(data).digest()


def vectors_persist():
    initial, head1, head2, records, registry = batch_vectors()
    cp = b"UBEL-CKPT-v1\0" + struct.pack(">QQQ", 77, 0, 100) + initial
    cp += struct.pack(">Q6Q", 3, 100, 0, 0, 0, 0, 0)
    snap = snapshot(1, 101, head1, [75, 25, 0], [1, 0, 0], registry)
    if len(cp) != 125 or len(snap) != SNAP_SIZE or len(records) != 432:
        raise ValueError("unexpected fixture layout")
    return cp, snap, records[:216], records[216:], registry, head2


def extract_snapshot(tail, expected):
    if tail.count(FRAME_BEGIN) != 1 or tail.count(FRAME_END) != 1:
        raise ValueError("missing or repeated snapshot frame")
    before, _, rest = tail.partition(FRAME_BEGIN)
    encoded, _, after = rest.partition(FRAME_END)
    if not re.fullmatch(rb"[0-9a-f]{%d}" % (2 * len(expected)), encoded):
        raise ValueError("invalid snapshot frame")
    actual = bytes.fromhex(encoded.decode("ascii"))
    if actual != expected:
        raise ValueError("guest snapshot differs from independent encoding")
    return actual, before + after


def fixture_source(case, v):
    if case not in range(3):
        raise ValueError("unknown persistence case")
    cp, snap, first, second, registry, head2 = v
    from tools.probe_mantleos_chain_signed_guest import vector_fn
    declarations = vector_fn("registry", registry)
    if case == 0:
        name, size, expected = b"INPUT", len(cp + first), sha(cp + first)
        action = f"""
    let mut cp: Vec<u8> = Vec::new();
    let mut record: Vec<u8> = Vec::new();
    i = 0;
    while i < 125 {{ cp.push(wire[i]); i = i + 1; }}
    i = 0;
    while i < 216 {{ record.push(wire[i + 125]); i = i + 1; }}
    let cp_digest: [u32; 8] = {words(sha(cp))};
    let result = match persist_export(&cp, &cp_digest, &record, &registry) {{
        Some(s) => s, None => {{ return 13; }},
    }};
    let expected: [u32; 8] = {words(sha(snap))};
    if result.len() != {SNAP_SIZE} || !native_ledger::ledger_equal(&native_ledger::sha256(&result), &expected) {{ return 14; }}
    let hex = persist_hex(&result);
    let mut frame: Vec<u8> = Vec::new();
    {''.join(f'frame.push({b}u8);' for b in FRAME_BEGIN)}
    i = 0;
    while i < hex.len() {{ frame.push(hex[i]); i = i + 1; }}
    {''.join(f'frame.push({b}u8);' for b in FRAME_END)}
    let addr: usize = __ubeloer_volatile_read64(&frame as usize);
    if __ubeloer_syscall3(1, 1, addr, frame.len()) != frame.len() {{ return 15; }}
"""
    else:
        name = b"STATE" if case == 1 else b"BAD"
        altered = bytearray(snap)
        altered[-1] ^= 1
        expected = sha((snap if case == 1 else altered) + second)
        size = SNAP_SIZE + len(second)
        action = f"""
    let mut state: Vec<u8> = Vec::new();
    let mut record: Vec<u8> = Vec::new();
    i = 0;
    while i < {SNAP_SIZE} {{ state.push(wire[i]); i = i + 1; }}
    i = 0;
    while i < 216 {{ record.push(wire[i + {SNAP_SIZE}]); i = i + 1; }}
    let state_digest: [u32; 8] = {words(sha(snap))};
    let head: [u32; 8] = {words(head2)};
    if !persist_resume(&state, &state_digest, &record, &head, {case - 1}) {{ return 13; }}
"""
    name_word = int.from_bytes(name.ljust(8, b"\0"), "little")
    marker = int.from_bytes(MARKERS[case], "little")
    return declarations + SOURCE.read_text() + f"""
fn main() -> i32 {{
    let registry = make_registry();
    let mut wire: Vec<u8> = Vec::with_capacity({size});
    let mut i: usize = 0;
    while i < {size} {{ wire.push(0u8); i = i + 1; }}
    let name: u64 = {name_word}u64;
    let name_ptr: usize = &name as usize;
    let dest: usize = __ubeloer_volatile_read64(&wire as usize);
    if __ubeloer_syscall3(30, name_ptr, dest, {size}) != {size} {{ return 11; }}
    let wire_digest: [u32; 8] = {words(expected)};
    if !native_ledger::ledger_equal(&native_ledger::sha256(&wire), &wire_digest) {{ return 12; }}
    {action}
    let marker: u64 = {marker}u64;
    let addr: usize = &marker as usize;
    if __ubeloer_syscall3(1, 1, addr, 8) != 8 {{ return 16; }}
    {42 + case}
}}
"""


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(out, os_root, kernel):
    validate_output_path(out)
    out.mkdir(parents=True, exist_ok=False)
    report = {"passed": False, "commands": [], "launches": [], "mode": "host-mediated-cold-FAT"}
    def command(argv, log):
        report["commands"].append(argv)
        with (out / log).open("wb") as f:
            subprocess.run(argv, cwd=ROOT, stdout=f, stderr=subprocess.STDOUT, check=True, timeout=180)
    @contextmanager
    def boot(phase, image):
        serial, sock = out / (phase + ".serial"), out / (phase + ".sock")
        kvm = os.access("/dev/kvm", os.W_OK)
        cmd = ["qemu-system-x86_64", "-machine", "q35", "-accel", "kvm" if kvm else "tcg",
               "-cpu", "Skylake-Client" if kvm else "qemu64", "-m", "512", "-display", "none",
               "-vga", "std", "-no-reboot", "-kernel", str(kernel),
               "-drive", f"id=d0,file={image},if=none,format=raw",
               "-device", "ide-hd,drive=d0,bus=ide.0", "-serial", f"file:{serial}",
               "-qmp", f"unix:{sock},server=on,wait=off"]
        report["commands"].append(cmd)
        client = None
        with (out / (phase + ".qemu.err")).open("wb") as err:
            proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=err, start_new_session=True)
            try:
                wait_for_shell(proc, serial)
                client = QMP(sock)
                client.key("f9")
                if not shell_liveness_challenge(client, serial, 20)[0]:
                    raise ValueError("shell challenge failed")
                start = serial.stat().st_size
                client.type_text("fatinit")
                data = wait_for(proc, serial, lambda b: b"FA OK" in b[start:] or b"FA ER" in b[start:], 30, "FAT mount")
                if b"\n> fatinit\n" not in data[start:] or b"FA OK" not in data[start:]:
                    raise ValueError("FAT mount failed")
                yield proc, client, serial
                if b"F V=" in serial.read_bytes():
                    raise ValueError("guest fault in serial")
            finally:
                if client is not None:
                    client.close()
                if proc.poll() is None:
                    try:
                        os.killpg(proc.pid, signal.SIGTERM)
                        proc.wait(timeout=5)
                    except ProcessLookupError:
                        pass
                    except subprocess.TimeoutExpired:
                        os.killpg(proc.pid, signal.SIGKILL)
                        proc.wait(timeout=5)
    def launch(session, case, entry):
        proc, client, serial = session
        if not shell_liveness_challenge(client, serial, 20)[0]:
            raise ValueError("pre-launch challenge failed")
        start = serial.stat().st_size
        client.type_text("run " + NAMES[case])
        data = wait_for(proc, serial, lambda b: guest_run_done(b[start:]), 180, "guest exit")
        tail = data[start:]
        snapshot_bytes = None
        if case == 0:
            snapshot_bytes, tail = extract_snapshot(tail, v[1])
        if not launch_evidence(tail, NAMES[case], MARKERS[case], 42 + case, entry):
            raise ValueError("guest launch evidence failed: " + NAMES[case])
        resumed, state, error = wait_for_kernel_resume(client, 5)
        if not resumed:
            raise ValueError("kernel resume failed: " + error)
        ok, nonce, _, challenge = shell_liveness_challenge(client, serial, 20)
        late = serial.read_bytes()[start:]
        if case == 0:
            _, late = extract_snapshot(late, v[1])
        if not ok or not launch_evidence(late, NAMES[case], MARKERS[case], 42 + case, entry):
            raise ValueError("late guest evidence failed")
        report["launches"].append({"name": NAMES[case], "exit": 42 + case, "entry": entry,
            "serial_before": start, "serial_sha256": sha(serial.read_bytes()[start:]).hex(),
            "kernel_state": state, "challenge_nonce": nonce, "challenge_state": challenge})
        return snapshot_bytes
    try:
        if digest(kernel) != FAT_SYSCALL_KERNEL_SHA256 or digest(SEED) != COMPILER_SHA256:
            raise ValueError("kernel or compiler differs from pinned build")
        report.update(kernel_sha256=digest(kernel), compiler_sha256=digest(SEED),
                      kernel_inputs_manifest=verify_os_inputs(os_root)[0])
        inputs = [Path(__file__).resolve(), SOURCE, ROOT / "tools/probe_mantleos_chain_fat_sequential_guest.py",
                  ROOT / "tools/probe_mantleos_chain_signed_guest.py", ROOT / "tools/test_chain_finality_certificate.py",
                  ROOT / "tools/test_chain_snapshot_range.py", ROOT / "tools/test_chain_replay_ed25519.py",
                  ROOT / "tools/test_native_modules.py", ROOT / "tools/build_native_modules.py",
                  ROOT / "tools/build_mantleos_pinned_kernel.py", ROOT / "tools/test_mantleos_binary_vertical.py",
                  ROOT / "tools/probe_mantleos_chain_fat_signed_guest.py",
                  ROOT / "tools/probe_mantleos_fat_exec_guest.py",
                  ROOT / "tools/probe_mantleos_respawn_guest.py",
                  ROOT / "mantle_primitives/self_compiler/mom/elf_lifter.py"]
        inputs += [ROOT / name for files in MODULES.values() for name in files]
        hashes = {str(p.relative_to(ROOT)): digest(p) for p in inputs}
        report["source_sha256"] = hashes
        v = vectors_persist()
        image = out / "disk.img"
        with image.open("xb") as f:
            f.truncate(64 * 1024 * 1024)
        command(["mkfs.vfat", "-F", "32", str(image)], "mkfs.log")
        def copy_to_fat(name, content):
            src, readback = out / ("src-" + name), out / ("readback-" + name)
            src.write_bytes(content)
            command(["mcopy", "-i", str(image), str(src), "::" + name], name + "-copy.log")
            command(["mcopy", "-i", str(image), "::" + name, str(readback)], name + "-read.log")
            if readback.read_bytes() != content:
                raise ValueError("FAT readback mismatch")
        entries = []
        for case in range(3):
            entry, unit = out / f"entry-{case}.ub", out / f"unit-{case}.ub"
            raw, elf = out / f"raw-{case}.elf", out / f"guest-{case}.elf"
            entry.write_text(fixture_source(case, v))
            unit.write_text(bundle(entry))
            command([str(SEED), str(unit), str(raw), "--os"], f"compile-{case}.log")
            elf.write_bytes(prepare_heap(raw.read_bytes()))
            entries.append(int(validate_elf_admission(elf.read_bytes())["entry"]))
            copy_to_fat(NAMES[case].upper(), elf.read_bytes())
        copy_to_fat("INPUT", v[0] + v[2])
        before = digest(image)
        with boot("export", image) as session:
            exported = launch(session, 0, entries[0])
        if digest(image) != before:
            raise ValueError("guest changed FAT during export")
        (out / "exported.snapshot").write_bytes(exported)
        # The host writes FAT only while QEMU is stopped. This is deliberately
        # a mediated persistence bridge, not a guest filesystem write API.
        second = v[3]
        corrupt = bytearray(exported)
        corrupt[-1] ^= 1
        copy_to_fat("STATE", exported + second)
        copy_to_fat("BAD", bytes(corrupt) + second)
        persisted = digest(image)
        with boot("resume", image) as session:
            launch(session, 1, entries[1])
            launch(session, 2, entries[2])
        if digest(image) != persisted or digest(kernel) != FAT_SYSCALL_KERNEL_SHA256 or digest(SEED) != COMPILER_SHA256:
            raise ValueError("disk or pinned binary changed")
        if any(digest(ROOT / p) != h for p, h in hashes.items()):
            raise ValueError("source changed during probe")
        report.update(snapshot_sha256=sha(exported).hex(), initial_disk_sha256=before,
                      persisted_disk_sha256=persisted, passed=True)
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as exc:
        report["error"] = str(exc)
    finally:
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
