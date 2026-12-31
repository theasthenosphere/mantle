#!/usr/bin/env python3
"""Authenticate two FAT models and execute their bounded ensemble."""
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

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
from tools.build_mantleos_pinned_kernel import COMPILER_SHA256, FAT_SYSCALL_KERNEL_SHA256
from tools.i8_variable_network_oracle import encode_variable
from tools.i8_batch16_oracle import encode_batch16
from tools.i8_ensemble_oracle import evaluate_ensemble, OUTPUT_WORDS
from tools.i8_packed_network_oracle import encode_features
from tools.probe_mantleos_compiled_console_guest import digest
from tools.probe_mantleos_fat_exec_guest import wait_for_shell
from tools.probe_mantleos_respawn_guest import validate_output_path
from tools.i8_variable_guest_source import guest_unit, MODEL
from tools.i8_sha256_40_guest_source import SHA_SOURCE
from tools.test_mantleos_binary_vertical import (
    QMP, evaluate_guest_evidence, guest_run_done, shell_liveness_challenge,
    validate_elf_admission, verify_os_inputs, wait_for, wait_for_kernel_resume,
)
from mantle_primitives.self_compiler.mom.elf_lifter import parse_elf64

SEED = ROOT / "mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed"
SOURCE = ROOT / "mantle_primitives/native_inference/inference.ub"
ASM = ROOT / "tools/fixtures/mantleos_i8_ensemble_loader.S"
LINK = ROOT / "tools/fixtures/mantleos_i8_file_loader.ld"
HIDDEN = ((2, -1, 3, 0, 1), (-3, 2, 0, 1, -2), (1, -2, -1, 3, 3))
OUTPUT = ((2, -1, 1, 2), (-2, 3, -1, -3), (1, 1, -2, 1))


def cases():
    a = encode_variable(HIDDEN, OUTPUT)
    b = encode_variable(HIDDEN[:2], ((2, -1, 2), (-1, 3, -3), (1, 2, -1)))
    single_a = encode_variable(HIDDEN[:1], ((2, 1),))
    single_b = encode_variable(HIDDEN[:2], ((-1, 2, 3),))
    mismatch = encode_variable(HIDDEN[:2], ((2, -1, 2), (-1, 3, -3)))
    bad_b = b[:-1] + bytes([b[-1] ^ 1])
    tampered_a = encode_variable(HIDDEN, OUTPUT[::-1])
    features = [encode_features((i - 8, 7 - i, (i % 7) - 3, (i % 5) - 2))
                for i in range(16)]
    invalid = list(features)
    invalid[-1] = encode_features((0, 0, -16, 0))
    sha = lambda data: hashlib.sha256(data).digest()
    batch = encode_batch16(features)
    return (
        (a, sha(a), b, sha(b), batch),
        (b, sha(b), a, sha(a), batch),
        (a, sha(a), a, sha(a), encode_batch16(features[:5])),
        (single_a, sha(single_a), single_b, sha(single_b), encode_batch16(features[:1])),
        (a, sha(a), mismatch, sha(mismatch), batch),
        (a, sha(a), b, bytes([sha(b)[0] ^ 1]) + sha(b)[1:], batch),
        (tampered_a, sha(a), b, sha(b), batch),
        (a, sha(a), None, sha(b), batch),
        (a, sha(a), bad_b, sha(bad_b), batch),
        (a, sha(a), b, sha(b), encode_batch16(invalid)),
        (a, sha(a), b, sha(b), batch[:-1]),
        (a, sha(a), b, sha(b), batch + bytes(1)),
        (None, sha(a), b, sha(b), batch),
        (a, sha(a), b, sha(b), None),
    )


def attributable_payload(tail, filename, entry, expected):
    """Require one launch, one exit and the complete atomic batch payload."""
    launch = b"\n> run " + filename.encode("ascii") + b"\n"
    if tail.count(launch) != 1 or b"F V=" in tail:
        return None
    rest = tail.partition(launch)[2]
    before_exit, marker, _ = rest.partition(b"SP E=")
    if not marker:
        return None
    payload = struct.pack(f"<{OUTPUT_WORDS}Q", *expected)
    if re.fullmatch(rb"[.!]*" + re.escape(payload) + rb"[.!]*", before_exit) is None:
        return None
    flat = tail.replace(b".", b"").replace(b"!", b"")
    if len(re.findall(rb"SP E=[0-9A-Fa-f]+ X=[0-9A-Fa-f]+ K=1", flat)) != 1:
        return None
    check = evaluate_guest_evidence(b"", tail, payload, 42, entry)
    return payload if check["passed"] else None


def finalize_serial_evidence(report, serial):
    """Check the complete serial log after QEMU has stopped."""
    if not report["passed"]:
        return
    try:
        if b"F V=" in serial.read_bytes():
            raise ValueError("fault in complete guest serial log")
    except (OSError, ValueError) as exc:
        report.update(passed=False, error=str(exc))


def run(out, os_root, kernel):
    validate_output_path(out)
    out.mkdir(parents=True, exist_ok=False)
    report = {"passed": False, "commands": [], "launches": []}
    proc = client = err = None
    try:
        report.update(kernel_sha256=digest(kernel), compiler_sha256=digest(SEED),
                      native_sha256=digest(SOURCE), sha_source_sha256=digest(SHA_SOURCE),
                      model_source_sha256=digest(MODEL),
                      asm_sha256=digest(ASM), link_sha256=digest(LINK))
        if report["kernel_sha256"] != FAT_SYSCALL_KERNEL_SHA256 or report["compiler_sha256"] != COMPILER_SHA256:
            raise ValueError("kernel or compiler differs from requested pin")
        report["kernel_inputs_manifest"], _ = verify_os_inputs(os_root)
        inputs = [Path(__file__).resolve(), SOURCE, SHA_SOURCE, MODEL, ASM, LINK,
                  *(ROOT / "tools" / name for name in (
                      "build_mantleos_pinned_kernel.py", "probe_mantleos_compiled_console_guest.py",
                      "probe_mantleos_fat_exec_guest.py", "probe_mantleos_respawn_guest.py",
                      "i8_ensemble_oracle.py", "i8_batch16_oracle.py", "i8_batch_fat_oracle.py", "i8_variable_guest_source.py",
                      "i8_variable_network_oracle.py", "i8_sha256_40_guest_source.py",
                      "i8_checked_network_oracle.py", "i8_packed_network_oracle.py",
                      "test_i8_checked_network.py", "test_i8_packed_network.py",
                      "test_mantleos_binary_vertical.py"))]
        report["source_sha256"] = {str(p.relative_to(ROOT)): digest(p) for p in inputs}

        def command(argv, name):
            argv = list(map(str, argv))
            report["commands"].append(argv)
            with (out / name).open("wb") as log:
                subprocess.run(argv, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                               check=True, timeout=180)

        unit, compiled, raw = out / "unit.ub", out / "compiled.elf", out / "native.bin"
        unit.write_text(guest_unit())
        command(["python3", "tools/anvil_compile.py", unit, "-o", compiled, "--compiler", SEED], "compile.log")
        image = parse_elf64(compiled.read_bytes())
        text = next(s for s in image.sections if s.name == ".text")
        functions = [s for s in image.symbols if s.st_type == 2 and
                     (s.name.startswith("native_variable_sha::") or s.name.startswith("native_inference::"))]
        names = {"native_variable_sha::__ub_priv_rotr", "native_variable_sha::verify_sha256_variable",
                 "native_inference::__ub_priv_i8_variable_row", "native_inference::infer_i8_variable_network4",
                 "native_inference::infer_i8_dot4", "native_inference::__ub_priv_i8_model_row",
                 "native_inference::__ub_priv_i8_model_eval", "native_inference::__ub_priv_i8_model_feature",
                 "native_inference::__ub_priv_i8_blob_byte", "native_inference::infer_i8_packed_network4",
                 "native_inference::infer_i8_checked_network4"}
        if len(functions) != len(names) or {s.name for s in functions} != names:
            raise ValueError("unexpected native function set")
        if any(s.st_shndx != text.index or s.st_size <= 0 or s.st_value < text.sh_addr or
               s.st_size > text.sh_size - (s.st_value - text.sh_addr) for s in functions):
            raise ValueError("native function outside text")
        start = min(s.st_value for s in functions)
        end = max(s.st_value + s.st_size for s in functions)
        verify = next(s for s in functions if s.name == "native_variable_sha::verify_sha256_variable").st_value - start
        infer = next(s for s in functions if s.name == "native_inference::infer_i8_variable_network4").st_value - start
        # No external calls, syscalls or RIP-relative data references may survive
        # relocation into the freestanding image.
        command(["objdump", "-d", "--no-show-raw-insn", f"--start-address={start:#x}",
                 f"--stop-address={end:#x}", compiled], "native-disassembly.log")
        disassembly = (out / "native-disassembly.log").read_text()
        for line in disassembly.splitlines():
            instruction = re.match(r"\s*[0-9a-f]+:\s+(.*)", line)
            if not instruction:
                continue
            op = instruction[1]
            if re.search(r"\b(?:syscall|sysenter|int|int3)\b|\(%rip\)", op):
                raise ValueError("native code has external state or syscall: " + op)
            if re.match(r"call\b", op):
                target = re.match(r"call\s+([0-9a-f]+)\b", op)
                if not target or not start <= int(target[1], 16) < end:
                    raise ValueError("native call outside extracted text: " + op)
        whole_text = out / "text.bin"
        command(["objcopy", "-O", "binary", "--only-section=.text", compiled, whole_text], "extract.log")
        if whole_text.stat().st_size != text.sh_size:
            raise ValueError("native text extraction size mismatch")
        raw.write_bytes(whole_text.read_bytes()[start - text.sh_addr:end - text.sh_addr])
        report.update(native_text_sha256=digest(raw), verify_offset=verify, inference_offset=infer,
                      unit_sha256=digest(unit))

        disk = out / "disk.img"
        with disk.open("xb") as f:
            f.truncate(64 * 1024 * 1024)
        command(["mkfs.vfat", "-F", "32", "-s", "2", disk], "mkfs.log")
        prepared = []
        for index, (model_a, trust_a, model_b, trust_b, batch) in enumerate(cases()):
            app = f"g{index}.elf"
            name_a, name_b, input_name = f"A{index}.BIN", f"B{index}.BIN", f"I{index}.BIN"
            expected = evaluate_ensemble(model_a, trust_a, model_b, trust_b, batch)
            obj, elf = out / (app + ".o"), out / app
            anchor_a, anchor_b = out / (app + ".a"), out / (app + ".b")
            for anchor, trusted in ((anchor_a, trust_a), (anchor_b, trust_b)):
                anchor.write_bytes(struct.pack("<8Q", *struct.unpack(">8I", trusted)))
            command(["clang", "-c", "-x", "assembler-with-cpp",
                     f'-DMODEL_A="{name_a}"', f'-DMODEL_B="{name_b}"', f'-DINPUT_NAME="{input_name}"',
                     f'-DNATIVE_PATH="{raw}"', f'-DTRUST_A="{anchor_a}"', f'-DTRUST_B="{anchor_b}"',
                     f"-DVERIFY_OFFSET={verify}", f"-DINFER_OFFSET={infer}", ASM, "-o", obj], app + "-asm.log")
            command(["ld", "-nostdlib", "-T", LINK, "-o", elf, obj], app + "-link.log")
            admission = validate_elf_admission(elf.read_bytes())
            files = [(app.upper(), elf)]
            for name, content in ((name_a, model_a), (name_b, model_b), (input_name, batch)):
                if content is not None:
                    path = out / name
                    path.write_bytes(content)
                    files.append((name, path))
            for name, path in files:
                command(["mcopy", "-i", disk, path, "::" + name], name + "-copy.log")
                readback = out / (name + ".readback")
                command(["mcopy", "-i", disk, "::" + name, readback], name + "-readback.log")
                if digest(readback) != digest(path):
                    raise ValueError("FAT readback mismatch for " + name)
            prepared.append((app, expected, admission["entry"]))
        report["disk_sha256"] = digest(disk)
        serial, sock = out / "serial.log", out / "q.sock"
        kvm = os.access("/dev/kvm", os.W_OK)
        cmd = ["qemu-system-x86_64", "-machine", "q35", "-accel", "kvm" if kvm else "tcg",
               "-cpu", "Skylake-Client" if kvm else "qemu64", "-m", "512", "-display", "none",
               "-vga", "std", "-no-reboot", "-kernel", str(kernel),
               "-drive", f"id=d0,file={disk},if=none,format=raw", "-device", "ide-hd,drive=d0,bus=ide.0",
               "-serial", f"file:{serial}", "-qmp", f"unix:{sock},server=on,wait=off"]
        report["qemu_command"] = cmd
        err = (out / "qemu.err").open("wb")
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=err, start_new_session=True)
        wait_for_shell(proc, serial)
        client = QMP(sock)
        client.key("f9")
        ok, nonce, _, _ = shell_liveness_challenge(client, serial, 20)
        if not ok:
            raise ValueError("initial shell challenge failed")
        report["initial_challenge"] = nonce
        before = serial.stat().st_size
        client.type_text("fatinit")
        data = wait_for(proc, serial, lambda b: b"FA OK" in b[before:] or b"FA ER" in b[before:], 30, "FAT mount")
        if b"\n> fatinit\n" not in data[before:] or b"FA OK" not in data[before:]:
            raise ValueError("FAT mount failed")
        for app, expected, entry in prepared:
            ok, _, _, _ = shell_liveness_challenge(client, serial, 20)
            if not ok:
                raise ValueError("shell challenge failed before launch")
            before = serial.stat().st_size
            client.type_text("run " + app)
            data = wait_for(proc, serial, lambda b: guest_run_done(b[before:]), 30, "batch guest exit")
            payload = attributable_payload(data[before:], app, entry, expected)
            if payload is None:
                raise ValueError("batch guest evidence mismatch for " + app)
            resumed, state, error = wait_for_kernel_resume(client, 5)
            if not resumed:
                raise ValueError("kernel did not resume: " + error)
            ok, nonce, _, challenge = shell_liveness_challenge(client, serial, 20)
            if not ok or attributable_payload(serial.read_bytes()[before:], app, entry, expected) != payload:
                raise ValueError("late guest evidence or shell challenge failed")
            report["launches"].append({"app": app, "expected": expected,
                "payload_hex": payload.hex(), "entry": entry, "serial_before": before,
                "kernel_state": state, "challenge_nonce": nonce, "challenge_state": challenge})
        if b"F V=" in serial.read_bytes() or digest(disk) != report["disk_sha256"]:
            raise ValueError("fault or disk changed during execution")
        if (digest(kernel) != FAT_SYSCALL_KERNEL_SHA256 or digest(SEED) != COMPILER_SHA256 or
                digest(SOURCE) != report["native_sha256"] or digest(SHA_SOURCE) != report["sha_source_sha256"] or digest(MODEL) != report["model_source_sha256"] or digest(ASM) != report["asm_sha256"] or
                digest(LINK) != report["link_sha256"] or digest(raw) != report["native_text_sha256"]):
            raise ValueError("inputs changed during execution")
        if any(digest(ROOT / name) != value for name, value in report["source_sha256"].items()):
            raise ValueError("source inputs changed during execution")
        report["passed"] = True
    except (OSError, ValueError, KeyError, StopIteration, RuntimeError, subprocess.SubprocessError) as exc:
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
        # QEMU may have written additional bytes after the earlier check.
        finalize_serial_evidence(report, out / "serial.log")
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
