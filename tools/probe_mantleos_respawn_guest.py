#!/usr/bin/env python3
"""Check two launches of one compiled guest in the same MantleOS boot."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.probe_mantleos_compiled_console_guest import build_input, check_input, digest
from tools.probe_mantleos_writev_guest import observed_chunks
from tools.test_mantleos_binary_vertical import (
    QMP, evaluate_guest_evidence, guest_run_done, make_sidecar,
    materialize_guest_input, shell_liveness_challenge, validate_elf_admission,
    validate_release_app, verify_os_inputs, wait_for, wait_for_kernel_resume,
)


def launch_evidence(prelaunch, tail, entry):
    """Require exactly one fresh launch and one matching exit in this interval."""
    if tail.count(b"\n> spawn\n") != 1:
        return False
    flat = tail.replace(b".", b"").replace(b"!", b"")
    if len(re.findall(rb"SP E=[0-9A-Fa-f]+ X=[0-9A-Fa-f]+ K=1", flat)) != 1:
        return False
    result = evaluate_guest_evidence(prelaunch, tail, b"OS", 42, entry)
    return bool(result["passed"] and observed_chunks(tail, (b"OS", b"32", b"!")))


def validate_output_path(out):
    # QEMU interprets commas and colons in chardev/QMP option strings.
    if any(ch in str(out) for ch in ",:\n\r\0"):
        raise ValueError("output path contains QEMU option separators")
    if len(os.fsencode(out / "q.sock")) >= 108:
        raise ValueError("output path too long for QMP socket")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("os-root", "kernel", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    validate_output_path(out)
    out.mkdir(parents=True, exist_ok=False)
    report = {"passed": False, "launches": []}
    proc = client = err = None
    try:
        sock = out / "q.sock"
        manifest, _ = verify_os_inputs(args.os_root.resolve())
        report["kernel_inputs_manifest"] = manifest
        report["kernel_sha256"] = digest(args.kernel)
        commands = []
        elf = build_input(out, commands)
        report["build_commands"] = commands
        check_input(elf)
        report["input_sha256"] = digest(elf)
        artifact, provenance = materialize_guest_input(
            elf, "_start", [], "0x04100000", out, ["fixture"], process_auxv=True
        )
        report["dropin"] = provenance
        if artifact is None:
            raise ValueError("materialization failed")
        if (provenance["input_sha256"] != report["input_sha256"]
                or digest(Path(provenance["input_snapshot"])) != report["input_sha256"]):
            raise ValueError("materialized input snapshot mismatch")
        raw = artifact.read_bytes()
        if len(raw) > 6291456 - 32:
            raise ValueError("guest exceeds staging envelope")
        admission = validate_elf_admission(raw)
        validate_release_app(args.os_root.resolve(), artifact)
        entry = int(admission["entry"])
        report["artifact_sha256"] = digest(artifact)
        sidecar = out / "guest.side"
        sidecar.write_bytes(make_sidecar(raw))
        report["sidecar_sha256"] = digest(sidecar)
        serial = out / "serial.log"
        kvm = os.access("/dev/kvm", os.W_OK)
        command = ["qemu-system-x86_64", "-machine", "q35", "-accel", "kvm" if kvm else "tcg",
                   "-cpu", "Skylake-Client" if kvm else "qemu64", "-m", "512",
                   "-display", "none", "-vga", "std", "-no-reboot", "-kernel",
                   str(args.kernel.resolve()), "-initrd", str(sidecar), "-serial",
                   f"file:{serial}", "-qmp", f"unix:{sock},server=on,wait=off"]
        report["qemu_command"] = command
        err = (out / "qemu.err").open("wb")
        proc = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=err, start_new_session=True)
        report["qemu_pid"] = proc.pid
        wait_for(proc, serial, lambda s: len(s) > 1500 and (s.endswith(b"....") or b"RDY>" in s),
                 60, "boot heartbeat")
        client = QMP(sock)
        client.key("f9")
        time.sleep(1)
        for index in range(2):
            before = serial.stat().st_size
            client.type_text("spawn")
            data = wait_for(proc, serial, lambda s: guest_run_done(s[before:]), 30, "guest exit")
            if not launch_evidence(data[:before], data[before:], entry):
                raise ValueError(f"launch {index + 1} evidence mismatch")
            resumed, state, error = wait_for_kernel_resume(client, 5)
            if not resumed:
                raise ValueError(f"launch {index + 1} kernel resume failed: {error}")
            ok, nonce, _, challenge_state = shell_liveness_challenge(client, serial, 15)
            if not ok:
                raise ValueError(f"launch {index + 1} shell challenge failed")
            # Re-evaluate after the challenge to catch late faults/markers.
            final = serial.read_bytes()
            if not launch_evidence(final[:before], final[before:], entry):
                raise ValueError(f"launch {index + 1} final evidence mismatch")
            report["launches"].append({"index": index + 1, "serial_before": before,
                                       "serial_after": len(final),
                                       "serial_sha256": hashlib.sha256(final[before:]).hexdigest(),
                                       "kernel_state": state,
                                       "challenge_nonce": nonce, "challenge_state": challenge_state})
        if (digest(args.kernel) != report["kernel_sha256"]
                or digest(artifact) != report["artifact_sha256"]
                or digest(sidecar) != report["sidecar_sha256"]
                or digest(elf) != report["input_sha256"]):
            raise ValueError("guest inputs changed during boot")
        report["passed"] = True
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as exc:
        report["error"] = str(exc)
    finally:
        if client is not None:
            try:
                client.close()
            except OSError:
                pass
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
    print(json.dumps({"passed": report["passed"], "report": str(out / "probe-report.json"),
                      "error": report.get("error")}, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
