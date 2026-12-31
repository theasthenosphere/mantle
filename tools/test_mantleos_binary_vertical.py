#!/usr/bin/env python3
"""QEMU guest gate for the MantleOS binary vertical.

Builds or accepts a pinned MantleOS kernel, validates a guest ELF against the
kernel's admission contract (and the release validator when the local OS tree
is present), wraps it in the existing SIDE sidecar, boots QEMU, invokes the
existing `spawn` verb through QMP, and records the guest serial log/report.

This gate produces guest evidence only.  Host Linux execution of an artifact is
not accepted as a MantleOS boot result.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import socket
import string
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

if __package__:
    from .mantle_dropin import _read_binary, _parse_process_random_hex
else:
    from mantle_dropin import _read_binary, _parse_process_random_hex

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_COMPILER = ROOT / "ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed"
CONTROL_SOURCE = """{fn: main}
  @ret :: i32 :
  @word :: u64 : 2897554041228876
  @addr :: usize : (cast (ref word) usize)
  @written :: usize : (fcall __ubeloer_syscall3 1 1 addr 7)
  ~result 42
{/fn: main}
"""

LOAD_MIN = 0x04000000
LOAD_MAX = 0x041E0000
ABI_NOTE_NAME = b"UBELoER\x00"
ABI_NOTE_DESC = struct.pack("<IIII", 1, 0, 23, 0)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256(path.read_bytes())


def fail(message: str) -> None:
    raise SystemExit(f"test_mantleos_binary_vertical: {message}")


def verify_os_inputs(os_root: Path) -> Tuple[Dict[str, str], Path]:
    kernel_dir = os_root / "kernel"
    manifest_path = kernel_dir / "inputs.sha256.json"
    if not manifest_path.is_file():
        fail(f"missing kernel input manifest: {manifest_path}")
    manifest = json.loads(manifest_path.read_text())
    for name, expected in manifest.items():
        path = kernel_dir / name
        if not path.is_file():
            fail(f"missing pinned kernel input: {name}")
        actual = sha256_file(path)
        if actual != expected:
            fail(f"kernel input hash mismatch: {name} ({actual} != {expected})")
    return manifest, kernel_dir


def validate_elf_admission(data: bytes) -> Dict[str, object]:
    """Python mirror of os/kernel/kern_v22k/elf_preflight.ub::elf_admit.

    The staging offset/length envelope is checked separately by the caller; this
    validates the ELF bytes themselves with the exact accept/reject invariants
    used by the kernel preflight.
    """
    if len(data) < 64:
        raise ValueError("ELF smaller than 64-byte header")
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic != 0x464C457F:
        raise ValueError("bad ELF magic")
    if struct.unpack_from("<I", data, 4)[0] & 0xFFFFFF != 0x010102:
        raise ValueError("expected ELF64 little-endian version 1")
    e_type, e_machine, e_version = struct.unpack_from("<HHI", data, 16)
    if (e_type, e_machine, e_version) != (2, 62, 1):
        raise ValueError("expected x86-64 ET_EXEC version 1")
    e_entry, e_phoff = struct.unpack_from("<QQ", data, 24)
    e_ehsize, e_phentsize = struct.unpack_from("<HH", data, 52)
    e_phnum = struct.unpack_from("<H", data, 56)[0]
    if (e_ehsize, e_phentsize) != (64, 56):
        raise ValueError("expected ehsize 64 and phentsize 56")
    if e_phnum == 0 or e_phnum > 64 or e_phoff < 64 or e_phoff > len(data):
        raise ValueError("invalid program header table bounds")
    if e_phnum * 56 > len(data) - e_phoff:
        raise ValueError("program header table exceeds image")

    loads: List[Tuple[int, int]] = []
    note_ok = False
    entry_ok = False
    for i in range(e_phnum):
        ph = e_phoff + i * 56
        p_type, p_flags = struct.unpack_from("<II", data, ph)
        p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = struct.unpack_from(
            "<QQQQQQ", data, ph + 8
        )
        if p_type in (2, 3):
            raise ValueError("PT_DYNAMIC/PT_INTERP rejected")
        if p_type in (1, 4):
            if p_offset > len(data) or p_filesz > len(data) - p_offset:
                raise ValueError("segment exceeds file")
        if p_type == 1:
            if p_vaddr < LOAD_MIN or p_vaddr > LOAD_MAX:
                raise ValueError(f"PT_LOAD vaddr out of window: 0x{p_vaddr:x}")
            if p_filesz > p_memsz or p_memsz > LOAD_MAX - p_vaddr:
                raise ValueError("PT_LOAD out of window or filesz > memsz")
            if (p_flags & 3) == 3:
                raise ValueError("writable executable segment")
            if p_flags & 1 and p_vaddr <= e_entry < p_vaddr + p_memsz:
                entry_ok = True
            for prev_va, prev_memsz in loads:
                if p_memsz > 0 and prev_memsz > 0 and (
                    p_vaddr < prev_va + prev_memsz and prev_va < p_vaddr + p_memsz
                ):
                    raise ValueError("overlapping PT_LOAD segments")
            loads.append((p_vaddr, p_memsz))
        elif p_type == 4:
            note = p_offset
            if p_filesz >= 36:
                namesz, descsz, n_type = struct.unpack_from("<III", data, note)
                name_ok = data[note + 12 : note + 20] == ABI_NOTE_NAME
                major = struct.unpack_from("<I", data, note + 20)[0]
                if namesz == 8 and descsz == 16 and n_type == 1 and name_ok and major == 1:
                    note_ok = True
    if not note_ok:
        raise ValueError("NUB: missing native ABI v1 note")
    if not entry_ok:
        raise ValueError("ELBAD: no executable entry")
    return {"loads": loads, "note_ok": True, "entry": e_entry}


def validate_release_app(os_root: Path, elf_path: Path) -> None:
    tool = os_root / "tools/build_release.py"
    if not tool.is_file():
        return
    import importlib.util

    spec = importlib.util.spec_from_file_location("mantleos_build_release_test", tool)
    if spec is None or spec.loader is None:
        fail(f"cannot load release validator: {tool}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.validate_app(elf_path)


def make_sidecar(elf: bytes) -> bytes:
    return b"SIDE" + struct.pack("<7I", 2, 32, 0, 32, 0, 32, len(elf)) + elf


def materialize_guest_input(binary: Path, entry: str, entry_args: List[str],
                            data_base: Optional[str], out: Path,
                            process_argv: Optional[List[str]] = None,
                            process_env: Optional[List[str]] = None,
                            process_auxv: bool = False,
                            process_image_auxv: bool = False,
                            process_execfn: Optional[str] = None,
                            process_random_hex: Optional[str] = None) -> Tuple[Optional[Path], Dict[str, object]]:
    """Snapshot the input and materialize that snapshot into a new guest ELF."""
    source = binary.resolve(strict=True)
    snapshot = out / "dropped-in.bin"
    data = _read_binary(str(source))
    with snapshot.open("xb") as f:
        f.write(data)
    artifact = out / "dropped-in.elf"
    tool = ROOT / "tools/mantle_dropin.py"
    command = [sys.executable, str(tool), "materialize", str(snapshot),
               f"--entry={entry}", "--output", str(artifact), "--os-profile", "mantleos", "--json"]
    command.extend(f"--arg={arg}" for arg in entry_args)
    command.extend(f"--process-arg={arg}" for arg in (process_argv or []))
    command.extend(f"--process-env={item}" for item in (process_env or []))
    if process_auxv:
        command.append("--process-auxv")
    if process_image_auxv:
        command.append("--process-image-auxv")
    if process_execfn is not None:
        command.append(f"--process-execfn={process_execfn}")
    if process_random_hex is not None:
        command.append(f"--process-random-hex={process_random_hex}")
    if data_base is not None:
        command.append(f"--data-base={data_base}")
    log = out / "dropin-materialize.log"
    provenance: Dict[str, object] = {
        "input_path": str(source), "input_snapshot": str(snapshot), "input_sha256": sha256(data),
        "entry": entry, "args": entry_args, "data_base": data_base,
        "materializer_sha256": sha256_file(tool), "materialize_log": str(log),
    }
    if process_argv is not None:
        provenance.update({"process_argv": process_argv, "process_env": process_env or []})
        provenance.update({"process_auxv": process_auxv, "process_image_auxv": process_image_auxv})
        provenance["process_execfn"] = process_execfn
        provenance["process_random_hex"] = (_parse_process_random_hex(process_random_hex).hex()
                                            if process_random_hex is not None else None)
    with log.open("xb") as f:
        try:
            proc = subprocess.run(command, stdout=f, stderr=subprocess.STDOUT, timeout=120)
        except subprocess.TimeoutExpired:
            return None, {**provenance, "error": "drop-in materialization timed out"}
    if proc.returncode != 0 or not artifact.is_file():
        return None, {**provenance, "error": "drop-in materialization failed",
                      "materialize_exit": proc.returncode}
    return artifact, provenance


def evaluate_guest_evidence(
    prelaunch: bytes,
    tail: bytes,
    expected_output: bytes,
    expected_exit: int,
    admitted_entry: int,
    expect_entry: Optional[int] = None,
) -> Dict[str, object]:
    """Evaluate only post-launch serial bytes for attributed guest success.

    Pre-launch boot/heartbeat/stale text cannot satisfy the exit marker,
    entry address, output payload, or rejection checks. Output matching is a
    raw byte check (heartbeat characters are never stripped from payload).
    """
    matches = re.findall(rb"SP E=([0-9A-Fa-f]+) X=([0-9A-Fa-f]+) K=1",
                         tail.replace(b".", b"").replace(b"!", b""))
    observed_entry = int(matches[-1][0], 16) if matches else None
    observed_exit = int(matches[-1][1], 16) if matches else None
    output_ok = (expected_output in tail) if expected_output else True
    entry_override_conflict = expect_entry is not None and expect_entry != admitted_entry
    entry_ok = (
        observed_entry is not None
        and observed_entry == admitted_entry
        and not entry_override_conflict
    )
    flat_tail = tail.replace(b".", b"").replace(b"!", b"")
    rejected = b"NUB" in flat_tail or b"ELBAD" in flat_tail
    faults = (prelaunch + tail).count(b"F V=")
    passed = (
        observed_exit == expected_exit
        and output_ok
        and entry_ok
        and faults == 0
        and not rejected
    )
    return {
        "observed_entry": f"0x{observed_entry:x}" if observed_entry is not None else None,
        "observed_exit": observed_exit,
        "expected_exit": expected_exit,
        "expected_output_hex": expected_output.hex(),
        "output_observed": output_ok,
        "admitted_entry": f"0x{admitted_entry:x}",
        "entry_ok": entry_ok,
        "entry_override_conflict": entry_override_conflict,
        "rejected": rejected,
        "faults": faults,
        "passed": passed,
    }


_COMPLETE_FAULT_LINE = re.compile(
    rb"F V=[0-9A-Fa-f]{2} E=[0-9A-Fa-f]{16} "
    rb"RIP=[0-9A-Fa-f]{16} CR2=[0-9A-Fa-f]{16}\r?\n"
)


def guest_run_done(tail: bytes) -> bool:
    """Wait for complete fault evidence before ending a guest run."""
    faults = list(re.finditer(rb"F V=", tail))
    if faults:
        # A partial or malformed fault must keep waiting and ultimately
        # time out. Do not accept another terminal marker in that snapshot.
        return all(_COMPLETE_FAULT_LINE.match(tail, m.start()) is not None for m in faults)
    flat = tail.replace(b".", b"").replace(b"!", b"")
    return ((b"SP E=" in flat and b"K=1" in flat)
            or b"NUB" in flat or b"ELBAD" in flat)


def run_self_tests() -> Tuple[bool, List[Dict[str, object]]]:
    """Synthetic attribution regressions (no QEMU required)."""
    pre = b"boot\r\nLNX_OK\r\nSP E=04002000 X=0000002A K=1\r\nRDY> ...."
    good_tail = b"\r\n> spawn\r\nLNX_OK\r\nSP E=04002000 X=0000002A K=1\r\nRDY> ...."
    cases = [
        ("stale_prelaunch_only_fails",
         pre, b"\r\n> spawn\r\n", b"LNX_OK", 42, 0x4002000, None, False),
        ("stale_prelaunch_plus_valid_current_tail_passes",
         pre, good_tail, b"LNX_OK", 42, 0x4002000, None, True),
        ("current_result_missing_fails",
         pre, b"\r\n> spawn\r\nLNX_OK\r\n", b"LNX_OK", 42, 0x4002000, None, False),
        ("current_output_wrong_fails",
         pre, b"\r\n> spawn\r\nBAD\r\nSP E=04002000 X=0000002A K=1\r\n",
         b"LNX_OK", 42, 0x4002000, None, False),
        ("current_exit_wrong_fails",
         pre, b"\r\n> spawn\r\nLNX_OK\r\nSP E=04002000 X=00000001 K=1\r\n",
         b"LNX_OK", 42, 0x4002000, None, False),
        ("current_entry_wrong_fails",
         pre, b"\r\n> spawn\r\nLNX_OK\r\nSP E=04002010 X=0000002A K=1\r\n",
         b"LNX_OK", 42, 0x4002000, None, False),
        ("entry_override_cannot_hide_mismatch",
         pre, good_tail, b"LNX_OK", 42, 0x4002000, 0x4002010, False),
        ("raw_output_not_normalized",
         pre, b"\r\n> spawn\r\nx!y.z\r\nSP E=04002000 X=0000002A K=1\r\n",
         b"!.", 42, 0x4002000, None, False),
        ("raw_binary_output_exact_passes",
         pre, b"\r\n> spawn\r\n" + b"\x2a\x00\x00\x00\x00\x00\x00\x00" +
         b"\r\nSP E=04002000 X=0000002A K=1\r\n",
         b"\x2a\x00\x00\x00\x00\x00\x00\x00", 42, 0x4002000, None, True),
        ("fault_in_prelaunch_fails",
         pre + b"\r\nF V=dead\r\n", good_tail, b"LNX_OK", 42, 0x4002000, None, False),
        ("forged_marker_then_authentic_wrong_exit_fails",
         pre,
         b"\r\n> spawn\r\nLNX_OK\r\nSP E=04002000 X=0000002A K=1\r\n"
         b"SP E=04002000 X=00000001 K=1\r\n",
         b"LNX_OK", 42, 0x4002000, None, False),
        ("forged_marker_then_later_fault_fails",
         pre,
         b"\r\n> spawn\r\nLNX_OK\r\nSP E=04002000 X=0000002A K=1\r\n"
         b"\r\nF V=dead\r\n",
         b"LNX_OK", 42, 0x4002000, None, False),
    ]
    results: List[Dict[str, object]] = []
    all_ok = True
    for name, prelaunch, tail, output, exit_code, entry, override, want in cases:
        got = evaluate_guest_evidence(prelaunch, tail, output, exit_code, entry, override)
        ok = bool(got["passed"]) == want
        all_ok = all_ok and ok
        results.append({"name": name, "want_passed": want,
                        "got_passed": got["passed"], "ok": ok, "detail": got})
    fault = b"!F V=06 E=0000000000000000 RIP=00000000040006C6 CR2=0000000000000000"
    for name, tail, want in (
        ("fault_prefix_waits", b"F V=", False),
        ("fault_partial_waits", fault[:-4], False),
        ("fault_without_newline_waits", fault, False),
        ("fault_crlf_completes", fault + b"\r\n", True),
        ("fault_lf_completes", fault + b"\n", True),
        ("partial_fault_overrides_success", b"SP E=04002000 X=0000002A K=1\nF V=", False),
        ("malformed_fault_waits", b"F V=dead\n", False),
    ):
        got = guest_run_done(tail)
        ok = got == want
        all_ok = all_ok and ok
        results.append({"name": name, "want_done": want, "got_done": got, "ok": ok})
    return all_ok, results


def parse_info_registers(text: str) -> Dict[str, object]:
    """Parse the out-of-band HMP `info registers` CPU state."""
    m_cpl = re.search(r"\bCPL=(\d+)", text)
    m_rip = re.search(r"\bRIP=([0-9A-Fa-f]+)", text)
    m_cs = re.search(r"\bCS\s*=([0-9A-Fa-f]{4})", text)
    if not (m_cpl and m_rip and m_cs):
        raise ValueError("could not parse CPL/RIP/CS from info registers")
    cs = int(m_cs.group(1), 16)
    return {
        "cpl": int(m_cpl.group(1)),
        "rip": int(m_rip.group(1), 16),
        "cs": cs,
        "cs_rpl": cs & 3,
    }


class QMP:
    def __init__(self, path: Path, timeout: float = 15.0):
        deadline = time.monotonic() + timeout
        last_error: Optional[Exception] = None
        while time.monotonic() < deadline:
            try:
                self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.sock.settimeout(timeout)
                self.sock.connect(str(path))
                break
            except OSError as exc:
                last_error = exc
                time.sleep(0.1)
        else:
            raise RuntimeError(f"QMP connect failed: {last_error}")
        self.stream = self.sock.makefile("rw")
        self.stream.readline()
        self.request("qmp_capabilities")

    def request(self, name: str, **arguments):
        self.stream.write(json.dumps({"execute": name, "arguments": arguments}) + "\n")
        self.stream.flush()
        while True:
            line = self.stream.readline()
            if not line:
                raise RuntimeError("QMP disconnected")
            response = json.loads(line)
            if "error" in response:
                raise RuntimeError(response["error"])
            if "return" in response:
                return response["return"]

    def key(self, code: str) -> None:
        self.request("send-key", keys=[{"type": "qcode", "data": code}], **{"hold-time": 60})
        time.sleep(0.16)

    def type_text(self, text: str) -> None:
        for ch in text:
            self.key({" ": "spc", ".": "dot"}.get(ch, ch))
        self.key("ret")

    def info_registers(self) -> Dict[str, object]:
        text = self.request("human-monitor-command", **{"command-line": "info registers"})
        return parse_info_registers(str(text))

    def close(self) -> None:
        self.stream.close()
        self.sock.close()


def wait_for_kernel_resume(client: QMP, timeout: float) -> Tuple[bool, Optional[Dict[str, object]], str]:
    """Wait until the vCPU is out of ring 3 and executing kernel text.

    This is an out-of-band QEMU CPU-state observation, not guest-writable
    serial text.  A ring-3 guest that keeps looping after printing a forged
    marker stays CPL=3/RIP in the user window and fails this check.
    """
    deadline = time.monotonic() + timeout
    last: Optional[Dict[str, object]] = None
    kernel_samples = 0
    while time.monotonic() < deadline:
        try:
            state = client.info_registers()
        except Exception as exc:
            return False, last, f"info registers failed: {exc}"
        last = state
        in_user = LOAD_MIN <= int(state["rip"]) < 0x05000000
        if int(state["cpl"]) == 0 and int(state["cs_rpl"]) == 0 and not in_user:
            kernel_samples += 1
            if kernel_samples >= 2:
                return True, state, ""
        else:
            kernel_samples = 0
        time.sleep(0.05)
    return False, last, "kernel did not resume (CPL/RIP remained user or unresolvable)"


def shell_liveness_challenge(client: QMP, serial: Path, timeout: float) -> Tuple[bool, str, str, Dict[str, object]]:
    """Send a fresh nonce command and require the kernel shell to process it."""
    nonce = "lv" + "".join(secrets.choice(string.ascii_lowercase) for _ in range(8))
    before = serial.stat().st_size if serial.exists() else 0
    client.type_text(f"echo {nonce}")
    deadline = time.monotonic() + timeout
    text = b""
    while time.monotonic() < deadline:
        data = serial.read_bytes() if serial.exists() else b""
        text = data[before:]
        flat = text.replace(b".", b"").replace(b"!", b"").replace(b"\r", b"")
        # Require the nonce on its own output line (not just typed input
        # echo) and a fresh kernel prompt after the challenge.
        nonce_output = b"\n" + nonce.encode() + b"\n"
        nonce_end = flat.find(nonce_output)
        if nonce_end >= 0 and b"RDY>" in flat[nonce_end + len(nonce_output):]:
            try:
                state = client.info_registers()
            except Exception as exc:
                return False, nonce, text[-1000:].decode("latin-1", "replace"), {"error": str(exc)}
            in_user = LOAD_MIN <= int(state["rip"]) < 0x05000000
            if int(state["cpl"]) == 0 and int(state["cs_rpl"]) == 0 and not in_user:
                return True, nonce, text[-1000:].decode("latin-1", "replace"), state
            return False, nonce, text[-1000:].decode("latin-1", "replace"), state
        time.sleep(0.1)
    return False, nonce, text[-1000:].decode("latin-1", "replace"), {}


def wait_for(proc: subprocess.Popen, serial: Path, predicate, seconds: float, description: str) -> bytes:
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if proc.poll() is not None:
            raise RuntimeError(f"QEMU exited {proc.returncode} while waiting for {description}")
        data = serial.read_bytes() if serial.exists() else b""
        if predicate(data):
            return data
        time.sleep(0.25)
    raise RuntimeError(f"timed out waiting for {description}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--os-root", type=Path, default=None,
                        help="MantleOS OS checkout root containing kernel/ and tools/ (default: <repo>/os)")
    parser.add_argument("--compiler", type=Path, default=DEFAULT_COMPILER)
    parser.add_argument("--kernel", type=Path, default=None,
                        help="existing kernel.elf; when omitted build pinned inputs into --out/kernel")
    input_group = parser.add_mutually_exclusive_group()
    input_group.add_argument("--artifact", type=Path, default=None,
                             help="guest ELF to run")
    input_group.add_argument("--input-binary", type=Path, default=None,
                             help="ELF64 or PE32+ input to materialize for the guest")
    parser.add_argument("--input-entry", default=None, help="lifted function name for --input-binary")
    parser.add_argument("--input-arg", action="append", default=[],
                        help="integer argument for --input-entry (repeatable)")
    parser.add_argument("--input-process-arg", action="append", default=None,
                        help="process argv string including argv[0] (repeatable)")
    parser.add_argument("--input-process-env", action="append", default=None,
                        help="process environment NAME=VALUE (repeatable)")
    parser.add_argument("--input-process-auxv", action="store_true",
                        help="include the bounded process auxiliary vector")
    parser.add_argument("--input-process-image-auxv", action="store_true",
                        help="include generated ELF image auxiliary entries")
    parser.add_argument("--input-process-execfn", default=None,
                        help="set bounded ASCII AT_EXECFN for the dropped-in process")
    parser.add_argument("--input-process-random-hex", default=None,
                        help="set AT_RANDOM to 16 public bytes encoded as 32 hex digits")
    parser.add_argument("--input-data-base", default=None,
                        help="explicit data segment base for --input-binary")
    parser.add_argument("--out", type=Path, default=None,
                        help="new output directory for isolated logs (required unless --self-test)")
    parser.add_argument("--expect-exit", type=lambda x: int(x, 0), default=42)
    parser.add_argument("--expect-output-hex", default="4c4e585f4f4b0a",
                        help="required raw serial byte sequence in post-launch tail (hex; default LNX_OK\\n)")
    parser.add_argument("--expect-entry", default=None,
                        help="optional redundant assertion of admitted entry (must equal admitted entry)")
    parser.add_argument("--boot-timeout", type=float, default=120.0)
    parser.add_argument("--run-timeout", type=float, default=60.0)
    parser.add_argument("--kernel-resume-timeout", type=float, default=5.0)
    parser.add_argument("--shell-timeout", type=float, default=5.0)
    parser.add_argument("--self-test", action="store_true",
                        help="run synthetic attribution tests and exit")
    args = parser.parse_args()

    if args.input_binary is not None and not args.input_entry:
        parser.error("--input-binary requires --input-entry")
    if args.input_binary is None and (args.input_entry is not None or args.input_arg or
                                      args.input_data_base is not None or args.input_process_arg is not None or
                                      args.input_process_env is not None or args.input_process_auxv or
                                      args.input_process_image_auxv or args.input_process_execfn is not None or
                                      args.input_process_random_hex is not None):
        parser.error("input options require --input-binary")
    if args.input_process_env is not None and args.input_process_arg is None:
        parser.error("--input-process-env requires --input-process-arg")
    if args.input_process_auxv and args.input_process_arg is None:
        parser.error("--input-process-auxv requires --input-process-arg")
    if args.input_process_image_auxv and not args.input_process_auxv:
        parser.error("--input-process-image-auxv requires --input-process-auxv")
    if args.input_process_execfn is not None and not args.input_process_auxv:
        parser.error("--input-process-execfn requires --input-process-auxv")
    if args.input_process_random_hex is not None:
        if not args.input_process_auxv:
            parser.error("--input-process-random-hex requires --input-process-auxv")
        try:
            _parse_process_random_hex(args.input_process_random_hex)
        except ValueError as exc:
            parser.error(str(exc))
    if args.input_process_arg is not None and args.input_arg:
        parser.error("--input-process-arg cannot be combined with --input-arg")
    if args.self_test and (args.artifact is not None or args.input_binary is not None):
        parser.error("--self-test cannot be combined with a guest input")
    if args.self_test:
        ok, results = run_self_tests()
        print(json.dumps({"passed": ok, "tests": results}, indent=2))
        return 0 if ok else 1
    if args.out is None:
        parser.error("--out is required unless --self-test")
    out = args.out.resolve()
    if out.exists():
        fail(f"output directory already exists: {out}")
    out.mkdir(parents=True)

    os_root = (args.os_root or (ROOT / "os")).resolve()
    if not (os_root / "kernel").is_dir():
        fail(f"MantleOS os root not found or missing kernel/: {os_root}")
    manifest, kernel_dir = verify_os_inputs(os_root)

    compiler_needed = args.kernel is None or (args.artifact is None and args.input_binary is None)
    compiler: Optional[Path] = None
    compiler_sha: Optional[str] = None
    if compiler_needed:
        compiler = args.compiler.resolve(strict=True)
        if not os.access(compiler, os.X_OK):
            fail(f"compiler is not executable: {compiler}")
        compiler_sha = sha256_file(compiler)

    kernel_path: Path
    kernel_manifest: Optional[Dict[str, object]] = None
    if args.kernel is not None:
        kernel_path = args.kernel.resolve(strict=True)
    else:
        assert compiler is not None
        build_kernel = os_root / "tools/build_kernel.py"
        if not build_kernel.is_file():
            fail(f"missing kernel builder: {build_kernel}")
        kernel_out = out / "kernel"
        build_log = out / "kernel-build.log"
        with build_log.open("wb") as log:
            proc = subprocess.run(
                [sys.executable, str(build_kernel), "--compiler", str(compiler),
                 "--out", str(kernel_out)],
                stdout=log, stderr=subprocess.STDOUT, timeout=300,
            )
        if proc.returncode != 0:
            tail = build_log.read_text(errors="replace")[-2000:]
            return report_failure(
                out, "kernel build failed",
                {"compiler_sha256": compiler_sha, "build_exit": proc.returncode,
                 "build_log": str(build_log), "build_log_tail": tail}
            )
        kernel_path = kernel_out / "kernel.elf"
        manifest_file = kernel_out / "build-manifest.json"
        if manifest_file.is_file():
            kernel_manifest = json.loads(manifest_file.read_text())
        # Independent check that the built kernel is covered by its manifest.
        if kernel_manifest and kernel_manifest.get("kernel_sha256") != sha256_file(kernel_path):
            fail("built kernel does not match build-manifest.json")

    kernel_sha = sha256_file(kernel_path)
    if kernel_manifest is None:
        sibling_manifest = kernel_path.parent / "build-manifest.json"
        if sibling_manifest.is_file():
            candidate = json.loads(sibling_manifest.read_text())
            if candidate.get("kernel_sha256") == kernel_sha:
                kernel_manifest = candidate

    artifact_path: Path
    artifact_source: str = "provided"
    input_provenance: Optional[Dict[str, object]] = None
    if args.input_binary is not None:
        artifact_source = "materialized drop-in"
        try:
            artifact, input_provenance = materialize_guest_input(
                args.input_binary, args.input_entry, args.input_arg, args.input_data_base, out,
                args.input_process_arg, args.input_process_env, args.input_process_auxv,
                args.input_process_image_auxv, args.input_process_execfn, args.input_process_random_hex
            )
        except (OSError, ValueError) as exc:
            return report_failure(out, f"cannot materialize drop-in: {exc}",
                                  {"input_path": str(args.input_binary)})
        if artifact is None:
            return report_failure(out, "drop-in materialization failed", {"dropin": input_provenance})
        artifact_path = artifact
    elif args.artifact is not None:
        artifact_path = args.artifact.resolve(strict=True)
    else:
        assert compiler is not None
        artifact_source = "built-in control source"
        control_src = out / "control.ub"
        control_src.write_text(CONTROL_SOURCE)
        artifact_path = out / "control.elf"
        compile_log = out / "control-compile.log"
        with compile_log.open("wb") as log:
            proc = subprocess.run(
                [str(compiler), str(control_src), str(artifact_path), "--os"],
                stdout=log, stderr=subprocess.STDOUT, timeout=120,
            )
        if proc.returncode != 0:
            tail = compile_log.read_text(errors="replace")[-2000:]
            return report_failure(
                out, "control app compile failed",
                {"compiler_sha256": compiler_sha, "compile_exit": proc.returncode,
                 "compile_log": str(compile_log), "compile_log_tail": tail}
            )

    elf = artifact_path.read_bytes()
    if len(elf) > 6291456 - 32:
        return report_failure(
            out, "guest ELF exceeds staging envelope (max 6291424 bytes)",
            {"artifact_sha256": sha256(elf), "artifact": str(artifact_path)},
        )
    try:
        admission = validate_elf_admission(elf)
        validate_release_app(os_root, artifact_path)
    except Exception as exc:
        return report_failure(out, f"guest ELF rejected by admission contract: {exc}",
                              {"artifact_sha256": sha256(elf), "artifact": str(artifact_path),
                               "dropin": input_provenance})

    admitted_entry = int(admission["entry"])
    expect_entry_override = int(args.expect_entry, 0) if args.expect_entry is not None else None
    if expect_entry_override is not None and expect_entry_override != admitted_entry:
        return report_failure(
            out, "--expect-entry conflicts with admitted artifact entry",
            {"artifact_sha256": sha256(elf), "admitted_entry": f"0x{admitted_entry:x}",
             "expect_entry": f"0x{expect_entry_override:x}"},
        )

    sidecar = out / "guest.side"
    sidecar.write_bytes(make_sidecar(elf))

    serial = out / "serial.log"
    # AF_UNIX socket paths are length-limited; keep the QMP socket in a short
    # isolated temp directory even when --out is a long workspace path.
    qmp_parent = Path("/tmp/opencode")
    if not qmp_parent.is_dir():
        qmp_parent = Path("/tmp")
    qmp_dir = Path(tempfile.mkdtemp(prefix="mantleos-qmp-", dir=str(qmp_parent)))
    qmp_path = qmp_dir / "q.sock"
    qemu_stderr = out / "qemu.err"
    kvm = os.access("/dev/kvm", os.W_OK)
    qemu_cmd = [
        "qemu-system-x86_64", "-machine", "q35",
        "-accel", "kvm" if kvm else "tcg",
    ]
    if kvm:
        qemu_cmd += ["-cpu", "Skylake-Client"]
    else:
        qemu_cmd += ["-cpu", "qemu64"]
    qemu_cmd += [
        "-m", "512", "-display", "none", "-vga", "std", "-no-reboot",
        "-kernel", str(kernel_path), "-initrd", str(sidecar),
        "-serial", f"file:{serial}",
        "-qmp", f"unix:{qmp_path},server=on,wait=off",
    ]

    report: Dict[str, object] = {
        "schema": "mantleos-binary-vertical-guest-gate-v1",
        "gate_script_sha256": sha256_file(Path(__file__).resolve()),
        "os_root": str(os_root),
        "kernel_inputs_manifest": manifest,
        "compiler_path": str(compiler) if compiler is not None else None,
        "compiler_sha256": compiler_sha,
        "compiler_used": compiler_needed,
        "kernel_path": str(kernel_path),
        "kernel_sha256": kernel_sha,
        "kernel_build_manifest": kernel_manifest,
        "artifact_source": artifact_source,
        "dropin": input_provenance,
        "artifact_path": str(artifact_path),
        "artifact_sha256": sha256(elf),
        "admitted_entry": f"0x{admitted_entry:x}",
        "admission": admission,
        "sidecar_path": str(sidecar),
        "sidecar_sha256": sha256_file(sidecar),
        "qemu_accel": "kvm" if kvm else "tcg",
        "qemu_command": qemu_cmd,
        "out": str(out),
    }

    qemu_err_handle = qemu_stderr.open("wb")
    proc = subprocess.Popen(qemu_cmd, stdout=subprocess.DEVNULL, stderr=qemu_err_handle,
                            start_new_session=True)
    client: Optional[QMP] = None
    try:
        try:
            wait_for(proc, serial, lambda s: len(s) > 1500 and
                     (s.endswith(b"....") or b"RDY>" in s), args.boot_timeout, "boot heartbeat")
            client = QMP(qmp_path)
            client.key("f9")
            time.sleep(1.0)
            before = serial.stat().st_size if serial.exists() else 0
            client.type_text("spawn")
            expected_output = bytes.fromhex(args.expect_output_hex) if args.expect_output_hex else b""

            def run_done(s: bytes) -> bool:
                return guest_run_done(s[before:])

            data = wait_for(proc, serial, run_done, args.run_timeout, "guest run result")
        except (OSError, RuntimeError, ValueError) as exc:
            report["error"] = str(exc)
            report["passed"] = False
        else:
            prelaunch = data[:before]
            tail = data[before:]
            text = data.decode("latin-1", "replace")
            flat_tail = tail.replace(b".", b"").replace(b"!", b"")
            rejection = (b"NUB" in flat_tail or b"ELBAD" in flat_tail or b"F V=" in tail)
            kernel_resumed = False
            cpu_state: Dict[str, object] = {}
            resume_error = ""
            challenge_ok = False
            challenge_nonce = ""
            challenge_tail = ""
            challenge_state: Dict[str, object] = {}
            if not rejection and client is not None:
                kernel_resumed, state, resume_error = wait_for_kernel_resume(
                    client, args.kernel_resume_timeout
                )
                if state:
                    cpu_state = state
                if kernel_resumed:
                    challenge_ok, challenge_nonce, challenge_tail, challenge_state = \
                        shell_liveness_challenge(client, serial, args.shell_timeout)
            # The serial file may have grown after the first launch marker
            # (authentic kernel exit line, later fault, or shell challenge).
            # Re-read the full post-launch log and evaluate only that final
            # snapshot; never freeze evaluation on the first marker.
            final_data = serial.read_bytes() if serial.exists() else data
            prelaunch = final_data[:before]
            tail = final_data[before:]
            text = final_data.decode("latin-1", "replace")
            flat_tail = tail.replace(b".", b"").replace(b"!", b"")
            rejection = (b"NUB" in flat_tail or b"ELBAD" in flat_tail or b"F V=" in tail)
            evaluated = evaluate_guest_evidence(
                prelaunch, tail, expected_output, args.expect_exit,
                admitted_entry, expect_entry_override,
            )
            passed = (
                bool(evaluated["passed"])
                and not rejection
                and kernel_resumed
                and challenge_ok
            )
            report.update({
                "serial_path": str(serial),
                "boot_heartbeat_seen": True,
                "serial_before_offset": before,
                "postlaunch_bytes": len(tail),
                **evaluated,
                "rejected": rejection,
                "kernel_resumed": kernel_resumed,
                "kernel_resume_timeout": args.kernel_resume_timeout,
                "resume_error": resume_error,
                "cpu_state": cpu_state,
                "shell_challenge_ok": challenge_ok,
                "shell_challenge_nonce": challenge_nonce,
                "shell_challenge_tail": challenge_tail,
                "shell_challenge_state": challenge_state,
                "fault_lines": [ln for ln in text.splitlines() if "F V=" in ln][-4:],
                "serial_tail": tail[-2000:].decode("latin-1", "replace"),
                "passed": passed,
            })
    finally:
        if client is not None:
            try:
                client.close()
            except OSError:
                pass
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait(timeout=5)
        qemu_err_handle.close()
        shutil.rmtree(qmp_dir, ignore_errors=True)

    (out / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({k: report.get(k) for k in (
        "passed", "kernel_sha256", "compiler_sha256", "artifact_sha256", "qemu_accel",
        "observed_entry", "observed_exit", "faults", "serial_path", "error"
    ) if k in report}, indent=2))
    return 0 if report.get("passed") else 1


def report_failure(out: Path, message: str, details: Dict[str, object]) -> int:
    payload = {"schema": "mantleos-binary-vertical-guest-gate-v1", "passed": False,
               "error": message, **details}
    (out / "report.json").write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
