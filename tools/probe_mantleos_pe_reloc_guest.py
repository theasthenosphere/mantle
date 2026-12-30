#!/usr/bin/env python3
"""Opt-in QEMU guest probe for a relocated PE32+ data pointer."""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ubeloer_primitives.self_compiler.mom.pe_lifter import build_minimal_pe32plus, parse_pe32plus

CASES = (0, 25, -20, 100)
DATA_BASE = 0x04100000
IMAGE_BASE = 0x140000000


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_relocated_pe() -> bytes:
    # Win64 RCX is delta. Load the pointer, update its target and read it back.
    code = bytearray.fromhex("48 8b 05 00 00 00 00 48 8b 10 48 01 ca "
                             "48 89 10 48 8b 00 c3")
    options = {"exports": {"relocated_mix": 0}, "image_base": IMAGE_BASE}
    layout = parse_pe32plus(build_minimal_pe32plus(bytes(code), data_bytes=bytes(16), **options))
    text = next(s.virtual_address for s in layout.sections if s.name == ".text")
    data = next(s.virtual_address for s in layout.sections if s.name == ".data")
    struct.pack_into("<i", code, 3, data - (text + 7))
    initial = struct.pack("<Qq", IMAGE_BASE + data + 8, 17)
    return build_minimal_pe32plus(bytes(code), data_bytes=initial,
                                 reloc_dir64_rvas=[data], **options)


def check_pe_input(binary: Path) -> None:
    image = parse_pe32plus(binary.read_bytes())
    sec = next((s for s in image.sections if s.name == ".data"), None)
    if image.image_base != IMAGE_BASE or sec is None or sec.mapped_size < 16:
        raise ValueError("PE input lacks expected image base or data")
    if image.dir64_relocs != [sec.virtual_address]:
        raise ValueError("PE input lacks the expected DIR64 relocation")
    pointer, value = struct.unpack_from("<Qq", sec.data)
    if pointer != IMAGE_BASE + sec.virtual_address + 8 or value != 17:
        raise ValueError("PE input pointer or value is incorrect")


def check_guest_data(path: Path) -> None:
    data = path.read_bytes()
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phnum = struct.unpack_from("<H", data, 56)[0]
    for i in range(phnum):
        typ, flags, offset, va, _, filesz, memsz, _ = struct.unpack_from(
            "<IIQQQQQQ", data, phoff + 56 * i
        )
        if (typ == 1 and va == DATA_BASE and flags == 6 and filesz >= 16
                and memsz >= filesz and struct.unpack_from("<Qq", data, offset) == (DATA_BASE + 8, 17)):
            return
    raise ValueError("missing rewritten pointer or value in guest writable load")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--os-root", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="new output directory")
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    report = {"passed": False, "cases": []}
    try:
        report["kernel_sha256"] = digest(args.kernel)
        binary = out / "input.dll"
        binary.write_bytes(build_relocated_pe())
        check_pe_input(binary)
        for delta in CASES:
            expected = 17 + delta
            expected_hex = (expected & ((1 << 64) - 1)).to_bytes(8, "little").hex()
            run = out / f"pe32plus-{len(report['cases'])}"
            command = [sys.executable, str(ROOT / "tools/test_mantleos_binary_vertical.py"),
                       "--os-root", str(args.os_root.resolve()), "--kernel", str(args.kernel.resolve()),
                       "--input-binary", str(binary), "--input-entry", "relocated_mix",
                       f"--input-arg={delta}",
                       "--input-data-base", hex(DATA_BASE), "--expect-exit", str(expected & 0xffffffff),
                       "--expect-output-hex", expected_hex, "--out", str(run)]
            proc = subprocess.run(command, capture_output=True, text=True, timeout=300)
            case = {"format": "pe32plus", "args": [delta], "expected": expected,
                    "input_sha256": digest(binary), "command": command, "exit": proc.returncode}
            report["cases"].append(case)
            if proc.returncode:
                raise ValueError(f"guest gate failed for PE32+ {delta}: {proc.stdout[-1000:]} {proc.stderr[-1000:]}")
            guest = json.loads((run / "report.json").read_text())
            artifact = run / "dropped-in.elf"
            check_guest_data(artifact)
            if not (guest["passed"] and guest["shell_challenge_ok"] and guest["kernel_resumed"]
                    and guest["entry_ok"] and guest["faults"] == 0
                    and guest["kernel_sha256"] == report["kernel_sha256"]
                    and guest["observed_exit"] == expected & 0xffffffff
                    and guest["output_observed"] and guest["expected_output_hex"] == expected_hex
                    and guest["dropin"]["input_sha256"] == digest(binary)
                    and guest["artifact_sha256"] == digest(artifact)
                    and guest["sidecar_sha256"] == digest(run / "guest.side")):
                raise ValueError(f"guest report or artifact mismatch for PE32+ {delta}")
            case["artifact_sha256"] = guest["artifact_sha256"]
            case["report"] = str(run / "report.json")
        report["passed"] = True
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, struct.error) as exc:
        report["error"] = str(exc)
    finally:
        (out / "probe-report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"passed": report["passed"], "report": str(out / "probe-report.json"),
                      "error": report.get("error")}, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
