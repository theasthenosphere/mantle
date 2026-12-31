#!/usr/bin/env python3
"""Exercise combined startup metadata in a compiled freestanding C guest."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ubeloer_primitives.self_compiler.mom.elf_lifter import parse_elf64
from tools.probe_mantleos_compiled_console_guest import digest
from tools.probe_mantleos_writev_guest import observed_chunks
from tools.build_mantleos_pinned_kernel import build as rebuild_kernel

FIXTURES = ROOT / "tools/fixtures"
RANDOM_HEX = "000102030405060708090a0b0c0d0e0f"


def build_input(out, commands):
    obj, elf = out / "startup.o", out / "startup.elf"
    for command in (
        ["clang", "-O1", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
         "-fno-pie", "-fno-asynchronous-unwind-tables", "-mno-sse", "-mno-sse2",
         "-mno-red-zone", "-c", str(FIXTURES / "mantleos_startup_session.c"), "-o", str(obj)],
        ["ld", "-T", str(FIXTURES / "mantleos_startup_session.ld"), "-o", str(elf), str(obj)],
    ):
        commands.append(command)
        subprocess.run(command, check=True, timeout=30)
    return elf


def check_input(path):
    raw = path.read_bytes()
    image = parse_elf64(raw)
    phoff = struct.unpack_from("<Q", raw, 32)[0]
    phsize, phnum = struct.unpack_from("<HH", raw, 54)
    if phsize != 56 or phnum != 2 or phoff + phsize * phnum > len(raw):
        raise ValueError("unexpected startup ELF program headers")
    loads = [struct.unpack_from("<IIQQQQQQ", raw, phoff + i * phsize) for i in range(phnum)]
    symbols = {s.name: s.st_value for s in image.symbols}
    if not (image.e_type == 2 and loads[0][:2] == (1, 5) and loads[1][:2] == (1, 6)
            and loads[0][3] <= image.e_entry < loads[0][3] + loads[0][6]
            and loads[1][3] == 0x04100000 and symbols.get("_start") == image.e_entry):
        raise ValueError("unexpected static startup ELF layout")


def check_evidence(guest, run, kernel_hash, input_hash, enabled):
    artifact = run / "dropped-in.elf"
    tail = (run / "serial.log").read_bytes()[guest["serial_before_offset"]:]
    expected_exit = 42 if enabled else 9
    dropin = guest["dropin"]
    return bool(guest["passed"] and guest["kernel_resumed"] and guest["shell_challenge_ok"]
                and guest["entry_ok"] and guest["faults"] == 0
                and guest["observed_exit"] == expected_exit
                and guest["kernel_sha256"] == kernel_hash
                and dropin["input_sha256"] == input_hash and digest(run / "dropped-in.bin") == input_hash
                and dropin["process_argv"] == ["session", "argument"]
                and dropin["process_env"] == ["MODE=probe", "LANG=C"]
                and dropin["process_auxv"] and dropin["process_image_auxv"]
                and dropin["process_execfn"] == "/bin/session"
                and dropin["process_random_hex"] == (RANDOM_HEX if enabled else None)
                and guest["artifact_sha256"] == digest(artifact)
                and guest["sidecar_sha256"] == digest(run / "guest.side")
                and observed_chunks(tail, (b"ME", b"TA") if enabled else ()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("os-root", "kernel", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--kernel-compiler", type=Path,
                        help="rebuild the pinned kernel with this compiler before boot")
    args = parser.parse_args()
    out = args.out.resolve()
    if any(ch in str(out) for ch in ",:\n\r\0"):
        parser.error("output path contains QEMU option separators")
    out.mkdir(parents=True, exist_ok=False)
    report = {"passed": False, "commands": [], "cases": []}
    try:
        report["kernel_sha256"] = digest(args.kernel)
        kernel = args.kernel.resolve()
        report["kernel_provenance"] = {"status": "unverified-supplied"}
        if args.kernel_compiler:
            build_dir = out / "kernel-build"
            receipt = rebuild_kernel(args.os_root.resolve(), args.kernel_compiler.resolve(),
                                     build_dir, kernel)
            if not receipt["verified"]:
                raise ValueError("kernel rebuild verification failed: " + receipt.get("error", "unknown"))
            kernel = build_dir / "kern_v22k/kernel.elf"
            if digest(kernel) != report["kernel_sha256"]:
                raise ValueError("rebuilt kernel changed before boot")
            report["kernel_provenance"] = {"status": "rebuilt-and-compared",
                                           "receipt": str(build_dir / "build-report.json")}
        elf = build_input(out, report["commands"])
        check_input(elf)
        report["input_sha256"] = digest(elf)
        for enabled in (True, False):
            run = out / ("complete" if enabled else "missing-random")
            command = [sys.executable, str(ROOT / "tools/test_mantleos_binary_vertical.py"),
                       "--os-root", str(args.os_root.resolve()), "--kernel", str(kernel),
                       "--input-binary", str(elf), "--input-entry", "_start",
                       "--input-data-base", "0x04100000", "--input-process-arg=session",
                       "--input-process-arg=argument", "--input-process-env=MODE=probe",
                       "--input-process-env=LANG=C", "--input-process-auxv", "--input-process-image-auxv",
                       "--input-process-execfn=/bin/session", "--expect-exit", "42" if enabled else "9",
                       "--expect-output-hex", "4d45" if enabled else "", "--out", str(run)]
            if enabled:
                command.append("--input-process-random-hex=" + RANDOM_HEX)
            report["commands"].append(command)
            proc = subprocess.run(command, capture_output=True, text=True, timeout=180)
            (out / (run.name + ".stdout")).write_text(proc.stdout)
            (out / (run.name + ".stderr")).write_text(proc.stderr)
            if proc.returncode:
                raise ValueError(f"{run.name} guest gate exit {proc.returncode}")
            guest = json.loads((run / "report.json").read_text())
            if not check_evidence(guest, run, report["kernel_sha256"], report["input_sha256"], enabled):
                raise ValueError(f"{run.name} evidence mismatch")
            report["cases"].append({"name": run.name, "gate_exit": proc.returncode,
                                    "artifact_sha256": guest["artifact_sha256"],
                                    "sidecar_sha256": guest["sidecar_sha256"],
                                    "observed_exit": guest["observed_exit"]})
        if (digest(args.kernel) != report["kernel_sha256"] or digest(kernel) != report["kernel_sha256"]
                or digest(elf) != report["input_sha256"]):
            raise ValueError("startup inputs changed during boot")
        report["passed"] = True
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        report["error"] = str(exc)
    finally:
        (out / "probe-report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"passed": report["passed"], "report": str(out / "probe-report.json"),
                      "error": report.get("error")}, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
