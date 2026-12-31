#!/usr/bin/env python3
"""Run a checksummed packed signed-byte network in MantleOS."""
import argparse
import json
import re
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.build_mantleos_pinned_kernel import COMPILER_SHA256, KERNEL_SHA256
from tools.probe_mantleos_compiled_console_guest import digest
from ubeloer_primitives.self_compiler.mom.elf_lifter import parse_elf64

NATIVE = ROOT / "ubeloer_primitives/native_inference/inference.ub"
SOURCE = ROOT / "tools/fixtures/mantleos_i8_checked_network.ub"
SEED = ROOT / "ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed"
from tools.i8_checked_network_oracle import encode_blob, oracle, signed_word, words
from tools.i8_packed_network_oracle import encode_features
from tools.test_i8_checked_network import native_unit

ROWS = ((2, -1, 3, 0, 1), (-3, 2, 0, 1, -2), (1, -2, -1, 3, 3),
        (3, 3, -2, -1, 0), (2, -1, 1, -2, 2), (-2, 3, -1, 1, -3),
        (1, 1, -2, 2, 1))
MODEL = encode_blob(ROWS)
SWAPPED = encode_blob(ROWS[:4] + (ROWS[6], ROWS[4], ROWS[5]))
EXTREME = encode_blob(((-128, 127, -128, 127, 127),) * 7)
BAD_VERSION = bytes([MODEL[0] ^ 1]) + MODEL[1:]
BAD_CHECKSUM = MODEL[:2] + bytes([MODEL[2] ^ 1]) + MODEL[3:]
BAD_PAYLOAD = MODEL[:-1] + bytes([MODEL[-1] ^ 1])
CASES = tuple((encode_features(x), blob) for x, blob in (
    ((15, 15, -15, -15), MODEL), ((1, -2, 3, 0), MODEL),
    ((-15, 15, 0, 15), MODEL), ((1, -2, 3, 0), SWAPPED),
    ((15, -15, 15, -15), EXTREME), ((0, 0, 0, 0), BAD_VERSION),
    ((0, 0, 0, 0), BAD_CHECKSUM), ((0, 0, 0, 0), BAD_PAYLOAD),
    ((-16, 0, 0, 0), MODEL))) + ((1 << 32, MODEL),)


def unit_source():
    return native_unit() + SOURCE.read_text()


def check_extracted(path):
    image = parse_elf64(path.read_bytes())
    sections = [s for s in image.sections if s.index and s.sh_flags & 2 and s.sh_size]
    functions = [s for s in image.symbols if s.st_type == 2]
    expected = {"native_inference::infer_i8_dot4", "native_inference::__ub_priv_i8_model_row",
                "native_inference::__ub_priv_i8_model_eval", "native_inference::__ub_priv_i8_model_feature",
                "native_inference::infer_i8_packed_network4", "native_inference::__ub_priv_i8_blob_byte",
                "native_inference::infer_i8_checked_network4", "i8_checked_network"}
    if len(sections) != 1 or {s.name for s in functions} != expected or len(functions) != len(expected):
        raise ValueError(f"unexpected executable sections or functions: {[s.name for s in functions]}")
    text = sections[0]
    if text.name != ".text" or not text.sh_flags & 4:
        raise ValueError("expected executable text")
    for fn in functions:
        if (fn.st_shndx != text.index or fn.st_size <= 0 or fn.st_value < text.sh_addr
                or fn.st_size > text.sh_size - (fn.st_value - text.sh_addr)):
            raise ValueError("function outside executable text")


def observed_payload(tail, payload):
    # Keyboard interrupts and heartbeat dots can occur around the raw output.
    # Neither is required, and neither is removed from the payload itself.
    launch = b"\n> spawn\n"
    if len(payload) != 8 or tail.count(launch) != 1:
        return False
    output, marker, rest = tail.split(launch, 1)[1].partition(b"SP E=")
    if not marker or re.fullmatch(rb"[.!]*" + re.escape(payload) + rb"[.!]*", output) is None:
        return False
    flat = (marker + rest).replace(b".", b"").replace(b"!", b"")
    return len(re.findall(rb"SP E=[0-9A-Fa-f]+ X=[0-9A-Fa-f]+ K=1", flat)) == 1


def check_evidence(guest, run, kernel_hash, input_hash, values, expected):
    tail = (run / "serial.log").read_bytes()[guest["serial_before_offset"]:]
    return bool(guest["passed"] and guest["entry_ok"] and guest["kernel_resumed"]
                and guest["shell_challenge_ok"] and guest["faults"] == 0
                and guest["observed_exit"] == (expected & 0xffffffff) and guest["kernel_sha256"] == kernel_hash
                and guest["output_observed"]
                and guest["expected_output_hex"] == expected.to_bytes(8, "little").hex()
                and guest["dropin"]["input_sha256"] == input_hash
                and guest["dropin"]["entry"] == "i8_checked_network"
                and guest["dropin"]["args"] == [str(v) for v in values]
                and digest(run / "dropped-in.bin") == input_hash
                and guest["artifact_sha256"] == digest(run / "dropped-in.elf")
                and guest["sidecar_sha256"] == digest(run / "guest.side")
                and observed_payload(tail, expected.to_bytes(8, "little")))


def run(out, os_root, kernel):
    out.mkdir(parents=True, exist_ok=False)
    report = {"passed": False, "commands": [], "cases": []}
    try:
        report.update(source_sha256=digest(SOURCE), native_sha256=digest(NATIVE),
                      compiler_sha256=digest(SEED), kernel_sha256=digest(kernel))
        if report["compiler_sha256"] != COMPILER_SHA256 or report["kernel_sha256"] != KERNEL_SHA256:
            raise ValueError("compiler or kernel differs from pinned build")

        def command(argv, log):
            report["commands"].append(argv)
            with (out / log).open("wb") as f:
                subprocess.run(argv, cwd=ROOT, stdout=f, stderr=subprocess.STDOUT,
                               check=True, timeout=180)

        unit, compiled, extracted = out / "unit.ub", out / "compiled.elf", out / "classifier.elf"
        unit.write_text(unit_source())
        command(["python3", "tools/anvil_compile.py", str(unit), "-o", str(compiled),
                 "--compiler", str(SEED)], "compile.log")
        command(["objcopy", "--only-section=.text", "--strip-symbol=_start",
                 "--strip-symbol=main", str(compiled), str(extracted)], "extract.log")
        check_extracted(extracted)
        report["unit_sha256"] = digest(unit)
        report["compiled_sha256"], report["extracted_sha256"] = digest(compiled), digest(extracted)
        for index, (features, blob) in enumerate(CASES):
            values = (features, *(signed_word(w) for w in words(blob)))
            expected = oracle(features, blob)
            guest = out / f"guest-{index}"
            # MantleOS serial exit reports the low 32 bits. Raw output checks all 64.
            command(["python3", "tools/test_mantleos_binary_vertical.py",
                     "--os-root", str(os_root), "--kernel", str(kernel),
                     "--input-binary", str(extracted), "--input-entry", "i8_checked_network",
                     *[f"--input-arg={v}" for v in values], "--expect-exit", str(expected & 0xffffffff),
                     "--expect-output-hex", expected.to_bytes(8, "little").hex(),
                     "--out", str(guest)], f"guest-{index}.log")
            evidence = json.loads((guest / "report.json").read_text())
            if not check_evidence(evidence, guest, report["kernel_sha256"],
                                  report["extracted_sha256"], values, expected):
                raise ValueError("guest evidence mismatch")
            report["cases"].append({"inputs": values, "expected": expected,
                                    "artifact_sha256": evidence["artifact_sha256"],
                                    "sidecar_sha256": evidence["sidecar_sha256"]})
        if (digest(SOURCE) != report["source_sha256"] or digest(NATIVE) != report["native_sha256"]
                or digest(SEED) != report["compiler_sha256"] or digest(kernel) != report["kernel_sha256"]
                or digest(extracted) != report["extracted_sha256"] or digest(unit) != report["unit_sha256"]):
            raise ValueError("inputs changed during probe")
        report["passed"] = True
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        report["error"] = str(exc)
    (out / "probe-report.json").write_text(json.dumps(report, indent=2) + "\n")
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("os-root", "kernel", "out"):
        p.add_argument("--" + name, required=True, type=Path)
    a = p.parse_args()
    report = run(a.out.resolve(), a.os_root.resolve(), a.kernel.resolve())
    print(json.dumps({"passed": report["passed"], "error": report.get("error")}, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
