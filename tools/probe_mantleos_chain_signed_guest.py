#!/usr/bin/env python3
"""Boot independently signed native chain replay and corrupt-signature rejection."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT))
from build_native_modules import MODULES, bundle
from build_mantleos_pinned_kernel import COMPILER_SHA256, KERNEL_SHA256
from test_chain_finality_certificate import key, sign
from test_native_modules import words
from test_mantleos_binary_vertical import validate_elf_admission
from ubeloer_primitives.self_compiler.mom.elf_lifter import parse_elf64

SOURCE = ROOT / "tools/fixtures/mantleos_chain_signed_guest.ub"
SEED = ROOT / "ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed"
SIGNING_SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
OTHER_SEED = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def state_root(balances, nonces):
    data = b"UBEL-STATE-v1\0" + struct.pack(">QQ", 77, len(balances))
    return hashlib.sha256(data + b"".join(struct.pack(">QQ", b, n)
                            for b, n in zip(balances, nonces))).digest()


def vectors():
    # RFC 8032 test 1 anchors the independent affine signing oracle.
    public = key(SIGNING_SEED)
    if public.hex() != "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a":
        raise ValueError("Ed25519 oracle key mismatch")
    if sign(SIGNING_SEED, b"").hex() != (
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"):
        raise ValueError("Ed25519 oracle signature mismatch")
    initial = bytes(range(32))
    root = state_root([75, 25, 0], [1, 0, 0])
    message = b"UBEL-XFER-v1\0" + struct.pack(">QQQQQ", 77, 0, 1, 0, 25)
    signature = sign(SIGNING_SEED, message)
    header = b"UBEL-BLOCK-v1\0" + struct.pack(">QQ", 77, 1) + initial + root
    head = hashlib.sha256(header + struct.pack(">QQ", 101, 123)).digest()
    wire = struct.pack(">QQQ", 1, 101, 123) + initial + root
    wire += struct.pack(">QQQQ", 0, 1, 0, 25) + public + signature
    if len(wire) != 216 or wire[120:152] != public:
        raise ValueError("unexpected signed wire layout")
    return initial, head, wire, public + key(OTHER_SEED) + key(bytes([3]) * 32)


def vector_fn(name, data):
    pushes = "\n".join(f"    v.push({n}u8);" for n in data)
    return f"""fn make_{name}() -> Vec<u8> {{
    let mut v: Vec<u8> = Vec::with_capacity({len(data)});
{pushes}
    v
}}
"""


def fixture_source(case, data):
    initial, head, wire, registry = data
    marker = b"CHN_OK!\n" if case == 0 else b"CHN_NO!\n"
    word = int.from_bytes(marker, "little")
    return (vector_fn("wire", wire) + vector_fn("registry", registry)
            + SOURCE.read_text() + f"""
fn main() -> i32 {{
    let mut wire = make_wire();
    let registry = make_registry();
    let initial: [u32; 8] = {words(initial)};
    let expected: [u32; 8] = {words(head)};
    if !chain_guest({case}, &mut wire, &registry, &initial, &expected) {{ return 9; }}
    let word: u64 = {word}u64;
    let addr: usize = &word as usize;
    if __ubeloer_syscall3(1, 1, addr, 8) != 8 {{ return 10; }}
    {42 + case}
}}
""")


def prepare_heap(raw):
    """Extend only the pinned OS runtime's heap toward unused guest space.

    Preserve its upper bound and ELF layout, changing only the two immediate
    operands in runtime_init. The default 10 MiB arena is too small.
    """
    validate_elf_admission(raw)
    image = parse_elf64(raw)
    syms = [s for s in image.symbols if s.name == "runtime_init"]
    if len(syms) != 1:
        raise ValueError("expected one runtime_init")
    sym = syms[0]
    if not 0 < sym.st_shndx < len(image.sections):
        raise ValueError("invalid runtime_init section")
    sec = image.sections[sym.st_shndx]
    if (sec.name != ".text" or not sec.sh_flags & 4 or sym.st_value < sec.sh_addr
            or sym.st_value - sec.sh_addr > sec.sh_size - 10):
        raise ValueError("runtime_init outside text")
    off = sec.sh_offset + sym.st_value - sec.sh_addr
    before = bytes.fromhex("b800005004be0000a000")
    after = bytes.fromhex("b800004004be0000b000")
    if raw[off:off+len(before)] != before:
        raise ValueError("unexpected pinned runtime_init heap instructions")
    phoff = struct.unpack_from("<Q", raw, 32)[0]
    phsize, phnum = struct.unpack_from("<HH", raw, 54)
    if phsize != 56 or phoff + phsize * phnum > len(raw):
        raise ValueError("invalid program headers")
    for i in range(phnum):
        typ, _, _, addr, _, _, memsz, _ = struct.unpack_from("<IIQQQQQQ", raw, phoff + i * phsize)
        if typ == 1 and (addr >= 0x4400000 or memsz > 0x4400000 - addr):
            raise ValueError("load segment overlaps guest heap")
    result = bytearray(raw)
    result[off:off+len(before)] = after
    return bytes(result)


def run(out, os_root, kernel):
    out.mkdir(parents=True, exist_ok=False)
    report = {"passed": False, "mode": "direct-compiled-os-artifact", "commands": [], "cases": []}
    try:
        report["compiler_sha256"] = digest(SEED.read_bytes())
        report["kernel_sha256"] = digest(kernel.read_bytes())
        report["fixture_sha256"] = digest(SOURCE.read_bytes())
        if report["compiler_sha256"] != COMPILER_SHA256 or report["kernel_sha256"] != KERNEL_SHA256:
            raise ValueError("compiler or kernel differs from pinned build")
        inputs = [SOURCE, Path(__file__).resolve(), ROOT / "tools/test_chain_finality_certificate.py",
                  ROOT / "tools/test_native_modules.py", ROOT / "tools/build_native_modules.py",
                  ROOT / "tools/test_mantleos_binary_vertical.py",
                  ROOT / "tools/build_mantleos_pinned_kernel.py",
                  ROOT / "ubeloer_primitives/self_compiler/mom/elf_lifter.py"]
        inputs += [ROOT / name for files in MODULES.values() for name in files]
        input_hashes = {str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in inputs}
        report["source_sha256"] = input_hashes
        data = vectors()
        report["wire_sha256"] = digest(data[2])
        for case in (0, 1):
            entry, unit = out / f"entry-{case}.ub", out / f"unit-{case}.ub"
            original, artifact = out / f"original-{case}.elf", out / f"guest-{case}.elf"
            entry.write_text(fixture_source(case, data))
            unit.write_text(bundle(entry))
            command = [str(SEED), str(unit), str(original), "--os"]
            report["commands"].append(command)
            with (out / f"compile-{case}.log").open("wb") as log:
                subprocess.run(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                               check=True, timeout=180)
            artifact.write_bytes(prepare_heap(original.read_bytes()))
            run_dir = out / f"boot-{case}"
            marker = b"CHN_OK!\n" if case == 0 else b"CHN_NO!\n"
            command = [sys.executable, str(ROOT / "tools/test_mantleos_binary_vertical.py"),
                       "--os-root", str(os_root), "--kernel", str(kernel), "--artifact", str(artifact),
                       "--expect-exit", str(42 + case), "--expect-output-hex", marker.hex(),
                       "--out", str(run_dir)]
            report["commands"].append(command)
            with (out / f"guest-{case}.log").open("wb") as log:
                subprocess.run(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                               check=True, timeout=240)
            evidence = json.loads((run_dir / "report.json").read_text())
            tail = (run_dir / "serial.log").read_bytes()[evidence["serial_before_offset"]:]
            if not (evidence["passed"] and evidence["entry_ok"] and evidence["kernel_resumed"]
                    and evidence["shell_challenge_ok"] and evidence["faults"] == 0
                    and evidence["observed_exit"] == 42 + case and marker in tail
                    and evidence["kernel_sha256"] == report["kernel_sha256"]
                    and evidence["artifact_sha256"] == digest(artifact.read_bytes())):
                raise ValueError("guest evidence mismatch")
            report["cases"].append({"case": case, "unit_sha256": digest(unit.read_bytes()),
                "original_sha256": digest(original.read_bytes()),
                "artifact_sha256": digest(artifact.read_bytes()), "exit": 42 + case})
        if (digest(SEED.read_bytes()) != report["compiler_sha256"]
                or digest(kernel.read_bytes()) != report["kernel_sha256"]
                or any(digest((ROOT / name).read_bytes()) != h for name, h in input_hashes.items())):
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
    args = p.parse_args()
    report = run(args.out.resolve(), args.os_root.resolve(), args.kernel.resolve())
    print(json.dumps({"passed": report["passed"], "error": report.get("error")}, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
