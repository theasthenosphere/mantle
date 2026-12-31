#!/usr/bin/env python3
"""Rebuild and compare the pinned, scratch-corrected MantleOS v22k kernel."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

MANIFEST_SHA256 = "3344a2094c8f4bad3ac75b1bec185114a872e602a8b37004ce0fc919368de957"
COMPILER_SHA256 = "8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299"
SOURCE_SHA256 = "a5a905d141359a61eda048a75bf1ce86b7a34b230e409a3695364571a204b3ac"
ASM_SHA256 = "abea008cf676d12335e3471496307d9183e786dea825d92f982e78c39dfe170e"
KERNEL_SHA256 = "c52fbda1bab8003bcf389c41bc85ca051fff732f8a205a4beef6fa51959ab713"
RECOVERY_SOURCE_SHA256 = "903ab0894debbb6e4e4ad516c1844647ea7b3a0e80e350d893358bbf111f1b0a"
RECOVERY_KERNEL_SHA256 = "dd96bf7842df972ceb982bfe4d683be5467d2619bf54ca00241632f1eb452969"
FAT_READ_SOURCE_SHA256 = "17dffd6e10e5eec0b1ebddda63097e63e95c9b615a615cb0d445a87ea32d18a1"
FAT_READ_KERNEL_SHA256 = "dd27259166ab45bfa60eeeb40711fdd655dc6f4281375247bd18b8c8ba0fe1e3"
EDITS = (
    ("!cond : (bitand pP 1)", "!cond : (ne (bitand pP 1) 0)"),
    ("@ok :: usize : (eq (bitand b0 192) 0)",
     "@ok :: usize : (cast (eq (bitand b0 192) 0) usize)"),
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pinned_bytes(path, expected):
    data = path.read_bytes()
    actual = sha(data)
    if actual != expected:
        raise ValueError(f"hash mismatch for {path}: {actual} != {expected}")
    return data


def correct_source(text):
    for old, new in EDITS:
        if text.count(old) != 1:
            raise ValueError(f"expected exactly one generated expression: {old}")
        text = text.replace(old, new)
    return text


def correct_rejection_recovery(text):
    """Clear the live flag when admission fails before entering ring 3."""
    old = ("    {else}\n      {flow: stmt}\n        !kind : if\n"
           "        !cond : (eq admission 1)")
    new = ("    {else}\n      !do : (fcall __ubeloer_volatile_write32 3147852 0)\n"
           "      {flow: stmt}\n        !kind : if\n        !cond : (eq admission 1)")
    if text.count(old) != 1:
        raise ValueError("expected exactly one spawn rejection branch")
    return text.replace(old, new)


def correct_fat_read_recovery(text):
    """Release the shell after a partial FAT read and report the failure."""
    start = text.index("{fn: do_run}")
    end = text.index("{/fn: do_run}", start)
    body = text[start:end]
    old = ("                  !do : (fcall do_spawn)\n"
           "                {/then}\n              {/flow: stmt}")
    new = ("                  !do : (fcall do_spawn)\n"
           "                {/then}\n                {else}\n"
           "                  !do : (fcall __ubeloer_volatile_write32 3147852 0)\n"
           + "".join(f"                  !do : (fcall cons_putc {ord(ch)})\n" for ch in "IOERR")
           + "                  !do : (fcall cons_nl)\n"
           "                {/else}\n              {/flow: stmt}")
    if body.count(old) != 1:
        raise ValueError("expected exactly one incomplete FAT read branch")
    text = text[:start] + body.replace(old, new) + text[end:]
    start = text.index("{fn: arm16}")
    end = text.index("{/fn: arm16}", start)
    body = text[start:end]
    old = ("  @isarmed :: usize : (fcall __ubeloer_volatile_read32 3147852)"
           + chr(10))
    new = ("  @isarmed :: usize : (bitand (fcall __ubeloer_volatile_read64 2121984) 1)"
           + chr(10) + "  !do : (fcall __ubeloer_volatile_write32 3147852 1)" + chr(10))
    if body.count(old) != 1:
        raise ValueError("expected exactly one user window allocation guard")
    return text[:start] + body.replace(old, new) + text[end:]


def build(os_root, compiler, out, compare=None, rejection_recovery=False, fat_read_recovery=False):
    """Create a new directory. Return a receipt only after a complete build."""
    out.mkdir(parents=True, exist_ok=False)
    report = {"verified": False, "commands": [], "corrections": list(EDITS)}
    try:
        root = os_root / "kernel"
        manifest_data = pinned_bytes(root / "inputs.sha256.json", MANIFEST_SHA256)
        manifest = json.loads(manifest_data)
        # The manifest itself is pinned, so only its named inputs are copied.
        for name, expected in manifest.items():
            data = pinned_bytes(root / name, expected)
            dest = out / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        (out / "inputs.sha256.json").write_bytes(manifest_data)
        seed = out / "compiler.seed"
        seed.write_bytes(pinned_bytes(compiler, COMPILER_SHA256))
        seed.chmod(0o700)
        report.update(input_manifest_sha256=MANIFEST_SHA256, inputs=manifest,
                      compiler_sha256=COMPILER_SHA256)
        kernel_dir = out / "kern_v22k"
        shutil.copyfile(kernel_dir / "testapp/app_ub.fixture", kernel_dir / "testapp/app_ub.elf")
        with (out / "build.log").open("wb") as log:
            def run(*argv):
                report["commands"].append(list(argv))
                result = subprocess.run(argv, cwd=kernel_dir, stdout=log, stderr=subprocess.STDOUT,
                                        timeout=300)
                if result.returncode:
                    raise ValueError(f"build command failed ({result.returncode}): {argv[0]}")

            run(sys.executable, "make_v22k.py", "--d13")
            source = kernel_dir / "kernel_sigil_v22k_d13.ub"
            source.write_text(correct_source(source.read_text()))
            pinned_bytes(source, SOURCE_SHA256)
            if rejection_recovery or fat_read_recovery:
                source.write_text(correct_rejection_recovery(source.read_text()))
                pinned_bytes(source, RECOVERY_SOURCE_SHA256)
            if fat_read_recovery:
                source.write_text(correct_fat_read_recovery(source.read_text()))
                pinned_bytes(source, FAT_READ_SOURCE_SHA256)
            pinned_bytes(kernel_dir / "ring0_v22k13.s", ASM_SHA256)
            run(str(seed.resolve()), source.name, "kernel.o")
            run("as", "--64", "ring0_v22k13.s", "-o", "ring0.o")
            run("ld", "-T", "build_inputs/link64_v3.ld", "-o", "kernel.full.elf",
                "ring0.o", "kernel.o", "build_inputs/krt_v3.obj")
            run("objcopy", "-O", "elf32-i386", "kernel.full.elf", "kernel.elf")
        actual = sha((kernel_dir / "kernel.elf").read_bytes())
        expected_kernel = (FAT_READ_KERNEL_SHA256 if fat_read_recovery else
                           RECOVERY_KERNEL_SHA256 if rejection_recovery else KERNEL_SHA256)
        expected_source = (FAT_READ_SOURCE_SHA256 if fat_read_recovery else
                           RECOVERY_SOURCE_SHA256 if rejection_recovery else SOURCE_SHA256)
        report.update(generated_source_sha256=expected_source, generated_asm_sha256=ASM_SHA256,
                      rejection_recovery=rejection_recovery or fat_read_recovery,
                      fat_read_recovery=fat_read_recovery, kernel_sha256=actual)
        if actual != expected_kernel:
            raise ValueError(f"rebuilt kernel differs from pinned hash: {actual}")
        if compare is not None:
            compared = sha(compare.read_bytes())
            report["compared_kernel_sha256"] = compared
            if compared != actual:
                raise ValueError(f"supplied kernel differs from rebuild: {compared}")
        report["verified"] = True
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        report["error"] = str(exc)
    finally:
        (out / "build-report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("os-root", "compiler", "out"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--compare-kernel", type=Path)
    p.add_argument("--rejection-recovery", action="store_true",
                   help="build the pinned kernel variant that restores shell input after rejection")
    p.add_argument("--fat-read-recovery", action="store_true",
                   help="also restore the shell after an incomplete FAT executable read")
    args = p.parse_args()
    report = build(args.os_root.resolve(), args.compiler.resolve(), args.out.resolve(),
                   args.compare_kernel.resolve() if args.compare_kernel else None, args.rejection_recovery,
                   args.fat_read_recovery)
    print(json.dumps({"verified": report["verified"], "kernel_sha256": report.get("kernel_sha256"),
                      "error": report.get("error")}, indent=2))
    return 0 if report["verified"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
