"""
Mantle MOM -- Unified Auto-Detecting Foreign Binary Drop-In Runner
==================================================================
Small format-detection and orchestration layer over the existing ELF64 and
PE32+ lifters plus their target ABI entry points. Executes lifted MOM crates
through `MicroopInterpreter` (the MOM correctness oracle, not native OS
execution).

Supported formats:
- Linux ELF64 x86-64 (`\\x7fELF`) -> `elf_lifter.lift_elf64_to_mom` + System V x64 ABI
- Windows PE32+ x86-64 (`MZ`) -> `pe_lifter.lift_pe32plus_to_mom` + Microsoft Win64 ABI

Fail-closed rejections:
- Empty / truncated / unknown magic bytes (e.g. Mach-O, WASM, scripts, garbage)
- Any format/header/instruction/import/relocation error raised by the underlying lifter
- Unsupported `MicroopCrate.target` at execution time
"""

from __future__ import annotations

from enum import Enum
from pathlib import Path
from typing import List, Optional, Tuple

from mantle_primitives.self_compiler.mom.elf_lifter import (
    ElfLiftError,
    lift_elf64_to_mom,
)
from mantle_primitives.self_compiler.mom.interpreter import MicroopInterpreter
from mantle_primitives.self_compiler.mom.microop import MicroopCrate, Target
from mantle_primitives.self_compiler.mom.pe_lifter import (
    PeLiftError,
    lift_pe32plus_to_mom,
    run_lifted_pe_function,
)


class DropinError(Exception):
    """Fail-closed error during foreign binary intake, lifting, or dispatch."""


class BinaryFormat(Enum):
    ELF64_LINUX = "elf64-linux"
    PE32PLUS_WINDOWS = "pe32plus-windows"


def detect_binary_format(data: bytes) -> BinaryFormat:
    """Detect foreign binary format strictly from header magic bytes. Fail-closed."""
    if len(data) >= 4 and data[:4] == b"\x7fELF":
        return BinaryFormat.ELF64_LINUX
    if len(data) >= 2 and data[:2] == b"MZ":
        return BinaryFormat.PE32PLUS_WINDOWS
    prefix = data[:4].hex() if data else "<empty>"
    raise DropinError(
        f"Unsupported dropped-in binary format (magic=0x{prefix}; supported: ELF64, PE32+)"
    )


def lift_dropin_binary(
    data: bytes,
    module_name: str = "dropin",
    fn_filter: Optional[List[str]] = None,
    *,
    data_base: Optional[int] = None,
    source_abi: str = "auto",
) -> Tuple[BinaryFormat, MicroopCrate]:
    """Auto-detect format and lift a dropped-in binary into a MOM MicroopCrate."""
    if source_abi not in ("auto", "mantleos-fat-v1"):
        raise DropinError("unsupported source ABI")
    fmt = detect_binary_format(data)
    if source_abi != "auto" and fmt is not BinaryFormat.ELF64_LINUX:
        raise DropinError("MantleOS FAT source ABI requires ELF x86-64")
    if fmt is BinaryFormat.ELF64_LINUX:
        try:
            crate = lift_elf64_to_mom(
                data, module_name=module_name, fn_filter=fn_filter, data_base=data_base,
                source_abi=source_abi,
            )
        except ElfLiftError as exc:
            raise DropinError(f"ELF64 lift failed: {exc}") from exc
        return fmt, crate
    if fmt is BinaryFormat.PE32PLUS_WINDOWS:
        try:
            crate = lift_pe32plus_to_mom(
                data, module_name=module_name, fn_filter=fn_filter, data_base=data_base
            )
        except PeLiftError as exc:
            raise DropinError(f"PE32+ lift failed: {exc}") from exc
        return fmt, crate
    raise DropinError(f"Unhandled binary format: {fmt}")


def run_dropin_crate(
    crate: MicroopCrate,
    entry: str,
    args: Optional[List[int]] = None,
    interp: Optional[MicroopInterpreter] = None,
) -> int:
    """Execute a lifted MicroopCrate using the ABI dictated by `crate.target`."""
    call_args = list(args) if args is not None else []
    if crate.target is Target.X86_64Linux:
        runner = interp if interp is not None else MicroopInterpreter()
        return runner.run(crate, entry, call_args)
    if crate.target is Target.X86_64Windows:
        return run_lifted_pe_function(crate, entry, call_args, interp=interp)
    raise DropinError(f"Unsupported execution target for drop-in runner: {crate.target}")


def run_dropin_binary(
    data: bytes,
    entry: str,
    args: Optional[List[int]] = None,
    module_name: str = "dropin",
    fn_filter: Optional[List[str]] = None,
) -> Tuple[BinaryFormat, int]:
    """Auto-detect, lift, and execute a dropped-in binary; returns (format, RAX)."""
    fmt, crate = lift_dropin_binary(data, module_name=module_name, fn_filter=fn_filter)
    result = run_dropin_crate(crate, entry, args=args)
    return fmt, result


def run_dropin_file(
    path: Path | str,
    entry: str,
    args: Optional[List[int]] = None,
    fn_filter: Optional[List[str]] = None,
) -> Tuple[BinaryFormat, int]:
    """Read a binary file from disk, auto-detect format, lift to MOM, and execute."""
    p = Path(path)
    if not p.is_file():
        raise DropinError(f"Binary file not found: {p}")
    return run_dropin_binary(
        p.read_bytes(),
        entry=entry,
        args=args,
        module_name=p.stem or "dropin",
        fn_filter=fn_filter,
    )
