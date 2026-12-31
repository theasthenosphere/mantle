"""
Mantle MOM -- Native ELF64 Drop-In Materializer API
===================================================
Narrow bridge from dropped-in foreign x86-64 binaries (Linux ELF64 or Windows
PE32+) to native Linux x86-64 ELF64 bytes that implement the lifted entry
function through the reviewed MOM native materializer.

This module only materializes bytes. It never executes dropped-in input.

Pipeline:
1. `lift_dropin_binary(data)` auto-detects ELF64 (`\\x7fELF`) vs PE32+ (`MZ`)
   and lifts the image into a `MicroopCrate` carrying the target ABI.
2. `materialize_crate_to_elf64(crate, entry, args)` lowers the supported MOM
   micro-op subset into a standalone Linux ELF64 image with an ABI harness for
   the crate target (System V or Win64) and the supplied entry arguments.

Fail-closed behavior:
- Unsupported/truncated/unknown input formats and lift failures propagate as
  `dropin_runner.DropinError` without modifying input or executing anything.
- Unsupported targets, missing entries, unsupported micro-ops, malformed
  operands, and invalid data-segment layouts propagate as
  `native_materialize.MaterializeError`.
"""

from __future__ import annotations

from typing import List, Optional

from mantle_primitives.self_compiler.mom.dropin_runner import (
    DropinError,
    lift_dropin_binary,
)
from mantle_primitives.self_compiler.mom.native_materialize import (
    MANTLEOS_DATA_BASE,
    materialize_crate_to_elf64,
)


def materialize_dropin_binary(
    data: bytes,
    entry: str,
    args: Optional[List[int]] = None,
    module_name: str = "dropin",
    fn_filter: Optional[List[str]] = None,
    *,
    os_profile: str = "linux",
    source_abi: str = "auto",
    data_base: Optional[int] = None,
    process_argv: Optional[List[str]] = None,
    process_env: Optional[List[str]] = None,
    process_auxv: bool = False,
    process_random: Optional[bytes] = None,
    process_image_auxv: bool = False,
    process_execfn: Optional[str] = None,
) -> bytes:
    """Auto-detect and lift an ELF64/PE32+ binary, then return native ELF64 bytes.

    `entry` names the lifted function to invoke; `args` are passed through the
    target-ABI entry harness emitted by the native materializer. `os_profile`
    selects the output ELF64 layout and runtime harness (`"linux"` default or
    `"mantleos"`). When `os_profile == "mantleos"` and `data_base is None`,
    relocatable binary data sections are lifted into `MANTLEOS_DATA_BASE`
    (`0x04100000`) inside the MantleOS guest load window; fixed-address linked
    `ET_EXEC` binaries whose data cannot be relocated still fail closed.
    Process options select the bounded MantleOS Linux entry contract of
    `materialize_crate_to_elf64`. The generated image describes its own ELF
    headers when `process_image_auxv` is enabled.
    No dropped-in code is executed by this function.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise DropinError("Dropped-in binary data must be bytes")
    lift_data_base = (
        MANTLEOS_DATA_BASE if (os_profile == "mantleos" and data_base is None) else data_base
    )
    _, crate = lift_dropin_binary(
        bytes(data),
        module_name=module_name,
        fn_filter=fn_filter,
        data_base=lift_data_base,
        source_abi=source_abi,
    )
    return materialize_crate_to_elf64(
        crate, entry, args, os_profile=os_profile, source_abi=source_abi, process_argv=process_argv,
        process_env=process_env, process_auxv=process_auxv,
        process_random=process_random, process_image_auxv=process_image_auxv,
        process_execfn=process_execfn,
    )
