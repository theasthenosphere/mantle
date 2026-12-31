# Lifting a MantleOS FAT read

The drop-in materializer supports a narrow opt-in source ABI for ELF x86-64.
Use `--os-profile mantleos --source-abi mantleos-fat-v1` with
`tools/mantle_dropin.py materialize`. The default `auto` mode retains the
existing ELF/PE behavior and rejects software interrupts. The explicit
mode accepts unprefixed `int 0x80` for a bounded native FAT read and rejects
Linux `syscall` instructions. It emits a full-width RAX check for native
number 30 and traps all other numbers. The kernel validates the name pointer,
destination, capacity, and file. The interpreter cannot perform guest I/O and
rejects this micro-op.

The generated executable uses the existing function-entry harness. Its return
value is written as eight little-endian bytes and its low 32 bits become the
exit status. Linux process startup options are unsupported in this mode.

Run `python3 tools/test_mantleos_mom_fat_source_abi.py` for host checks.
Run `tools/probe_mantleos_mom_fat_read_guest.py` with `--os-root`,
`--kernel` (the pinned FAT syscall kernel), and a fresh `--out` directory
for the QEMU test. It checks a real FAT file byte by byte, a missing-file
result, and an unsupported-number fault at the emitted guard. GNU as/ld,
QEMU, and FAT utilities are required. The test covers this one native ABI
operation and its function-entry harness.
