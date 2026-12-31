# MOM executable loading and recovery

The lifecycle probe places two independently materialized MOM ELF executables
on a FAT32 disk. The first reads and checks a real model file through the
explicit MantleOS FAT ABI. A malformed copy is rejected by the kernel. A
missing root-FAT entry must return to `RDY>` and pass a fresh shell liveness
challenge, even though this path has no separate diagnostic. A
one-shot block read fault then prevents loading the second executable. The
same second executable must run after the fault, return the expected
missing-file result, and leave the shell responsive. A final clean launch of
the first executable checks that recovery did not leave stale loader or scratch
state behind.

Run `python3 tools/test_mantleos_mom_fat_lifecycle.py` for host checks.
Run `python3 tools/probe_mantleos_mom_fat_lifecycle_guest.py` with
`--os-root`, `--kernel` (the pinned FAT syscall kernel), and a fresh
`--out` directory for the guest check. The probe requires QEMU, GNU as/ld,
dosfstools, and mtools. It records input and disk hashes, the fault sector,
serial evidence, exit results and independent shell challenges.

The probe exercises the existing FAT shell loader and the bounded MOM
function-entry harness. It does not implement a general process exec syscall
or a general-purpose ELF dynamic linker.
