# ELF admission and shell recovery

The probe materializes a small MOM executable, then creates eight invalid
copies by changing one ELF property each. The cases cover writable executable
loads, out-of-window addresses, file size exceeding memory size, overlapping
loads, a nonexecutable entry, an interpreter segment, an out-of-file offset
and a missing ABI note.

The guest must reject each file with the expected diagnostic and return to the
shell. A fresh launch of the original executable follows every rejection.
The probe checks exact output, exit, kernel resumption and shell challenges,
and rejects faults in the complete serial log after shutdown. It pins the
existing FAT syscall kernel and checks its external input manifest.

Run `python3 tools/test_mantleos_elf_admission_recovery.py` for host checks.
Run `python3 tools/probe_mantleos_elf_admission_recovery.py --os-root <os>
--kernel <pinned-kernel.elf> --out <fresh-short-directory>` for the guest.
GNU binutils, QEMU, dosfstools and mtools are required. The kernel is built
with `tools/build_mantleos_pinned_kernel.py --fat-read-syscall`. This tests
the existing synchronous root-FAT shell loader and its current admission policy.
