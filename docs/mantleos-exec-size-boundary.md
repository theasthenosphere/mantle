# FAT executable size boundary

The pinned MantleOS shell loader applies a nonempty, less-than-1-MiB size
guard before ELF admission. This probe pads a valid MOM-lifted ELF to exactly 1 MiB minus one byte
and to exactly 1 MiB. It checks host FAT readback, then launches the small
control, empty file, first oversized file and largest accepted file. A valid
small executable runs after each rejection.

The size guard returns quietly to the shell. The probe requires the fresh
command echo and restored prompt without a process exit marker, followed by
a shell challenge. Successful launches require exact output and exit evidence.
The complete serial log is checked for faults after shutdown.

Run `python3 tools/test_mantleos_exec_size_boundary.py` for host checks.
Run `python3 tools/probe_mantleos_exec_size_boundary.py --os-root <os>
--kernel <pinned-kernel.elf> --out <fresh-short-directory>` for the guest.
The pinned FAT syscall kernel, QEMU, GNU binutils, dosfstools and mtools are
required. This tests the existing synchronous root-FAT loader's size guard.
