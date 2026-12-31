# FAT process memory reset

The probe lifts a freestanding function into a MantleOS ELF with an initialized
word and an 8 KiB BSS region. It reduces the writable load's file size while
retaining its memory size, so the kernel must zero-fill the omitted bytes.
The function checks initialized data and the first and last BSS words, then
dirties both words. Repeated launches of the same file must see fresh memory.

A file-backed dirty-BSS control must return 43, and a corrupted initialized
word must return 44. Clean launches return 42 before and after these controls.
The probe checks the complete guest output, kernel resumption and shell
challenges, then checks the stopped serial log for faults.

Run `python3 tools/test_mantleos_bss_reset_guest.py` for host checks.
Run `python3 tools/probe_mantleos_bss_reset_guest.py --os-root <os>
--kernel <pinned-kernel.elf> --out <fresh-short-directory>` for the guest.
The pinned FAT syscall kernel, QEMU, GNU binutils, dosfstools and mtools are
required. This covers repeated synchronous shell launches at fixed addresses.
