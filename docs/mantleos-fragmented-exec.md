# Fragmented FAT executable loading

The probe materializes two bounded MOM executables with an 8 KiB read-only
source table. Each returns the final table byte. It moves the final cluster of
one executable to a nonadjacent free cluster, updates both FAT copies and
poisons the old location. A contiguous disk read would therefore give the
wrong byte. Host readback verifies both complete files before boot.

The guest runs the fragmented executable and a distinct contiguous control.
The probe checks each exact output and exit, kernel resumption and a fresh
shell challenge, and rejects faults across the complete serial log. It pins
the FAT syscall kernel and verifies the external kernel input manifest.

Run `python3 tools/test_mantleos_fragmented_exec_guest.py` for host tests.
Run `python3 tools/probe_mantleos_fragmented_exec_guest.py --os-root <os>
--kernel <pinned-kernel.elf> --out <fresh-short-directory>` for the guest
check. The pinned kernel is built with
`tools/build_mantleos_pinned_kernel.py --fat-read-syscall`. GNU binutils,
QEMU, dosfstools and mtools are required. This covers a single fragmented
file on the root FAT32 volume and the existing synchronous shell loader.
