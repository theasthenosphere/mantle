# Signed chain replay from FAT

The opt-in probe runs two native `chain_replay_ed25519` guests from a FAT32
disk on the pinned FAT syscall kernel. Each guest uses syscall 30 to read a
216-byte record into a bounded buffer. It checks the buffer's SHA-256 against
the independently generated expected bytes before replay. The valid case
checks balances, nonces and the new head. The corrupted case changes only one
signature-scalar bit on disk and requires rejection with the original state
unchanged. The host verifies FAT readback and the guest's distinct serial
markers, exit codes, kernel resumption and shell liveness.

Run the host checks with
`python3 tools/test_mantleos_chain_fat_signed_guest.py`.

Build the pinned kernel with
`python3 tools/build_mantleos_pinned_kernel.py --os-root <OS_CHECKOUT> --compiler <PINNED_SEED> --out <NEW_BUILD_DIR> --fat-read-syscall`.
Then run
`python3 tools/probe_mantleos_chain_fat_signed_guest.py --os-root <OS_CHECKOUT> --kernel <NEW_BUILD_DIR>/kern_v22k/kernel.elf --out <NEW_OUTPUT_DIR>`.
The build and probe require the pinned hashes in
`tools/build_mantleos_pinned_kernel.py`. The probe requires QEMU,
`mkfs.vfat` and `mcopy`. It retains source, ELF, disk, command, serial and
hash evidence in its output directory.

The guest is a directly compiled OS ELF, using the checked heap adjustment
documented in `docs/mantleos-chain-signed-guest.md`. Access to the vector's
data pointer uses the pinned seed's vector layout. The test keys are public
fixtures. This does not establish general filesystem security, arbitrary MOM
drop-in support or persistent consensus.
