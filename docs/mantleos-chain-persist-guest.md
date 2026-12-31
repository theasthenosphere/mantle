# Cold resume of an authenticated chain snapshot

The export guest reads a checkpoint and signed block from FAT, validates and
applies the block, then encodes the resulting state and registry as a canonical
snapshot. It writes a framed hexadecimal representation to the serial console.
The host checks the complete bytes against an independent Python encoding.

With QEMU stopped, the host copies those guest-produced bytes and a second
signed block into the FAT image. A fresh QEMU boot loads them through syscall
30. The resume guest checks the independently supplied snapshot digest and
replays the second block under fixed supply and time bounds. A second file
has one changed snapshot byte and must be rejected with unchanged outputs.
The probe checks launch, exit, shell resumption, whole-serial faults, FAT
readback, image stability and pinned input hashes.

Run `python3 tools/test_mantleos_chain_persist_guest.py` for host checks.
Build the pinned FAT syscall kernel as described in
`docs/mantleos-chain-fat-signed-guest.md`, then run

`python3 tools/probe_mantleos_chain_persist_guest.py --os-root <OS_CHECKOUT> --kernel <PINNED_KERNEL_ELF> --out <NEW_OUTPUT_DIR>`

The output retains generated sources, ELFs, FAT image, readbacks, serial logs,
command logs and a JSON report. This is host-mediated persistence across cold
boots. The guest has no FAT write syscall here. The snapshot digest is
fixture-pinned trust. The test does not establish validator consensus,
production trust distribution, crash-safe writes or rollback protection.
