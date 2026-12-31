# Authenticated checkpoint replay from FAT

The opt-in guest reads a checkpoint and one signed block from a FAT file
through syscall 30. It binds the loaded bytes to a case-specific SHA-256,
then calls the production `chain_checkpoint_replay_ed25519` API with an
independently generated trusted checkpoint digest and account registry.

The valid case checks restored and replayed height, time, balances, nonces and
head. A second case changes a checkpoint balance byte without changing the
trusted digest. A third changes only the signature scalar in the block.
Both rejections must retain empty output vectors and the original sentinel
head. Host tests check the wire format, isolated mutations and independent
Ed25519 verification.

Run the host tests with
`python3 tools/test_mantleos_chain_fat_checkpoint_guest.py`.
Build the pinned FAT syscall kernel as described in
`docs/mantleos-chain-fat-signed-guest.md`. Run
`python3 tools/probe_mantleos_chain_fat_checkpoint_guest.py --os-root <OS_CHECKOUT> --kernel <PINNED_KERNEL_ELF> --out <NEW_OUTPUT_DIR>`.
The probe retains generated source, ELF and disk images, command logs,
serial output and evidence reports. It requires distinct guest markers and
exit codes, zero faults, kernel resumption and shell liveness.

This uses directly compiled OS ELF programs and the checked heap adjustment
in the preceding document. The trusted digest and registry are supplied by
the fixture. This test does not establish how a deployed node authenticates
those values or persists recovered state.
