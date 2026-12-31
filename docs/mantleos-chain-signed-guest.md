# Signed chain replay in MantleOS

The opt-in probe boots two independently generated cases through the existing
MantleOS binary-vertical harness. It compiles the bundled production
`native_chain::chain_replay_ed25519` and its dependencies with the pinned
Anvil seed in OS mode. The first case checks the new balances, nonces and
head against independently computed values. The second changes the low bit
of the signature scalar, requires rejection, and checks all outputs remain
unchanged. The signing oracle uses the existing affine Ed25519 implementation,
anchored to RFC 8032 and cross-checked against the fixed OpenSSL fixture by the
host test. All keys are public test keys.

Run the host checks with
`python3 tools/test_mantleos_chain_signed_guest.py`.

Run the guest probe with
`python3 tools/probe_mantleos_chain_signed_guest.py --os-root <OS_CHECKOUT> --kernel <PINNED_KERNEL_ELF> --out <NEW_OUTPUT_DIR>`.
The kernel must match the pinned digest in `tools/build_mantleos_pinned_kernel.py`.
The output directory contains the generated source, original and prepared ELF,
commands, boot reports, serial logs and hashes.

The seed's OS runtime reserves 10 MiB for allocation. The probe verifies the
exact runtime initializer and ELF load bounds, then changes only its heap
base and size immediates to reserve 11 MiB, retaining the original upper
bound. This is specific to the pinned compiler and guest address layout.
The native field multiply uses fixed-size scratch and preallocated result
capacity to reduce allocation growth. This compiler heap-backs fixed arrays,
so the change does not eliminate heap allocation.

This is execution of a directly compiled OS ELF through the guest harness.
It does not establish MOM lifting of the compiler's runtime, general
drop-in compatibility, network consensus, or persistent chain storage.
