# Bounded variable-shape authenticated inference

The guest reads a model from the FAT root with syscall 30 and checks its
SHA-256 against a caller-embedded digest before decoding or execution. The A3
format supports four signed input features, one to three hidden units and one
to three outputs. Its exact size is 7 + 5H + (H + 1)O bytes, from 14 to 34.
The header contains the version, H, O and a little-endian FNV-1a-32 payload
checksum. The payload holds signed-byte weights and biases in row order.

Hidden activations use rectification, integer division by two and clipping to
31. Scores use signed integer arithmetic. The packed result contains the
lowest-index winning class and three biased 15-bit scores, with absent scores
set to zero before biasing. Invalid models or features return 255.

The SHA verifier hashes the exact file length using one padded SHA-256 block.
The length occupies the high byte of the fifth native argument, outside the
model bytes. The trusted digest and executable require independent protection.
This fixture does not provide key provisioning, signatures, secure boot,
general streaming SHA, or arbitrary network dimensions.

Run host checks with

```sh
PYTHONDONTWRITEBYTECODE=1 python3 tools/test_i8_variable_guest.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
PYTHONDONTWRITEBYTECODE=1 python3 tools/test_mantleos_i8_variable_guest.py
```

Run the guest probe with a fresh short output path, the pinned FAT-syscall
kernel, QEMU, clang, binutils and FAT tools

```sh
PYTHONDONTWRITEBYTECODE=1 python3 tools/probe_mantleos_i8_variable_guest.py \
  --os-root /path/to/mantle/os --kernel /path/to/kernel.elf --out /path/to/fresh-output
```

The probe checks three distinct shapes, a rechecksummed substitution, a
wrong digest, authenticated malformed dimensions and checksum, and short,
oversized and missing files. It requires exact output, exit and kernel resume
evidence with a fresh shell challenge for each launch.
