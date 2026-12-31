# Two-shape authenticated model fixture

The freestanding guest reads a FAT-root model through syscall 30. It accepts
exactly 32 or 40 bytes, selects the corresponding SHA-256 verifier, and
executes the corresponding quantized network only after the caller-embedded
digest matches. The 32-byte A2 format is a 4–3–3 network and the 40-byte A1
format is a 4–4–3 network. Each format also validates its own checksum and
feature bounds. The result packs the winning class and three scores.

The executable and its embedded digest must be trusted independently. This
fixture supplies no key provisioning, signatures, secure boot or protection
against replacement of the executable. SHA verification is specialized to
these two lengths and is not a general streaming hash or model loader.

Run the independent host oracles and evidence tests with

```sh
PYTHONDONTWRITEBYTECODE=1 python3 tools/test_i8_multishape_guest.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
PYTHONDONTWRITEBYTECODE=1 python3 tools/test_mantleos_i8_multishape_guest.py
```

The QEMU probe requires the pinned FAT-syscall kernel, clang, binutils and
FAT tools. Supply a fresh short output directory for the QMP socket.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 tools/probe_mantleos_i8_multishape_guest.py \
  --os-root /path/to/mantle/os --kernel /path/to/kernel.elf --out /path/to/fresh-output
```

The probe checks both valid shapes, a validly rechecksummed replacement,
a wrong digest, an authenticated invalid model, short and intermediate lengths,
an oversized file and a missing file. It requires the raw result, kernel exit,
kernel resume and a fresh shell challenge for each launch.
