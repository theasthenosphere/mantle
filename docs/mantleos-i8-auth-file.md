# Authenticated quantized model fixture

The guest probe reads a 40-byte model from the MantleOS FAT root using native
syscall 30. It verifies SHA-256 against a digest embedded in the executable
before passing the same bytes to the native quantized classifier. A caller
must establish trust in that digest and executable separately. The probe does
not provision keys, verify signatures or establish a secure boot chain.

The freestanding SHA-256/40 generator takes the round constants, initial
state and rotate helper from the native SHA source. It uses scalar schedule
slots to avoid the native compiler's heap runtime. Independent hashlib vectors
check the generated verifier. The fixture's embedded digest uses the compiler's
eight-byte array slots for each 32-bit word.

Run the host checks with

```sh
PYTHONDONTWRITEBYTECODE=1 python3 tools/test_i8_sha256_40_guest.py --compiler ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed
PYTHONDONTWRITEBYTECODE=1 python3 tools/test_mantleos_i8_auth_file_guest.py
```

The guest probe requires the pinned FAT-syscall kernel, QEMU, clang, binutils,
FAT tools and a working MantleOS kernel input tree. Supply a fresh output
directory with a short path.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 tools/probe_mantleos_i8_auth_file_guest.py \
  --os-root /path/to/mantle/os --kernel /path/to/kernel.elf --out /path/to/fresh-output
```

The probe checks two valid models, a validly rechecksummed replacement,
an incorrect trusted digest, an authenticated structurally invalid model,
a short file and a missing file. It checks raw status, authentication and
result bytes, kernel exit, kernel resume and a fresh shell challenge. The
SHA verifier is specialized to exactly 40 bytes and has no general streaming
or model-format support.
