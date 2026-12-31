# Weighted authenticated FAT ensembles

The guest authenticates both A3 model files using separate caller-protected
SHA-256 anchors. Their output counts must match. A separate untrusted input
file supplies an unsigned little-endian u16 coefficient for model A in units
of 1/256, a u8 count, and one to sixteen packed four-byte feature vectors.
The coefficient must be in 0..256. Model B receives the complementary
coefficient. Both models must authenticate and validate even at the endpoints.

Each output score is the floor of the weighted signed-score sum divided by
256. The lowest-index active class wins ties. All features are preflighted
before inference, and no partial results are published on rejection. The
24-word response contains A read/auth, B read/auth, input read, batch status,
count, sixteen result slots and the accepted coefficient. The coefficient and
unused result slots are zero on rejection. Status 2 means skipped, status 1
means rejected and status 0 means success. Skipped reads use 0xffffffff.

The caller must independently protect the executable and both digest anchors.
The input coefficient is untrusted and controls the mixture within the stated
bounds. This fixture supplies no key provisioning, signatures, secure boot or
model-quality guarantee. Models remain limited to four inputs, one to three
hidden and output units, and exactly two ensemble members.

Run host checks with

```sh
PYTHONDONTWRITEBYTECODE=1 python3 tools/test_mantleos_i8_weighted_guest.py
```

Run the guest probe with a fresh short output path, pinned FAT-syscall kernel,
QEMU, clang, binutils and FAT tools

```sh
PYTHONDONTWRITEBYTECODE=1 python3 tools/probe_mantleos_i8_weighted_guest.py \
  --os-root /path/to/mantle/os --kernel /path/to/kernel.elf --out /path/to/fresh-output
```

The probe checks endpoint, symmetric and asymmetric weights, invalid weights,
incompatible outputs, tampering, missing files, authenticated malformed models,
invalid vectors and incorrect input lengths. Each launch requires complete
response bytes, matching exit, kernel resume and shell liveness.
