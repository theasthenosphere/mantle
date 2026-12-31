# Authenticated two-model FAT ensemble

The guest authenticates two independently supplied A3 model files against
separate caller-embedded SHA-256 digests. Their hidden dimensions may differ.
Their output counts must agree. It reads a separate untrusted batch of one to
sixteen four-byte feature vectors and preflights every feature before inference.

For each vector the guest evaluates both models, averages each signed score
with floor rounding, and chooses the lowest-index class on ties. The result
uses the existing packed three-score representation. If either model or any
input fails validation, no result is published. The 23-word response contains
A read/auth, B read/auth, input read, batch status, count and sixteen result
slots. Status 2 means skipped, status 1 means rejected, and status 0 means
success. Skipped reads use 0xffffffff. Unused and rejected result slots are
zero.

The caller must protect the executable and both digest anchors independently.
The fixture provides no key provisioning, signatures or secure boot. Models
remain bounded to four inputs and one to three hidden and output units. The
ensemble has exactly two members and makes no speed or accuracy claim.

Run host checks with

```sh
PYTHONDONTWRITEBYTECODE=1 python3 tools/test_mantleos_i8_ensemble_guest.py
```

Run the guest probe with a fresh short output path, the pinned FAT-syscall
kernel, QEMU, clang, binutils and FAT tools

```sh
PYTHONDONTWRITEBYTECODE=1 python3 tools/probe_mantleos_i8_ensemble_guest.py \
  --os-root /path/to/mantle/os --kernel /path/to/kernel.elf --out /path/to/fresh-output
```

The probe checks different model shapes and order, identical models, one- and
sixteen-vector batches, incompatible outputs, wrong anchors, tampering, missing
files, authenticated malformed models, invalid vectors and invalid lengths.
It requires complete response bytes, matching exit, kernel resume and shell
liveness for each launch.
