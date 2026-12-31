# Sixteen-vector authenticated FAT batches

The guest authenticates one A3 model from the FAT root, then reads a separate
feature file containing a count and one to sixteen packed four-byte vectors.
The entire feature file is checked for exact length and signed feature bounds
before inference begins. Model validation remains active on every evaluation.
Results are staged and published together, or cleared on rejection.

The wire input is one count byte followed by four signed bytes per vector.
The output is 21 little-endian u64 words, with model read status, authentication,
input read status, batch status, count, and sixteen result slots. Authentication
2 and batch status 2 mean skipped. Batch status 1 means rejected, with count
and result slots zero. Unused slots are zero on success. Read errors are
zero-extended signed 32-bit errno values. A skipped input read is 0xffffffff.

The caller must independently trust the executable and embedded model digest.
Input features are untrusted. The A3 model remains limited to four inputs,
one to three hidden units and one to three outputs. This fixture supplies no
key provisioning, signatures, secure boot, or general model support.

Run host checks with

```sh
PYTHONDONTWRITEBYTECODE=1 python3 tools/test_mantleos_i8_batch16_guest.py
```

Run the guest probe with the pinned FAT-syscall kernel, QEMU, clang, binutils
and FAT tools, using a fresh short output directory

```sh
PYTHONDONTWRITEBYTECODE=1 python3 tools/probe_mantleos_i8_batch16_guest.py \
  --os-root /path/to/mantle/os --kernel /path/to/kernel.elf --out /path/to/fresh-output
```

The probe checks 16-, 5- and 1-vector batches, invalid middle and final
vectors, truncated and oversized input, missing input, wrong digest,
authenticated malformed model and missing model. It requires the complete
output, matching exit, kernel resume and shell challenge for each launch.
