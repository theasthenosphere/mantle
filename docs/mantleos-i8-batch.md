# Bounded authenticated FAT inference batches

The guest reads one A3 model from the FAT root using syscall 30, verifies its
exact bytes against an independently trusted SHA-256 digest, and evaluates a
separate untrusted feature file. The input format is one count byte followed
by one to four little-endian packed four-byte feature vectors. The model is
authenticated once for the batch. Each inference still validates the model
structure and feature bounds. A malformed input or any rejected vector
clears all staged results before the guest publishes its response.

The output is nine little-endian u64 values. They contain the model read
status, authentication result, input read status, batch status, count, and four
result slots. Authentication 2 and batch status 2 mean skipped. Batch status 1
means rejected and all result slots are zero. On success status 0 publishes
the count and results in input order. Read errors are zero-extended signed
32-bit errno values. A skipped input read is represented by 0xffffffff.

The executable and embedded digest must be trusted independently. This
fixture provides no key provisioning, signature verification, secure boot,
or general model support. The A3 model has four inputs, one to three hidden
units and one to three outputs. Batch size is capped at four.

Run host checks with
```sh
PYTHONDONTWRITEBYTECODE=1 python3 tools/test_mantleos_i8_batch_guest.py
PYTHONDONTWRITEBYTECODE=1 python3 tools/test_i8_variable_guest.py --compiler mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed
```

Run the guest probe with the pinned FAT-syscall kernel, QEMU, clang, binutils
and FAT tools. Use a fresh short output directory for the QMP socket.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 tools/probe_mantleos_i8_batch_guest.py \
  --os-root /path/to/mantle/os --kernel /path/to/kernel.elf --out /path/to/fresh-output
```

The probe checks valid batches of different sizes and model shapes, invalid
last-vector rollback, malformed and oversized input, missing input, wrong
model digest, authenticated invalid model and missing model. Each launch
requires the exact result bytes, a matching exit, kernel resume and a fresh
shell challenge.
