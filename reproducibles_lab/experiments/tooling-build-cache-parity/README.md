# Release build-wrapper content-addressed cache and fail-closed guard parity

## Claim

At pinned commit `5c7424329d2e3c60374e6fff9793ccb832e0e693`, `tools/ubeloer_build.py --cache-dir` reproduces:

- **5 positive cache/invalidation/recovery checks**:
  1. Uncached baseline release build produces a verified ELF64 binary exiting with oracle status `42`.
  2. Cold cache-miss build produces bit-identical `program` SHA-256 and verified `build.json` provenance.
  3. Warm cache-hit build succeeds with `subprocess.run` forbidden, producing the exact same `program` SHA-256 and oracle exit status `42`.
  4. Source-edit invalidation (`42` -> `77`) triggers a cache miss and compiles a distinct verified binary exiting with `77`.
  5. Corrupt cache entry recovery (tampered cached `build.json`) quarantines the corrupt entry and recompiles cleanly to the exact golden SHA-256.
- **4 expected fail-closed cache-hit preflight guard rejections** (recorded separately as negative bounds on a valid pre-populated cache):
  1. Non-Linux OS (`platform.system() == 'Darwin'`) fails closed with output uncreated.
  2. Non-x86_64 architecture (`platform.machine() == 'aarch64'`) fails closed with output uncreated.
  3. Entry source exceeding `ubeloer_compile.MAX_SOURCE_BYTES` fails closed with output uncreated.
  4. Non-executable `0o644` compiler copy (identical SHA-256 content) fails closed with output uncreated.

## Limits

- Reported cold/warm timings measure **in-process build-wrapper reuse only** (skipping redundant seed compilation on unchanged inputs) and must not be conflated with compiled-program execution speed.
- `--cache-dir` is opt-in and assumes a caller-trusted cache directory.
