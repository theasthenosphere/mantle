# 2026-12-27 Mantle / Anvil daily CUDA semantic conversion: tiled transpose
Independent host-only public-source research; no user machine or repository writes.

## Provenance
Mantle repo https://github.com/theasthenosphere/ubeloer, 2592e1bc8f3d8c1bd526194717310f9b71fb4e2c (public naming migration).
RC2 SHA256 7a422c5697e3c274c6b085f81b8bef7f16e05820c4949300ba60719669f4a57f, identical to independently validated ffbe896 seed; checksum gate passed. No new seed, so no duplicate entire prior corpus run.
CUDA Samples https://github.com/NVIDIA/cuda-samples/blob/0ec046d5e99d7214cc8e9fbac2cc1e66f3019878/cpp/6_Performance/transpose/transpose.cu (source hash separately retained, BSD-style copyright/license retained).
Previous reduction spec archived unchanged and verified hash 730329b70111cd5e06f0dd5244ebcb08ad521e659976c187a0497aac77cc6823.
Host EPYC 9V74, GCC14.2; no NVIDIA device.

## Result
Ported tile load/explicit phase boundary/transposed store scheduling from transposeCoalesced, transposeNoBankConflicts and transposeDiagonal into native Sigil. Native ELF built by new anvil_compile.py with .sigil extension; no C-runtime implementation or CUDA dependency. Original input assumes multiples of 32; this host model additionally uses guarded partial tiles. Raw uint32 payloads stand in for float32 bit patterns (including infinities, NaN payload, signed zero, subnormal, all-ones); no floating arithmetic.
12 shapes x 3 scheduling strategies = 36/36 matched independent Python direct-transpose digests. Native explicitly checks every output and exactly-one-write counts, 437,040 cell checks; independently verified digests are not collision-proof. 32x33 nested dynamic-index array probe exits 42 (all 1056 entries checked). Row-major vs diagonal tile order produces identical output. Assuming 32 four-byte shared banks, column stride 32 hits 1 distinct bank and stride 33 hits 32; this is analytical addressing, NOT observed GPU performance.
New naming wrappers verified: direct .sigil build succeeds, anvil_build.py artifact reproduces complete stdout exactly; legacy wrapper tests 9/9, build tests 5/5, release-contract passes. Existing full corpus was already verified on same seed before rename.
MOM self-authored host int64 geometry modulo kernel compiled O0/O1, both fail closed on x86-64 CQO (0x99) preceding IDIV. This is a new concrete lift gap. No silent semantics claim; C code is independent host geometry oracle only, never linked into Sigil port. Python MOM Target enum currently X86_64Linux, ARM64Linux, RiscV64Linux. No PTX or Blackwell emission, thread/block/warp abstraction, shared memory address space or real CTA barrier in this host test. Native GPU timing, actual bank conflicts, CUDA launch and synchronization remain unverified/unsupported by this test.

## Replay
From pinned Mantle root:
```
python3 tools/anvil_compile.py /path/to/transpose.sigil -o /tmp/transpose
/tmp/transpose > /path/to/actual.txt
python3 /path/to/oracle.py
python3 tools/anvil_compile.py /path/to/nested_tile.sigil -o /tmp/nested_tile
/tmp/nested_tile # expected exit 42
```
MOM geometry: gcc -O0 or -O1 -fno-pic -fno-stack-protector -fno-asynchronous-unwind-tables -c geometry.c -o geometry_O0.o or geometry_O1.o; gcc -O2 -shared -fPIC geometry.c -o geometry.so; PYTHONPATH=PINNED_MANTLE python3 mom_test.py OBJECT_DIRECTORY. All synthetic public artifacts only.

## Next target
Public GPU-device target, explicit shared address space, thread geometry and barrier semantics, then compare native backend on the same public CUDA sample. For host ELF MOM, implement/reject precisely CQO/IDIV width, flags and division fault semantics; preserve previous width mismatch fixtures. No need to change driver or use proprietary disassembly.
