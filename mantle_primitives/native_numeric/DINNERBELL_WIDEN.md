# DinnerBell raw widening

The source contract is DinnerBell's `conversion_ops.c`, functions
`f16_to_f32` and `bf16_to_f32`. The source file SHA-256 is
`cf903d11cf7e1870bd2e9194c7d3f2e4d105fb0906a297707b20a4ceb2753ab1`.
No source file is bundled. The port exposes integer encodings so that a
floating point calling convention cannot change signaling NaN payloads.

`binary16_bits_to_binary32_raw` and `bfloat16_bits_to_binary32_raw` accept
all 16-bit patterns and return the corresponding 32-bit encoding. The existing
numeric widening API still quiets NaNs. Embedding lookup and GPU execution are
outside this slice.

Run `python3 tools/test_dinnerbell_widen.py --compiler "$SEED"` for the
portable Python oracle and compiled Mantle block digest checks over all inputs.
Add `--source /path/to/conversion_ops.c` to compare the pinned C functions
against the oracle for every input on the local C ABI. The native comparison
uses per-block digests, so it is not a proof of collision-free equality.

The matching source snapshot is not bundled or identified by a verified Git
revision. The currently available local checkout differs from the pinned hash.
The portable oracle runs without that snapshot.

For collision-free comparison of each compiled result, run
`python3 tools/test_dinnerbell_widen_exact.py --compiler "$SEED"`.
Add `--source /path/to/conversion_ops.c` to compare each result directly
against the pinned C functions on the local ABI. Without the source, the
checker uses the portable Python oracle. This checks 65536 inputs per format;
it does not cover embedding lookup or GPU execution.
