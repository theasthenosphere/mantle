# Independent Mantle CUDA-oriented conversion — 2026-12-28

## Verified input
- Native Mantle/Anvil public commit `3ebc405658cc9ff23a69c040a5afbc9e9b9831ec`; published rc2 seed SHA-256 `a153cb672143e5149e502d0e8b3cbe954357abe30408c53d37831299267b2d37`, release checksum and ELF verified. Compiler source archive SHA `ab83292de166ec0b10f9f42abe8d98f82b094ee80016837d3f8a5a5d9fa6f87c`.
- NVIDIA CUDA Samples `0ec046d5e99d7214cc8e9fbac2cc1e66f3019878`, `cpp/0_Introduction/matrixMul/matrixMul.cu`, SHA-256 `3d2b766f5af14cefb097188baa2d73b00ca0e02254ca9946d6811106d92662e0`. Original source/license retained; native port is a CPU phase model of MatrixMulCUDA's cooperative loads, per-lane dot accumulation across tiles, phase barriers, and one output write. It adds explicitly guarded zero-padding for ragged dimensions (not original sample's behavior/domain).

## New daily conversion — PASS
Native Sigil source `tile.sigil` compiled via `python tools/anvil_compile.py ../port/tile.sigil -o ../port/tile-native`. Independent C FP32 scalar reference compiled with `-O2 -ffp-contract=off`; a separate Python integer oracle uses the dyadic input numerator products. Four data patterns, 12 shapes, 16/32 tile widths: **48/48 cases**, 24 aligned and 24 ragged. **56,508 output cells, 113,016 value/write-count checks**, all equal, no mismatches. Inputs use exact dyadic fractions; exact scaled numeric oracle does not establish all floating-point/FMA behavior. Native output SHA `04f312b50738561fbf948cc09e5fdd96db113e4e07eec34c81e2ec170d23369c`. All three outputs byte-identical. No external C/LLVM runtime used by the native port. C is only independent reference. No GPU or CUDA launch/driver backend asserted; synchronization here is ordered host phases, not a concurrent GPU memory model.

## MOM intake
New independent x86-64 host analog of matrix-cell address geometry accepted; both GCC -O0 and -O1 lifted through MOM **128/128 each** (256 total). FP32 dot accumulator host object rejected fail-closed at `dot_scaled+0xf` (-O0, `66 0f ef c0` PXOR XMM0) and `+0x10` (-O1, `66 0f ef c9` PXOR XMM1). Same error: unsupported 0x66 prefix before opcode 0x0f. This is SSE instruction-surface coverage, not a miscompile of accepted code. Next lift work: recognize exact XMM zero/FP32 scalar load/multiply/add/convert with independent floating and signed-zero/NaN/rounding tests. No hardware/driver modification.

## Independent latest-pin regressions
- Existing 1,627 corpus: zero discrepancies; 182 enforced rejections: zero fails.
- 10 targeted pytest tests across projection/alias lifetimes, wide DIV and traps, 32-bit MOVSXD width, 32-bit memory CMP and scan, O1/O2 NOP/INC and CQO geometry passed. Prior CMP32/scan and aligned NOP/INC gaps now pass their published targeted tests. No claim of independent Stage1/2/3 rebuild or entire 422 pytest suite here.
- GitHub public main later advanced to 59f4c2c, not conflated with the pin. Hardware observations in `hardware.txt`. Benchmarks not measured and no extrapolation to NVIDIA hardware.
