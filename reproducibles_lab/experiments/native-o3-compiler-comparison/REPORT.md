# Native Mantle vs GCC/Clang optimized kernels — Dec 29, 2026
Pinned public commit `796efd4df6fecea31f0a59120b993bade2699057`; rc2.seed SHA256 `8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299`. GCC 14.2.0; Debian Clang 19.1.7 (3+b1), x86-64 Xeon Platinum 8573C. Common SysV C ABI harness built GCC -O2. Native Mantle default seed; GCC/Clang -O3/-Os generic x86-64, -O3 -march=native. No LTO. No GEODE training concurrently during timing. Shared cloud VM, pinned first available logical CPU per process (CPU0), 7 independently shuffled run orders. Clock times not fixed hardware cycles. All host CPU, no GPU. Original integer inputs from public reproducibles lab (Apache-2.0); memory panel new, separate matched source implementations. This lab assesses compiler codegen, not a full-program custom ABI/runtimeless advantage or MOM native lift speed.
Reproduce with the module’s README commands. Historical raw timing JSON and matching source are included; rerun and inspect disassembly in scratch for new measurements.

## Integer result, median ms (seven randomized repetitions)
| Build | 10 function bytes | arithmetic | polynomial | branch | recurrence | division |
|--|--:|--:|--:|--:|--:|--:|
| Mantle | 1133 | 125.73 | 100.93 | 257.42 | 428.54 | 183.43 |
| GCC -O3 | 405 | 22.39 | 57.80 | 115.00 | 417.80 | 162.92 |
| Clang -O3 | 525 | 4.51 | 4.08 | 127.00 | 372.41 | 140.82 |
| GCC -O3 native | 790 | 21.94 | 41.46 | 110.44 | 353.14 | 161.73 |
| Clang -O3 native | 619 | 2.78 | 2.81 | 135.21 | 374.17 | 138.45 |
| GCC -Os | 264 | 57.63 | 88.11 | 155.42 | 408.89 | 177.44 |
| Clang -Os | 301 | 2.96 | 2.01 | 142.48 | 361.55 | 170.82 |
All 7 configs pass 128 x 10 independent Python answers, matched timing checksums on every run. Same ten-function symbol-byte measure previously reported 1251 bytes on 6ffa568; 1133 now (-9.43%). Historical timing is not comparable. Individual LCG body 151 bytes vs Clang generic -O3 190 bytes, yet slower recurrence timing (1.15x elapsed); Clang unrolls recurrence; no wins on five generic -O3 median workload groups.

## New memory panel: 128 deterministic input lengths, 15,011,319 checked coordinates/guards per build, 7 repetitions. Timed 16,384 and 262,144 element dot/prefix/histogram, unsigned wrapping; buffers non-overlapping on these tests. No source-side SIMD or compiler-specific annotations. All configurations match independently computed scalar oracle and checksums. Median ms (small / large):
| Build | 3 body bytes | dot | prefix | histogram |
|--|--:|--:|--:|--:|
| Mantle | 690 | 64.42 / 127.26 | 48.17 / 97.23 | 65.84 / 142.54 |
| GCC -O3 | 202 | 21.09 / 56.20 | 14.35 / 52.27 | 14.68 / 32.41 |
| Clang -O3 | 512 | 23.25 / 56.35 | 15.04 / 45.44 | 13.54 / 34.90 |
| GCC -O3 native | 336 | 8.04 / 42.43 | 14.35 / 50.74 | 14.50 / 30.78 |
| Clang -O3 native | 579 | 8.76 / 49.72 | 13.03 / 52.72 | 13.98 / 34.86 |
All six median comparisons lost against generic -O3. Smaller loops: Mantle dot 2.77x slower than Clang; prefix3.2x; hist4.86x. Larger loops: 2.26x, 2.14x, 4.08x respectively. Use raw data for variability; don't claim exact universal speed ratios.

## Diagnostic priorities
1. Native loop induction/addressing: emitted dot recalculates index*8 separately, generates repeated MOV and ADD sequences instead of indexed memory operands; eliminate redundant address formation and copy chains.
2. Lean leaf function prologue: Mantle dot saves four callee-saved registers and reserves 272 bytes stack; no corresponding memory locals needed in algorithm. Only remove saves proven unused, preserve ABI.
3. Recognize induction/sums and choose exact arithmetic under language overflow semantics. Clang reduces arithmetic and polynomial loops to closed forms; cannot assume this valid for arbitrary signed overflow semantics.
4. Generic automatic vector and loop unroll decisions; Mantle already has explicit SIMD intrinsics, which are not automatic vectorization. Revisit exact SIMD-matched source in separate panel; never conflate with compiler-only comparison.
5. Keep per-function code size, timing and output parity separate. For MOM test a separate native materializer ABI/function harness to avoid process startup and different output wrappers; no newly measured MOM throughput here.
