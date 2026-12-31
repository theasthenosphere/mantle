# Fresh independent replay — 2026-12-28/29 CT

All 31 original runnable modules reproduced their declared expected outcomes in the original review build. One later compiler-comparison module independently verified 14 panel/configuration combinations. This includes deliberately reproduced historical failure boundaries, not universal feature passes. Source pins and raw result checksums are in RESULTS.json.

| Module | Observations (module-specific units) | Status |
|---|---:|---|
| [borrow-escape-appendix](experiments/borrow-escape-appendix/manifest.json) | 5 | Expected outcome reproduced |
| [checker-cache-20261228](experiments/checker-cache-20261228/manifest.json) | 4 | Expected outcome reproduced |
| [cuda-byte-histogram-host](experiments/cuda-byte-histogram-host/manifest.json) | 46,080 | Expected outcome reproduced |
| [cuda-int2-expand-host](experiments/cuda-int2-expand-host/manifest.json) | 2,060 | Expected outcome reproduced |
| [cuda-prefix-scan-host](experiments/cuda-prefix-scan-host/manifest.json) | 2,979,840 | Expected outcome reproduced |
| [cuda-tiled-matmul-host](experiments/cuda-tiled-matmul-host/manifest.json) | 113,016 | Expected outcome reproduced |
| [cuda-tiled-transpose-host](experiments/cuda-tiled-transpose-host/manifest.json) | 437,040 | Expected outcome reproduced |
| [elf-strip-debug](experiments/elf-strip-debug/manifest.json) | 9 (latest replay) | Expected outcome reproduced |
| [fzf-v1-native-differential](experiments/fzf-v1-native-differential/manifest.json) | 2,304 | Expected outcome reproduced |
| [inih-native-differential](experiments/inih-native-differential/manifest.json) | 3,800 | Expected outcome reproduced |
| [jsmn-native-differential](experiments/jsmn-native-differential/manifest.json) | 2,184 | Expected outcome reproduced |
| [mom-elf-pe-native-dropin](experiments/mom-elf-pe-native-dropin/manifest.json) | 32 | Expected outcome reproduced |
| [mom-native-lift-overlap](experiments/mom-native-lift-overlap/manifest.json) | 13 | Expected outcome reproduced |
| [mom-original-scan-memory-parity](experiments/mom-original-scan-memory-parity/manifest.json) | 171 | Expected outcome reproduced |
| [mom-pe32plus-and-dropin-cli](experiments/mom-pe32plus-and-dropin-cli/manifest.json) | 26 (17 parity, 9 expected rejects) | Expected outcome reproduced |
| [mom-prefix-scan-binary-differential](experiments/mom-prefix-scan-binary-differential/manifest.json) | 11 | Expected outcome reproduced |
| [mom-prefix-scan-bridge](experiments/mom-prefix-scan-bridge/manifest.json) | 1,344 | Expected outcome reproduced |
| [mom-width-and-division](experiments/mom-width-and-division/manifest.json) | 441 | Expected outcome reproduced |
| [native-c-surface-recon](experiments/native-c-surface-recon/manifest.json) | 32 | Expected outcome reproduced |
| [native-chain-and-inference-smoke](experiments/native-chain-and-inference-smoke/manifest.json) | 2 | Expected outcome reproduced |
| [native-integer-output-comparison](experiments/native-integer-output-comparison/manifest.json) | 16,640 | Expected outcome reproduced |
| [native-o3-compiler-comparison](experiments/native-o3-compiler-comparison/manifest.json) | 14 panel/configuration combinations | Expected outcome reproduced |
| [native-module-capability-oracles](experiments/native-module-capability-oracles/manifest.json) | 135 | Expected outcome reproduced |
| [native-pointer-memory-boundaries](experiments/native-pointer-memory-boundaries/manifest.json) | 25 | Expected outcome reproduced |
| [opencode-anvil-check-current-vs-historical](experiments/opencode-anvil-check-current-vs-historical/manifest.json) | 5 | Expected outcome reproduced |
| [opencode-elf64-isa-tailcall-parity](experiments/opencode-elf64-isa-tailcall-parity/manifest.json) | 29 (23 native parity, 2 interpreter-only REP, 4 expected rejects) | Expected outcome reproduced |
| [opencode-native-json-responses](experiments/opencode-native-json-responses/manifest.json) | 270 | Expected outcome reproduced |
| [opencode-recorded-native-fixtures](experiments/opencode-recorded-native-fixtures/manifest.json) | 3,632 | Expected outcome reproduced |
| [os-crypto-primitive-oracles](experiments/os-crypto-primitive-oracles/manifest.json) | 12 | Expected outcome reproduced |
| [release-verification-appendix](experiments/release-verification-appendix/manifest.json) | 2,759 | Expected outcome reproduced |
| [ripgrep-native-line-search](experiments/ripgrep-native-line-search/manifest.json) | 609 | Expected outcome reproduced |
| [stamtide-temporal-and-ranking](experiments/stamtide-temporal-and-ranking/manifest.json) | 866 | Expected outcome reproduced |
| [tinyexpr-native-differential](experiments/tinyexpr-native-differential/manifest.json) | 1,652 | Expected outcome reproduced |
| [tooling-build-cache-parity](experiments/tooling-build-cache-parity/manifest.json) | 9 (5 positive, 4 expected rejects) | Expected outcome reproduced |
| [utf8-readonly-and-string-surface](experiments/utf8-readonly-and-string-surface/manifest.json) | 18,375 | Expected outcome reproduced |

## Do not add heterogeneous test counts together
The initial conservative, distinct named workload inventory was 14,175 case/configuration executions across OpenCode, JSMN, TinyExpr, inih, fzf, ripgrep, UTF-8, CUDA host phase models, STAM/TIDE, and ELF/PE drop-in. Every named family now has a portable runnable representative. These are not all unique test inputs; ripgrep historical regex mismatches and built-in Unicode limitations are retained.
The three host-phase CUDA modules reproduce 3,529,896 output/write-count checks (not GPU execution). The UTF-8 read-only module reproduces 18,326 rows from 410 paired inputs, while 36/49 historical built-in Unicode cases remain mismatches at that pin. The OpenCode module reproduces 122 groups and 3,632 frozen-oracle synthetic fixture executions; separate actual JSON response module covers 135 response objects, each via two oracle paths.
The separate verification appendix reproduces 1,627 compiler corpus examples, 182 enforced rejects and 950 MOM closed-loop cases. These counts are not capability proof. The 5 borrow-escape test methods are in the appendix too. The C memory boundary archive narrative said 24 total cases, but its actual CSV—and this fresh run—have 25: 24 successful compile/run cases, one expected unresolved bare memcpy.
The added PE/drop-in module independently reproduced 17 interpreter/native parity observations and 9 expected fail-closed rejections. The cache module reproduced 5 positive parity/invalidation/recovery checks and 4 expected preflight rejections; its timings measure build-wrapper reuse only.
The OpenCode ISA/tail-call module reproduced 23 native/interpreter parity observations, 2 interpreter-only REP memory observations, and 4 expected fail-closed rejections. The OpenCode checker module reproduced five cases, including four warm-cache invalid edits rejected by the full compiler.
## Examples of important positive and negative evidence
- 576/576 exact native lifted prefix-scan cases against original C; 32/32 exact native ELF/PE scalar drop-ins; nine binary-shape samples reproduce behavior. Original C++ host scan: 135 guarded interpreter cases across O0/O1/O2 plus 36 CMP32 cases. No whole Windows or Linux app compatibility claim.
- Function body bytes for matched integer test: Mantle 1251; GCC C/C++ O2 405; Rust O2 690; all 13 configurations match 128 × 10 oracle values; no new speed claim. Historical bench is optional.
- The scoped ripple from initial compiler fixes remains visible: old checker false acceptances reproduce at 7e54bae; partial historical regex results reproduce 194/348, literal 261/261. These are historical pins, not a claim about latest main.
- OS-oriented privileged encodings are inspected and userspace atomics/volatile semantics reproduced, not CPL0 execution; native chain loopback and tiny-model inference demonstrate host executables, not a booted OS or production model.

## Dec29 native performance follow-up
The new [native -O3 comparison](experiments/native-o3-compiler-comparison/REPORT.md) passed exact oracle checks for seven build configurations per panel. Mantle emitted 1,133 bytes across ten integer function bodies versus 1,251 in the previous historical run; GCC and Clang -O3 emitted 405 and 525 bytes. Mantle did not win any of the eleven generic -O3 median timed workload groups. The optional benchmark records timing separately from correctness. No extrapolation to whole-program or MOM-lift performance.

| [onnx-isfinite-host](experiments/onnx-isfinite-host/manifest.json) | 48 | Expected outcome reproduced |

The latest ELF strip replay compares three inputs in both debug and full-symbol stripping modes. The fixture shrank from 21,296 to 16,032 and 14,520 bytes respectively. This is size evidence for one host fixture.

The latest ELF strip replay also checks opt-in section removal. The fixture shrank to 12,664 bytes. Section inspecting tools require section headers.

## DinnerBell Q4_K host coefficient replay

At Mantle commit `681e8d456daf4de7200c6076f4a8d7aadd2352cf`, the pinned
external C source and compiled Sigil port agreed on 2,072 scale/minimum
pairs and 66,304 lane coefficients across 259 synthetic complete blocks.
Finite half-scale reconstruction also matched the C output. This covers
host decoding only. The external DinnerBell source is supplied separately
and remains subject to its noncommercial license.

## Guarded compact sectionless ELF replay

The ELF lab at compiler/seed pin `681e8d456daf4de7200c6076f4a8d7aadd2352cf`
ran the separately hash-pinned lab postprocessor. Three inputs matched the
original across four stripping modes. Both sectionless outputs preserved
file-backed program segments, and all 19 focused tests passed. Compact mode
reduced the fixture beyond ordinary section removal. This is host fixture
evidence, with no general compatibility or runtime speed claim.

## rMox escape and MOM function layout replays

The pinned rMox C decoder and the Sigil port agree on all 256 byte inputs.
Both deliberately corrupted outputs are rejected. The Linux MOM layout replay
passed eight synthetic configurations, including default byte parity.
Unaligned layout can reduce code padding. Runtime speed was not measured.


## 2026-12-31 CT follow-up

| Module | Observations | Status |
|---|---:|---|
| [onnx-fp16-classify](experiments/onnx-fp16-classify/manifest.json) | 196,608 fields over 65,536 patterns | Pinned upstream C++ differential passed |
| [mom-function-layout](experiments/mom-function-layout/manifest.json) | 8 configurations | Native and default-byte parity passed on the current materializer |
