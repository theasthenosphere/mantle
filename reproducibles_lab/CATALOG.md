# Experiment catalog

Generated from module manifests. Run `python3 lab.py render` to refresh.

## binary-optimization

### [Guarded ELF debug stripping](experiments/elf-strip-debug/manifest.json) — runnable

Host executions agree after debug stripping, full symbol stripping, section removal and guarded compact sectionless output. File-backed program segments are preserved.

**Expected:** Three input comparisons across four stripping modes, with smaller outputs; program segments preserved and focused rejection tests pass.

**Limits:** One host fixture and focused rejection tests. Sectionless outputs omit section metadata. No runtime speedup or general binary compatibility claim.

### [Linux MOM function layout](experiments/mom-function-layout/manifest.json) — runnable

Opt-in unaligned Linux function placement preserves fixture behavior and can reduce code padding.

**Expected:** Eight fixture configurations pass native parity, layout and default byte-parity checks.

**Limits:** Synthetic fixtures only. Page padding can absorb savings and runtime speed is unmeasured. MantleOS rejects unaligned layout.

## conversion-host

### [DinnerBell Q4_K block coefficients](experiments/dinnerbell-q4k-host/manifest.json) — runnable

Compiled Sigil Q4_K integer scale/minimum and lane coefficients agree with the pinned DinnerBell C decoder.

**Expected:** 2072 scale/minimum pairs and 66304 lane coefficients agree with the pinned C decoder, including finite-scale reconstruction.

**Limits:** 259 full synthetic host blocks with finite half scales. No GPU, GGUF parser, nonfinite scales or model inference. External source is required.

### [rMox escape decoder differential](experiments/rmox-escape-differential/manifest.json) — runnable

The Sigil escape decoder agrees with the pinned rMox C function for every byte.

**Expected:** 256 byte values agree and two corrupted outputs are rejected.

**Limits:** Decoder only, with host C char conversion semantics. No lexer integration or performance claim.

## cuda-host-semantics

### [Two-pass byte histogram host phase model](experiments/cuda-byte-histogram-host/manifest.json) — runnable

Native Sigil matches independent serial Python counts for 180 cases and 46080 bins.

**Expected:** 180 cases and 46080 exact bin comparisons, plus rejection of deliberately corrupted output.

**Limits:** Authored CPU phase model; no GPU execution, real atomics, CUDA runtime, performance or upstream sample parity claim.

### [DinnerBell INT2 expansion host semantics](experiments/cuda-int2-expand-host/manifest.json) — runnable

Sigil expands packed INT2 codes to binary16 bits for 2060 values.

**Expected:** 2060 binary16 values match an independent Python oracle.

**Limits:** Host semantics only; no CUDA compilation, GPU execution or performance evidence. Private source is not distributed.

### [Batched exclusive scan host phase model](experiments/cuda-prefix-scan-host/manifest.json) — runnable

Native Sigil scans 85 cases, original unchanged upstream NVIDIA host C++ oracle and Python streaming prefix reference agree.

**Expected:** 85/85 digests; native direct checks 2,979,840 output cells.

**Limits:** CPU only, not CUDA or GPU concurrency. Historical original compiled scan MOM did not complete, separate issue.

### [Tiled matrix multiplication host phase model](experiments/cuda-tiled-matmul-host/manifest.json) — runnable

CPU-native tiled multiplication matches separate scalar C FP32 and Python integer dyadic oracle across 48 cases.

**Expected:** 48/48 cases; 56,508 outputs and 113,016 value/write-count checks.

**Limits:** No CUDA device, concurrent barrier semantics, performance or general FP rounding proof.

### [Tiled transpose host phase model](experiments/cuda-tiled-transpose-host/manifest.json) — runnable

Native Sigil reproduces padded/unpadded and diagonal transpose schedules, 36 cases, independent Python row/column reference.

**Expected:** 36 digests match; 437,040 internal payload/write-count checks.

**Limits:** CPU-only ordered phases. Shared-bank mapping is analytical; digest comparisons not collision proof; no GPU timing.

### [ONNX Runtime CUDA float32 classification on host](experiments/onnx-isfinite-host/manifest.json) — runnable

Mantle scalar IEEE float32 classification matches Python on 48 cases.

**Expected:** 48 scalar classifications match the independent Python IEEE oracle.

**Limits:** Scalar predicates only; CUDA launch, reduction, half/bfloat16 and GPU performance are untested.

## diagnostics

### [Historical checker false successes](experiments/checker-cache-20261228/manifest.json) — runnable

At pinned older revision, warm checker accepts three invalid changed bodies; unresolved-symbol case also passes forced checker while native seed rejects.

**Expected:** Four cases initial=warm=0; forced 1,1,1,0 and compiler 50,82,67,91.

**Limits:** Historical failure reproduction, not a current defect assertion. Expected incorrect acceptance must be reproduced exactly.

### [Fixed Anvil checker rejects historical false successes and preserves warm skip](experiments/opencode-anvil-check-current-vs-historical/manifest.json) — runnable

At public commit 5c742432, tools/anvil_check.py rejects all four historical 7e54bae false-success edits (parse, borrow, type, unresolved symbol) after a warm cache, ignores poisoned schema-v2 cache entries, rejects invalid edits by full compiler agreement, and preserves the unchanged-source warm fast-path skip.

**Expected:** 5/5 observations (4 historical invalid-edit cases rejected by warm/poisoned-cache fixed checker and full compiler agreement; 1 unchanged-source warm fast-path skip).

**Limits:** Synthetic temporary checkouts/caches only; contrasts against Cairn's historical checker-cache-20261228 evidence without rerunning the older checker and without claiming general checker soundness beyond these four cases and the warm-skip regression.

### [Release build-wrapper content-addressed cache and fail-closed guard parity](experiments/tooling-build-cache-parity/manifest.json) — runnable

At 5c742432, tools/ubeloer_build.py --cache-dir produces bit-identical verified ELF64 release artifacts across uncached, cold-miss, and warm-hit builds (without spawning the compiler on warm hits), invalidates on source edits, quarantines corrupt cache entries, and enforces Linux x86-64, MAX_SOURCE_BYTES, and executable-compiler preflight guards fail-closed even on a valid pre-populated cache.

**Expected:** 9/9 observations (5 positive cache parity/invalidation/recovery checks and 4 expected fail-closed cache-hit preflight guard rejections).

**Limits:** Measures in-process build-wrapper reuse only; does not claim compiled-program runtime acceleration or protect against an untrusted/hostile cache directory.

## mom

### [Scalar ELF and PE native materialization](experiments/mom-elf-pe-native-dropin/manifest.json) — runnable

Independent C, Python integer oracle, MOM interpreter and native lifted ELF agree for pure scalar function; Linux and Microsoft x64 ABI source fixtures.

**Expected:** 32/32 exact; 16 per source format.

**Limits:** Synthetic GCC-generated ELF64 relocatable and PE32+ packaged fixture, not arbitrary Windows EXEs or system ABI compatibility.

### [Native inference and lift coverage boundary](experiments/mom-native-lift-overlap/manifest.json) — runnable

Native compiler emits and runs scalar/FP/inference sample; integer qdot lifter materializes both compiler and GCC input; exact historical FP/SIMD/whole-ELF/syscall boundaries recorded.

**Expected:** 13 historical input panels incl two qdot native RAX42; remaining failures match recorded lift/materialization boundary.

**Limits:** Selected pure integer functions are executed after lift; other lifts/materialization failures expected, no original syscall execution, no cross-OS application or GEODE claim.

### [MOM original C++ scan memory parity](experiments/mom-original-scan-memory-parity/manifest.json) — runnable

83a9dcb lifts original CUDA Samples C++ host scan at O0/O1/O2 and matches C++ output, preserves source bytes and guards, plus memory CMP32 targeted correctness.

**Expected:** 36/36 CMP32 plus 45/45 scan at each of O0/O1/O2.

**Limits:** MOM interpreter memory model and small host buffers, not native materialization test, full application, or CUDA/GPU execution. Earlier 66accfa stalls/mismatches separately historical.

### [Windows PE32+ structural lifting, 3-North-Star drop-in CLI, and fail-closed boundaries](experiments/mom-pe32plus-and-dropin-cli/manifest.json) — runnable

At 5c742432, PE32+ ordinal-only exports, .pdata inter-function E9 tail calls, F3 POPCNT/REP RIP-relative .rdata, multi-block DIR64 relocations into NOBITS .bss, and tools/mantle_dropin.py across 3-North-Star ELF64 and PE32+ kernels match independent Python oracles on both MicroopInterpreter and materialized native Linux ELF64, while 9 malformed/unsupported boundaries fail closed with concrete diagnostics and JSON exit codes.

**Expected:** 26/26 observations (17 positive ELF64/PE32+ interpreter+native parity checks and 9 expected fail-closed boundary rejections).

**Limits:** Synthetic PE32+ images and GCC ms_abi/SysV kernels, not arbitrary Windows desktop EXEs, external Win32 DLL/CRT runtime resolution, or syscall emulation. Negative checks reproduce expected fail-closed rejections and are not positive feature passes.

### [Prefix scan machine-code differential](experiments/mom-prefix-scan-binary-differential/manifest.json) — runnable

Nine sampled native MOM output values match reference; measure static function body sizes and instruction counts for GCC, direct compiler, and MOM. Typed array and safe bounds semantics reproduced.

**Expected:** 9 sampled lifted native values and 2 explicit typed/bounds outcomes.

**Limits:** Static body code sizes are not whole-program costs or dynamic timing. C UB not executed; native OOB guard expected. Code bytes vary by GCC version.

### [Native/lifted bounded prefix scan](experiments/mom-prefix-scan-bridge/manifest.json) — runnable

Independent native Mantle, original GCC and MOM-materialized Linux ELF all compute the same bounded modular prefix sums.

**Expected:** Mantle exit 42 (192 checks), 576/576 original C and 576/576 native MOM materialized cases.

**Limits:** Host-only, pure functions; not CUDA execution, general application lift, performance, or OS parity.

### [MOM integer width, division, and geometry parity](experiments/mom-width-and-division/manifest.json) — runnable

At 66accfa previously accepted width and wide division errors eliminated; native GCC/assembly reference and MOM interpreter agree across 441 observed cases.

**Expected:** 21/21 width, 154/154 conventional plus wide division, 266/266 geometry at O0/O1.

**Limits:** Interpreter parity, not native materializer; older O1/O2 alignment NOP and Os INC fail closed. No full instruction set or whole-program claim.

### [ELF64 MOM ISA and E9 tail-call parity with fail-closed boundaries](experiments/opencode-elf64-isa-tailcall-parity/manifest.json) — runnable

At public commit 5c742432, authored ELF64 assembly and GCC fixtures show MOM interpreter and native-materialized ELF64 parity for inter-function E9 tail calls, forced-E9 constant-stack self-tail loops, ROL/ROR, BT/BTS/BTR/BTC, POPCNT, MUL/IMUL_WIDE, and FS/GS roundtrips, MOM interpreter semantics for REP MOVSB/STOSB memory operations, and fail-closed rejection of unsupported high-byte shifts, segment-overridden strings, and indirect control transfers.

**Expected:** 29/29 observations (25 positive ELF64 ISA/tail-call parity checks and 4 expected fail-closed boundary rejections).

**Limits:** Synthetic ELF64 relocatable/GCC fixtures only; memory-string REP and fail-closed checks use the MOM interpreter, not every ISA form, arbitrary binaries, Windows ABI, full security audit, or native performance proof.

## native-codegen

### [C-to-native language and layout reconnaissance](experiments/native-c-surface-recon/manifest.json) — runnable

31 tested historical C-replacement surface probes record native behavior and expected differences, including native vs C layout, file operations, iterator, pointer and call semantics.

**Expected:** 31 native expected status/stdout/stderr rows; separate C layout reference 4 8 12 4.

**Limits:** Native layout not C-compatible by default; specific union and repr(C)/extern/asm gaps remain at historical pin. Some raw operations defined only by native contract. Not whole C transpiler or production memory safety.

### [Native integer output comparison: Mantle, GCC and Rust](experiments/native-integer-output-comparison/manifest.json) — runnable

Same bounded 128×10 integer outputs match across direct Mantle ELF object linked to harness, C/C++ and Rust optimization levels. Record symbol byte sizes.

**Expected:** 13 compiler configurations × 128 rows × 10 named values; identical timing-workload checksums. Record symbol bytes, no speed superiority assertion.

**Limits:** Synthetic integer kernels only, not whole-language ranking; runtime harness is C for reference; timing from historical report not generalized. Rust checks division traps per its contract.

### [Native Mantle vs GCC and Clang optimized integer and memory kernels](experiments/native-o3-compiler-comparison/manifest.json) — runnable

Equivalent native Mantle and C source for ten integer and three memory kernels produces exact matching results across seven build configurations per panel. Records per-function symbol bytes and optional same-host randomized timing, including GCC and Clang -O3 generic and CPU-native targets.

**Expected:** 14 independently verified panel/configuration combinations (7 integer x 1280 oracle value coordinates; 7 memory x 15011319 checked coordinates and guards), matching per-panel workload checksums. Timings and code sizes are observations, not pass criteria.

**Limits:** Host CPU and shared SysV C-call harness, no LTO or whole-program runtime comparison. Timing is optional and never gates correctness. No general speed advantage or MOM-lift throughput claim. Current measured medians are slower than both generic -O3 compilers in all eleven timed groups.

### [Native raw pointer, byte width and memory boundaries](experiments/native-pointer-memory-boundaries/manifest.json) — runnable

At b814, prior byte-width/guard-page/struct-stride/memcmp diagnostics resolve and targeted memory operations match original outcomes.

**Expected:** 24 compile/run rows match status and stdout, 1 unresolved bare memcpy 91. Original narrative improperly counted 24 total; archived CSV has 25.

**Limits:** Native layout not C ABI; raw pointer use explicit. Guard pages in the experiment process only, no external memory. One bare memcpy unresolved as expected; not general safety proof.

## native-northstars

### [Native chain and tiny inference executable smoke](experiments/native-chain-and-inference-smoke/manifest.json) — runnable

Native chain node synchronizes a synthetic loopback checkpoint; native Llama2 CLI generates output from small deterministic binary model and tokenizer.

**Expected:** Server/client exit 0, height=2 balances 75/15/10 checkpoint match; tiny inference exits 0 and starts hi.

**Limits:** Synthetic two-block local network, untrained tiny model; no Internet chain, security, production inference, real model speed, or bare-metal OS.

### [Native ledger, inference and north-star oracles](experiments/native-module-capability-oracles/manifest.json) — runnable

Pinned public scripts generate independent Python/hash/math oracles and compile/execute native module fixtures incl cryptographic and inference components; legacy SHA3 regressions included.

**Expected:** 57 native + 6 legacy SHA3, 56 north-star, 16 extension cases pass.

**Limits:** Public repository oracle suites separately labeled; not independent newly authored lab tests, production security, trained real-model throughput or bare-metal OS execution.

### [OS/crypto primitive encoding and userspace semantics](experiments/os-crypto-primitive-oracles/manifest.json) — runnable

Pinned public tests independently replay privileged instruction encodings, volatile MMIO surrogate, atomic width and operations, zeroize, constant-time helper, carry arithmetic, ChaCha20 block/XOR/stateful RNG.

**Expected:** 12 unittest methods pass without skips.

**Limits:** Privileged opcodes inspected never executed. MMIO is normal mapped-memory surrogate, not real device; no OS boot, SMP kernel, full side-channel security or production crypto certificate.

## native-ports

### [fzf V1 native matching and bounded filter ordering](experiments/fzf-v1-native-differential/manifest.json) — runnable

Native V1 matching engine matches original actual Go fzf oracle on 2,208 cases and native scores sorted by reference order on 96 actual CLI filter panels.

**Expected:** 2,208/2,208 raw cases and 96/96 CLI ordering; Unicode table 49,792 bytes and pinned hash.

**Limits:** V1 not default V2, bounded simple queries, no interactive terminal/streaming/full extended search. Native ranking uses Python sort; generated Unicode table is data not runtime code.

### [INI parser native port differential](experiments/inih-native-differential/manifest.json) — runnable

Native INI parser matches original pinned inih C callback trace in 8 modes × 475 cases.

**Expected:** 3,800/3,800 independent mode/case executions; no mismatched traces.

**Limits:** Fixed callback adapter and bounded file input; no general arbitrary callback ABI, custom allocators, binary NUL input or complete library claim.

### [Sigil inih comment scanner](experiments/inih-scanner-sigil/manifest.json) — runnable

The Sigil scanner matches the pinned inih C function over bounded byte inputs and modes.

**Expected:** 557,056 byte-input/mode comparisons match and two corruption controls fail.

**Limits:** C locale, default semicolon inline prefix, NUL-terminated byte inputs; excludes full parser and performance.

### [iPXE base64 encoding in Sigil](experiments/ipxe-base64-sigil/manifest.json) — runnable

Fixed-width Sigil base64 encoding agrees with the pinned iPXE C function.

**Expected:** 69,888 ordered output cases match the pinned C oracle.

**Limits:** All one- and two-byte inputs and 4096 deterministic three-byte samples. No decoding, streaming, or performance claim.

### [JSMN JSON tokenizer native port differential](experiments/jsmn-native-differential/manifest.json) — runnable

Native tokenizer matches original MIT JSMN C token state and output under four parsing modes, including incomplete and malformed input.

**Expected:** 2,184/2,184 differential sequences across four modes; native execution exit 0.

**Limits:** Finite 546 sequences per mode; tokenizer is not complete standards validator, no general C ABI or arbitrary fabricated parser state safety.

### [JSMN string scanner in Sigil](experiments/jsmn-string-sigil/manifest.json) — runnable

The Sigil string scanner matches the pinned JSMN C helper on bounded byte inputs.

**Expected:** 18,432 trace rows match and two corrupted traces are rejected.

**Limits:** Fixed parser initial state, bounded string cases and three token modes. No full JSON parser or performance claim.

### [LuaJIT byte character classification](experiments/luajit-char-differential/manifest.json) — runnable

Sigil character classification and case conversion match the pinned LuaJIT C implementation.

**Expected:** 257 inputs, 771 values and two rejected corruptions.

**Limits:** EOF and byte classification only. Lexer integration and performance are untested.

### [ONNX Runtime binary16 classification](experiments/onnx-fp16-classify/manifest.json) — runnable

Sigil classification, absolute value and negation match the upstream Float16Impl for every binary16 bit pattern.

**Expected:** 65536 patterns with three matching output fields each.

**Limits:** Host bit operations only. Float conversion, comparisons, BFloat16 and device execution are outside this port.

### [Native OpenCode-style JSON responses](experiments/opencode-native-json-responses/manifest.json) — runnable

135 synthetic projected response JSON objects tokenize against original C JSMN and native eight-field extraction matches independent Python JSON.

**Expected:** 135/135 token sequences 6315 token tuples and 39483 bytes; 135/135 response projections 1080 fields.

**Limits:** Only synthetic IDs and five fixed schema strings; no real conversations, providers, tool calls or full schema validation. Derived fields/aggregates not all per-call details.

### [OpenCode-derived offline native fixtures](experiments/opencode-recorded-native-fixtures/manifest.json) — runnable

122 native executable groups reproduce frozen reference outcomes for 3,632 finite OpenCode-derived session/turn, text, wildcard, replay and reach-state cases.

**Expected:** All 122 groups compile/run exit 0, 3632 embedded fixture cases, no emitted failures.

**Limits:** Frozen synthetic previously captured reference, not independently regenerating full upstream JS oracle in this module. No actual provider traffic or tool execution, no full native OpenCode, async scheduling or escaping closure support.

### [Ripgrep-derived single-file search](experiments/ripgrep-native-line-search/manifest.json) — runnable

Native fixed search matches ripgrep finite corpus; original native regex arm historically matches only 194/348 and the mismatches are retained.

**Expected:** 261/261 literal and 194/348 regex, 154 historical mismatches, oracle ripgrep 15.2.0 rev e89fff89ac.

**Limits:** Single explicitly named file, no recursive traversal or full Rust app, regex mismatch expected at historical pin; does not claim parity in error outputs or large file handling.

### [Rust slice binary search in Sigil](experiments/rust-binary-search-sigil/manifest.json) — runnable

Sigil binary search agrees with Rust slice::binary_search on sorted unique i64 values.

**Expected:** 25 Rust and Sigil output cases match.

**Limits:** Duplicate-value insertion-point behavior is out of scope.

### [Rust integer clamp in Sigil](experiments/rust-clamp-sigil/manifest.json) — runnable

The Sigil signed 64-bit clamp agrees with native Rust i64::clamp for bounded and edge inputs.

**Expected:** 5454 ordered Rust and Sigil output cases match.

**Limits:** Tests valid ordered bounds only. Does not reproduce Rust panics for inverted bounds or floating-point behavior.

### [STAM/TIDE temporal semantics and local ranking](experiments/stamtide-temporal-and-ranking/manifest.json) — runnable

Native temporal interval fixtures match old/new reference contracts, distinguish exclusivity mismatch; local supersession and retrieval plus 384D synthetic numerical ranking and frontmatter are reproducible.

**Expected:** 256 old and 256 current temporal assertions; intentional 8/256 disagreement applying new oracle to old contract; 80/80 ranks and score tolerance; 16 frontmatter cases and two retrieval/supersession fixtures.

**Limits:** Frozen original temporal/frontmatter expected values; independent numeric oracle recomputed from synthetic vectors. No full memory service, embeddings, live data, file persistence or general model ranking.

### [TinyExpr unsigned GCD in Sigil](experiments/tinyexpr-gcd-sigil/manifest.json) — runnable

Sigil GCD matches the pinned TinyExpr C function for byte pairs and selected full-width boundaries.

**Expected:** 65,732 cases match and two corruptions are rejected.

**Limits:** Unsigned 64-bit GCD only, without exhaustive full-width coverage or parser integration.

### [TinyExpr numeric-expression port differential](experiments/tinyexpr-native-differential/manifest.json) — runnable

Native TinyExpr translation and software-exp workaround both match pinned original C expressions on 826 cases each at b814, with numeric tolerance.

**Expected:** 826/826 unique expression observations in each of 2 source variants; no assertion of independent additional examples.

**Limits:** Finite expression observations; abs tolerance 1e-14 and rel 1e-12; NaN class not bit-exact, subnormals weakly tested, no full arbitrary bindings/error offsets/full C API/libm parity. Prior old seed had 7 failures.

### [UTF-8 read-only port and historical string surface](experiments/utf8-readonly-and-string-surface/manifest.json) — runnable

Native byte-vector UTF8 port exactly matches original C utf8.h output for 14 read-only APIs on 410 paired texts; 49 direct language probes record boundaries.

**Expected:** 18,326 rows exact; historical 13/49 direct probes pass. 36 historical limitations retained.

**Limits:** Not full mutable UTF8 library or built-in Unicode semantics. 36 of 49 historical built-in probes mismatched; this historical failure is expected, not an assertion against later compilers.

## verification-appendix

### [Reference provenance and escape rejection](experiments/borrow-escape-appendix/manifest.json) — runnable

Published MIR reference escape/projection tests replay five methods: rejection of local-reference escape, correct borrowed controls.

**Expected:** Five unittest methods, no failures/skips.

**Limits:** Specific static cases, not a general memory safety proof. Compiler verification appendix, not independent new capability count.

### [Pinned release consistency appendix](experiments/release-verification-appendix/manifest.json) — runnable

Replay existing corpus, explicit rejects and MOM closed-loop benchmark at historical pinned commit as a consistency reference only.

**Expected:** 1,627 corpus zero diffs, 182 rejects zero failures, 950 closed-loop cases on 25 programs.

**Limits:** This is the compiler verification corpus, not new capability proof; self-consistency, no full self-bootstrap or formal proof, no runtime performance claim.

