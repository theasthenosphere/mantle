# Windows PE32+ structural lifting, 3-North-Star drop-in CLI, and fail-closed boundaries

## Claim

At pinned commit `5c7424329d2e3c60374e6fff9793ccb832e0e693`, Mantle's PE32+/Win64 lifter (`pe_lifter.py`), MOM native ELF64 materializer (`native_dropin.py` / `native_materialize.py`), and drop-in CLI (`tools/mantle_dropin.py`) reproduce:

- **11 PE32+ structural parity checks** (independent Python oracle == `MicroopInterpreter` == materialized native Linux ELF64 execution):
  1. Pure ordinal-only exports (`num_names == 0`, unused zero-RVA slot at ordinal 2, `ordinal_1` and `ordinal_3`) — 2 checks.
  2. `.pdata` `RUNTIME_FUNCTION` bounds + inter-function `E9` tail call (`entry_tail` -> `helper` across `0xCC` padding) — 2 checks.
  3. `F3 0F B8` `POPCNT` direct RIP-relative `.rdata` memory operand (64-bit & 32-bit) and `REP STOSB` with trailing `.rdata` RIP-relative load — 3 checks.
  4. Multi-block `.reloc` (`IMAGE_REL_BASED_ABSOLUTE` padding across 4 KiB pages) with `DIR64` pointers targeting NOBITS `.bss` and `.rdata` — 2 checks.
  5. Real `gcc -O2 -mpopcnt` `__attribute__((ms_abi))` Win64 code combining `POPCNT` and RIP-relative `.rdata` table lookup wrapped in PE32+ — 2 checks.
- **6 3-North-Star drop-in CLI parity checks** (`tools/mantle_dropin.py` `inspect --json`, `materialize --json`, `run --verify-mom --json` on both GCC `-O2` Linux ELF64 and Windows PE32+):
  - OS atomic page allocator (`os_alloc_page`) — ELF64 + PE32+ (2 checks).
  - Blockchain SHA-256 round (`sha256_round`) — ELF64 + PE32+ (2 checks).
  - Inference quantized dot-product + ReLU (`qdot_relu_packed`) — ELF64 + PE32+ (2 checks).
- **9 expected fail-closed boundary rejections** (recorded separately as negative bounds):
  - PE32+ external DLL imports (`KERNEL32.dll!ExitProcess` IAT diagnostic), forwarded ordinal export, overlapping section virtual ranges, unterminated export name bleeding past `.edata` `raw_size`, duplicate/overlapping 8-byte `DIR64` slots, `DIR64` targeting `.text`.
  - `tools/mantle_dropin.py --json` structured error payloads with distinct exit codes: `1` (`MaterializeError` on `SYSCALL`), `2` (`ProcessError` on runtime SIGFPE divide-by-zero), and `124` (`TimeoutError` on `eb fe` infinite loop).

## Limits

- Uses synthetic PE32+ containers and GCC `ms_abi`/SysV integer kernels; does not claim arbitrary Windows application compatibility, Win32 DLL/CRT runtime emulation, TLS callbacks, syscall translation, or floating-point/SIMD native materialization.
- Expected rejections are reproducible negative boundaries, not positive feature passes.
