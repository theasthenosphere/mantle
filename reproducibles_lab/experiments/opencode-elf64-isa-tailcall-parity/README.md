# ELF64 MOM ISA and E9 tail-call parity

Pinned public Mantle commit: `5c7424329d2e3c60374e6fff9793ccb832e0e693`.
Seed SHA-256: `8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299`.

## Claim

At `5c742432`, authored ELF64 assembly and GCC fixtures show:

- MOM interpreter and native-materialized ELF64 execution agree with independent Python/formula oracles for inter-function `E9` tail calls, forced-`E9` constant-stack self-tail loops, ROL/ROR, BT/BTS/BTR/BTC, POPCNT, MUL/IMUL_WIDE, and FS/GS roundtrips.
- MOM interpreter semantics cover the REP MOVSB/STOSB memory fixtures with sentinel preservation; native materialized parity is not measured for those memory-buffer cases.
- Unsupported high-byte shifts, segment-overridden strings, and indirect control transfers fail closed.

## Observations (29/29 expected)

- **Tail calls (4)** `tail_call_x0/x1/x7/x42`: GCC `-O2` fixture (target function large enough to force a real `E9` displacement) lowers `tail_entry` to `CALL_DIRECT+RET`; interpreter and native-materialized ELF match Python formula.
- **Self-tail loop (3)** `self_tail_loop_0/5/1000`: assembly function with forced `E9` back to its own entry lowers to `BR` label 0 (no `CALL_DIRECT`); interpreter and native ELF return 0 with n=0/5/1000 iterations.
- **Rotates (4)** `rol64_imm`, `ror64_imm`, `rol32_cl`, `ror8_imm`: interpreter + native materialized parity for each listed vector.
- **Bit ops (4)** `bt64`, `bts64`, `btr64`, `btc64`: bit extraction/modification 64-bit register forms; interpreter + native materialized parity.
- **POPCNT (2)** `popcnt64`, `popcnt32`: GCC `-O2 -mpopcnt` fixture lifts to `POPCNT_R`; interpreter + native materialized parity across 0/all-ones/mixed patterns.
- **Wide multiply (4)** `mul64_lo`, `mul64_hi`, `imul64_lo`, `imul64_hi`: unsigned/signed 128-bit product low/high limbs; interpreter + native materialized parity.
- **REP strings (2)** `rep_copy`, `rep_fill`: MOM interpreter stack-buffer semantics for `REP MOVSB`/`REP STOSB` with sentinel preservation (interpreter only; native materializer memory-buffer setup is outside this module).
- **FS/GS (2)** `fs_roundtrip`, `gs_roundtrip`: interpreter + native materialized segment override roundtrips.
- **Expected fail-closed rejections (4)** `reject_no_rex_high_byte_shift`, `reject_segment_overridden_string`, `reject_indirect_register_call`, `reject_indirect_memory_jmp`: each must raise `ElfLiftError`. These are reproducible negative boundaries, not positive capabilities.

## Limits

- Synthetic authored fixtures on Linux x86-64 only; not a full ISA conformance suite, arbitrary-binary/application lift, Windows ABI test, security audit, or performance claim.
- REP string memory tests use the MOM interpreter; native materialized execution is asserted for tail calls, self-loop, rotates, bitops, POPCNT, wide multiply, and FS/GS only.
- Uses GCC only to assemble/compile fixtures into the lab scratch work directory; no writes to the pinned checkout.
