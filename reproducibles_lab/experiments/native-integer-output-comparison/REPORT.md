# Mantle native output vs GCC and Rust — 2026-12-28 00:31 CT
Pinned Anvil public main 6ffa56804c40e3f1c69e6f7b5101f5cfb9cb6464, rc2.seed SHA 7c73e7f2dea527357eaa46bc3b77add183e76ff1898faa6d0150c8f12b0ce3ec. GCC/G++ 14.2.0, rustc 1.85.0 LLVM (pinned official release tar checksums), generic x86-64. Same ten exported integer kernels, SysV C-call harness, no LTO. Mantle default; C/C++ -O0/-O2/-O3/-Os; Rust opt-level 0/2/3/s, overflow-checks off, panic abort, explicitly wrapping unsigned recurrence. Inputs avoid signed overflow and undefined division. Rust preserves language division checks. 128 independently calculated oracle vectors x 10 functions, plus identical timing checksums; all tested configurations pass. Sizes sum 10 named function symbol sizes, excluding padding, ELF metadata, runtime/panic library. Timing test 7 random-order runs pinned logical CPU8; common harness built GCC -O2. Shared cloud VM, concurrent light recovery I/O may cause variation; no whole-language ranking.

|Compiler|Function bytes|Arithmetic loop ms|Polynomial sum ms|Branch ms|Dependent recurrence ms|Division ms|
|---|---:|---:|---:|---:|---:|---:|
|mantle_link|1251|88.93|99.08|241.27|229.20|97.91|
|c_O2|405|22.53|40.90|113.23|228.23|74.02|
|c_Os|264|44.34|76.96|125.71|228.50|72.16|
|rust_O2|690|3.29|3.05|122.59|224.42|78.73|
|rust_Os|446|3.26|3.06|100.57|222.98|72.98|

C/C++ O2 total function bytes match (405). GCC O0 604; GCC Os 264. Rust O2 uses closed-form arithmetic for both loop sums (confirmed disassembly, no loop). Mantle dependent recurrence already approximately matches compiler baselines despite its larger emitted body. Most obvious backend gaps: branch simplification and CFG/value merging, eliminate unnecessary frame stores and moves/register spills, algebraic induction-variable and reduction recognition. Do not attempt unsafe signed-overflow rewrites; preserve modulo/overflow/observable side-effects semantics and use differential edge-case tests. No Blood or Rattle result here.
