# Mantle bridge: independent bounded host prefix scan
Pinned public Mantle main: 11091c357bd4d8c6252a66b8469199e54676438a.
Public source tar SHA256 e0d7cc28bc3cd659a8c780a44e2182724ad7701b0047119ce4130d2a280a730b.
Native compiler seed SHA256 8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299.
Original prior full CUDA prefix-scan archive not found in Drive search; this test
recreates a bounded host-only scan semantic slice. The source is original authored
test code, not the original NVIDIA CUDA sample or prior 85-case conversion.
Both C and Mantle source implement the same inclusive prefix scan with modular
arithmetic. No external C runtime called by the Mantle ELF.

Reproduce: taskset -c <available-core> bash rerun.sh /path/to/pinned/Mantle
Script generates deterministic fixtures, builds native Anvil ELF, builds C objects
at -O0/-O1/-O2, validates actual original C return values from shared builds against
independent Python itertools.accumulate oracle, lifts original compiled relocatable
objects with lift_dropin_binary, materializes each fixture as standalone Linux
x86-64 ELF, executes it directly and compares full RAX value + successful exit.
No interpreter oracle, pass-through, native GPU, full application, or performance claim.
Scan4 returns all four 16-bit modular prefixes packed losslessly into u64. Scan4_scalar
implements the same algorithm flattened; scan32 returns the selected 32-bit modular
prefix, checks all four positions for each input. Edges include max unsigned,
wraparound, all zeros, high bits, and seeded random values. Index range 0..3 only.

Native Mantle exit42: 192 exact assertions (64 packed checks and 128 scalar prefixes)
= 384 individual prefix outputs. Original C 576/576 native fixture executions.
MOM→native O0/O1/O2, all 3 functions: 576/576 exact native return values, including
192 packed four-output checks and 384 separate full u32-prefix outputs (1152 outputs).
All lifts/materializations accepted, all actual native processes exited zero.
The 32-bit variant does not prove every memory-width or prior full-scan regression;
it provides direct positive coverage of 32-bit modular sums and indexed array loads.
