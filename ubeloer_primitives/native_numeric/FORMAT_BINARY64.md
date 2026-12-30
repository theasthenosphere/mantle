# Bounded binary64 formatting

`format_binary64_decimal` composes the native special-value handling,
exact decimal interval construction, shortest interval selection and positional
layout helpers. The caller supplies a 1,410-byte output buffer. The returned
length excludes the NUL and bytes following it remain unchanged. Signed zero,
infinities and NaNs follow the pinned C formatter's spelling.

`binary64_decimal_interval` accepts finite nonzero bit patterns. Its three
1,100-digit buffers hold the exact center and rounding bounds in
least-significant-first decimal order. The metadata contains their lengths,
the decimal scale and the inclusive-bound flag. Nonfinite values and zeros
return zero without modifying the outputs.

The construction follows
`ubeloer_primitives/self_compiler/emit/runtime/fmt_f64_shortest.c` with
SHA-256 `d33b588fb7b1c437f77ccc38ff4c94bd57c6943a45d2c8078f93005a0c2ec9e1`.
The test checks this hash, compares intervals to Python rational values of
adjacent IEEE encodings, and compares the complete output buffer and length
to the compiled C formatter. It includes deterministic random bit patterns,
subnormals, exponent boundaries, signed zeros and nonfinite values.

Interval construction scales decimal integers in chunks of up to ten powers
of 2 or 5. The largest per-digit intermediate is (10 × 5^{10} - 1), which
fits in a u32. Low-exponent values are bounded by
(2^{54} × 5^{1075} × 10), at most 769 decimal digits. High-exponent values
are bounded by (2^{1024} × 100), at most 311 digits. Both fit the 1,100-digit
buffers, and intermediate magnitudes grow monotonically.

Run `python3 tools/test_native_format_binary_interval.py --compiler PATH`
with the native compiler seed and a C compiler available. This is a bounded
native helper test. The compiler's runtime formatter, string allocation ABI,
performance and exhaustive binary64 coverage remain unverified by this test.

For a local interval-only timing comparison, run
`python3 tools/bench_native_format_interval.py --compiler PATH --baseline REV`.
The benchmark alternates five runs of each version using the same compiler and
inputs. It checks a small checksum and includes process startup in the timings.
The C and Fraction oracle tests provide the correctness checks.

The shortest-interval selector scans up to 24 leading shifts before searching
the remaining decimal grids by bisection. Feasibility is monotone because
every multiple of 10^(t+1) is also a multiple of 10^t. The scan handles the
usual binary64 case and bisection bounds the work on unusually narrow
intervals. Run `python3 tools/test_native_format_search.py --compiler PATH`
for independent Python integer checks, including narrow intervals and exact
endpoints. Compare with a revision using
`python3 tools/bench_native_format_search.py --compiler PATH --baseline REV`.
Pass `--workload binary64` for the representative binary64 panel. These
timings include process startup, and the binary64 panel includes interval
construction once per input.
