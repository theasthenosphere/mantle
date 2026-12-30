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

Run `python3 tools/test_native_format_binary_interval.py --compiler PATH`
with the native compiler seed and a C compiler available. This is a bounded
native helper test. The compiler's runtime formatter, string allocation ABI,
performance and exhaustive binary64 coverage remain unverified by this test.
