# DinnerBell Q4_K block coefficients

This standalone Sigil conversion decodes the six-bit scale/minimum pairs
and four-bit quants used by DinnerBell's `dequant_q4_k_block`. It returns
the integer pair `(scale * quant, minimum)` for each of the 256 lanes.
The caller retains the two binary16 block scales and computes
`d * product - dmin * minimum`.

## Provenance

The checked local source is
`DinnerBell-BBQ-Dev/src/engine/moe_expert_loader.c`,
SHA-256 `0de42a3a78ceb3466b4860252efbd124530bb7e7210f0065bd94d2cf8b6a104b`.
Its header attributes Q4_K decoding to llama.cpp's ggml-quants.c. The
local DinnerBell directory has no Git revision available, so the file
hash identifies the snapshot. No upstream source is bundled.

The compiler seed is
`ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed`,
SHA-256 `8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299`.

## Replay

From the Mantle repository root on little-endian Linux x86-64, with Python
3 and a C compiler named `cc`:

```sh
python3 reproducibles_lab/lab.py run dinnerbell-q4k-host --mantle /path/to/clean/pinned/mantle \
  --input dinnerbell_source=/path/to/DinnerBell-BBQ-Dev/src/engine/moe_expert_loader.c \
  --receipt /path/to/scratch/q4k-receipt.json
```

The lab pins the Mantle checkout and seed. The checker verifies both hashes, extracts the upstream half conversion,
scale unpacker and Q4_K dequantizer into a temporary C library, compiles
Sigil with the seed, and compares every scale pair and lane coefficient.
It also reconstructs each lane with the supplied finite half scales and
checks the binary32 result against the C dequantizer. The 259 blocks include
zero, all-one, sequential and deterministic byte patterns. Invalid block
lengths and lane boundaries are checked separately.

## Limits

This is a host coefficient decoder. Call `q4k_valid` before
`q4k_coefficients`, and call `q4k_scale_min` only with a valid block and
group below eight. The port leaves half conversion and floating-point
arithmetic to its caller. The comparison covers finite half scales,
including signed zero and subnormals. NaNs, infinities, GPU execution,
other quantization formats, partial blocks, GGUF parsing and model
inference are outside the test. The C source uses native half-word loads,
so replay requires a little-endian host with suitable alignment.

## License

The supplied DinnerBell source is Copyright 2026 eta235 and distributed under
Polyform Noncommercial 1.0.0. Its terms are included in
[LICENSE-DINNERBELL.txt](LICENSE-DINNERBELL.txt). The source attributes its
Q4_K algorithm to llama.cpp's `ggml-quants.c`; no exact upstream revision was
established. The external C source is not bundled. Review the source terms
before commercial use or redistribution.
