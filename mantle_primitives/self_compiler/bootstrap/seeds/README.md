# Bootstrap seed

`rc2.seed` is the Linux x86-64 native compiler seed. Verify its checksum from
this directory with `sha256sum -c SHA256SUMS`. The checksum detects changes to
the bundled file; it does not establish the identity of its builder.

The seed accepts a source path and an output path. Run it only on trusted source.
See the repository README for verification commands. Promotion cadence and
fixpoint requirements are documented in `docs/SEED_PROMOTION.md`.

## Checked comparison candidate

The current seed was built from the native source bundle using the previous
seed at source revision `3b9dc18209ed0928101235c4077efa67564475f0`.
The old seed SHA-256 was
`8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299`.
The source bundle SHA-256 was
`bc6d54b0148acdca5ddbd4c467fc233077f1f50a929d106c5679b55506fa8471`.
The source bundle was generated with `tools/bundle_sources.py` in this
self-compiler directory. The stage2, stage3 and self-compiled outputs were
byte-identical. The promoted SHA-256 is recorded in `SHA256SUMS`.
See `docs/SEED_PROMOTION.md` for the promotion procedure.

## Checked executable linking

The previous seed at `270073033e80a24881305eccb44c789834494da9` had SHA-256
`492b41c8d10b50ef5c824265c0d640d72dcea5110cf4ff6f2c76e159f54528d1`.
The updated native source bundle has SHA-256
`1ac3b90d3ced8f849d343169414bbcdb0a5f3ad7a84ad61a12251d1ff25cc0a2`.
The previous seed built stage 1, which built stage 2. Stage 2 and stage 3
were byte-identical. The promoted seed validates executable linking during
`--check` without creating an output file.
