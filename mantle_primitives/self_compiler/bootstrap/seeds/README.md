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
