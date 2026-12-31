# Mantle

**Mantle** is a self-hosting programming language that emits native x86-64 ELF
programs. Its syntax is called **Sigil**, and its compiler is **Anvil**.
This repository contains the Mantle language implementation and Anvil compiler.
The historical project and repository name is UBELoER.
The compiler supports an OS target. Operating systems and their SDKs are separate projects.
GEODE is maintained separately.

**Built for and by AI–human collaboration.** Mantle is developed through
collaboration between people and AI agents. The language and its tooling are
intended to support both human programmers and AI-assisted workflows. Humans
review contributions and remain responsible for project decisions. Before
including external material, we review its license and ask the original author
for permission to use their work in Mantle.

## Names and compatibility

Mantle is the language, Sigil is its syntax, and Anvil is its compiler.
New projects can use the `.sigil` source extension and the
`mantle_compile.py` and `mantle_build.py` commands. The `anvil_compile.py` and
`anvil_build.py` commands are also supported. Existing `.ub` sources,
the historical `ubeloer_primitives` module and directory paths, and `ubeloer_compile.py` and `ubeloer_build.py`
entry points remain supported for compatibility. The legacy directory is a
relative symlink. Windows checkouts need Git symlink support to use those
legacy paths. Native ABI markers, seed artifacts and historical receipts retain
their original bytes.

For programs built through Anvil's compiler driver, canonical intrinsic
spellings include `__mantle_syscall0/1/2/3/6` and
`__mantle_volatile_read/write8/16/32/64`. The driver lowers these direct calls
to the pinned seed's legacy spellings. Existing spellings still work. Direct
seed invocation accepts the legacy spellings only.

For projects with external modules, use the Mantle build manifest and list
every .sigil or .ub source in its inputs. The builder stages declared sources
under the bootstrap's .ub module names and lowers canonical intrinsics before
invoking the seed. Conflicting source names and undeclared modules fail closed.
A direct compiler invocation remains single-file for canonical aliases.
Direct compile caching rejects external modules because it cannot fingerprint
their dependencies.

## Experimental tester release

The Linux x86-64 preview bundle includes relocatable Anvil and Mantle build
launchers. Download the archive and `SHA256SUMS` from a published preview,
verify the checksum, extract it and run `python3 smoke_test.py` in the
extracted directory. See the [tester release guide](docs/TEST_RELEASE.md) for
installation commands, packaging and the manual release workflow.

## Bootstrap

Verify the Linux x86-64 RC2 seed from its directory.

```sh
cd mantle_primitives/self_compiler/bootstrap/seeds
sha256sum -c SHA256SUMS
```

The seed accepts a source path and an output path. Run it only on trusted source.

## Compile a trusted program

On Linux x86-64, use the checksum-pinned compiler wrapper from the repository
root. Set the output path to a writable location in your workspace.

```sh
python3 tools/mantle_compile.py path/to/program.sigil -o path/to/program
```

The wrapper checks the seed checksum, enforces the native source-size limit,
and validates the generated x86-64 ELF before publishing it. Existing output
is preserved unless `--force` is supplied. Use `--compiler` only for a
separately trusted compiler. This wrapper does not sandbox source or output.

For build tools and editors, request a JSON result.

```sh
python3 tools/mantle_compile.py path/to/program.sigil -o path/to/program --diagnostics-format json
```

The wrapper writes one JSON object to stdout with `schema_version` 1,
`status` (`ok` or `error`), `output`, `diagnostics`, and
`compiler_output`. Diagnostics contain a code, severity, phase and message.
The compiler's original stdout, stderr and exit code are retained in
`compiler_output`. The process exit status is nonzero on failure. Native
error codes are preserved when present. Wrapper errors use `U1001`–`U1006`
for platform, input and configuration errors, `U2001`–`U2003` for compile,
timeout and artifact errors, `U2101` for unsupported aggregate equality,
and `U3001` for I/O errors. Argument parsing
errors still use the standard command-line usage message. Source spans are
not yet available in this wrapper format.

## Reproducible builds

Create a `build.toml` next to the trusted entry source.

```toml
schema_version = 1
entry = "main.sigil"
inputs = ["main.sigil", "helper.sigil"]
```

For example, `main.sigil` can declare `mod helper;` and call
`helper::answer()` from `helper.sigil`. The manifest may also list legacy
`.ub` sources and non-source inputs. Each module source must be listed.

Run `python3 tools/mantle_build.py path/to/build.toml -o path/to/new-release`.
The new directory contains `program` and a versioned `build.json` with
input, compiler and artifact hashes. List all inputs used to create the entry
source. Existing output directories are preserved. See the
[language contract](docs/LANGUAGE_CONTRACT.md) for compatibility and limitations.

## Verification

From the repository root run

```sh
bash tools/ci_check.sh inventory
python3 -m pip install --require-hashes --only-binary=:all: -r tools/ci-requirements.txt
bash tools/ci_check.sh proof
```

Proof runs sequentially by default. On Linux, opt in to bounded parallel
execution with a new output directory in writable scratch space.

```sh
MANTLE_PROOF_JOBS=2 MANTLE_PROOF_LOG_DIR="$SCRATCH/proof-logs" bash tools/ci_check.sh proof
```

Set `SCRATCH` first. Jobs may be 1, 2, or 3. The runner executes every
listed command, writes individual combined stdout/stderr logs and an ordered
`report.json`, and exits nonzero if any command fails. Existing output
directories are rejected. The runner accepts only the literal test commands
and compiler argument form used in the proof block of `tools/ci_check.sh`.
Unsupported shell syntax fails before any test starts. Parallel runs can
increase peak resource use, so reduce the job count on constrained hosts.

The full self-host corpus requires Linux x86-64 and additional resources.
See the language reference under `mantle_primitives/self_compiler/docs/`.
The optional Python bootstrap lane is frozen.

## License

Mantle project code and documentation use Apache License 2.0.
See LICENSE and NOTICE. Third-party material retains its own terms.

## Native and corpus checks

On Linux x86-64, set `SCRATCH` to an existing writable scratch directory and
`TMPDIR` to the same directory. From the repository root run

```sh
SEED="$PWD/mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed"
CORPUS=mantle_primitives/self_compiler/bootstrap/tests/selfhost_corpus
bash "$CORPUS/run_corpus.sh" "$SEED" "$SCRATCH/corpus"
bash "$CORPUS/run_reject.sh" "$SEED"
python3 tools/test_native_modules.py --compiler "$SEED"
python3 tools/test_north_star_modules.py --compiler "$SEED"
python3 tools/test_annotated_native.py --compiler "$SEED"
```

The reject suite records one known permissive case. The AnTT translator
supports a restricted subset of annotated programs. Its checks do not establish
correctness of the whole compiler.

For a compiler rebuild, bundle the source and pass it to the seed. This can
require substantial memory and several minutes on a Linux x86-64 machine.

```sh
python3 mantle_primitives/self_compiler/tools/bundle_sources.py "$SCRATCH/compiler.ub" --compact
"$SEED" "$SCRATCH/compiler.ub" "$SCRATCH/next-compiler"
sha256sum "$SEED" "$SCRATCH/next-compiler"
```

The native cryptographic modules are reference implementations. They have not
been reviewed for side channels and are unsuitable for production secrets.
