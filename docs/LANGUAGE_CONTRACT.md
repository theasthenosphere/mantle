# Mantle language and release contract

Mantle is the language, Sigil is its syntax, and Anvil is its compiler.

The machine-readable release contract is in [release-contract.json](release-contract.json).
The inventory gate checks the selected seed checksum, executable mode and ELF
format against the supported contract.

Contract version 1 covers the Linux x86-64 native seed selected by
`mantle_primitives/self_compiler/tools/CURRENT_SEED`. The seed checksum is
recorded beside the binary. The [language reference](../mantle_primitives/self_compiler/docs/LANGUAGE_REFERENCE.md)
contains the detailed syntax and operator behavior.

## Values and comparisons

Scalar comparisons are supported. Strings compare by UTF-8 byte sequence,
including lexicographic ordering. User-defined enums compare discriminants,
including for ordering. Match explicitly to compare payloads.

Option and Result comparisons and whole-array, tuple, vector and struct
comparisons are unsupported. This applies to equality and ordering operators.
Compare individual fields or elements instead. The native compiler rejects
covered literals, locals, aliases, function results, references and projections.
The fixed regression matrix checks both native `--check` and full compilation,
with executable scalar, string and enum controls. It covers selected forms,
including nested values and mismatched scalar types. Generic function
instantiation and other untested type forms remain outside this bounded
contract. This is not a general type-safety guarantee.

Native `--check` also validates executable linking in memory. A generic call
that cannot be specialized and linked is rejected by both checking and
compilation. Generic scalar comparisons are covered by the regression matrix.
Generic string specialization and whole-aggregate comparisons remain
unsupported. Checking does not write an executable.
The native check now runs code generation and linking, so cold checks can
take longer. Unchanged-file cache hits can still avoid this work.

## Library behavior

The native string surface uses UTF-8. Byte length and Unicode scalar count
are distinct. Regex supports the subset described in the language reference,
including alternation and grouping. Vector membership checks values.
The corpus and native oracle suites provide regression coverage for these
behaviors. Consult the reference before relying on other library operations.

## Builds and compatibility

The supported bundled target is Linux x86-64 ELF. The build wrapper validates
the output header and load segments. Its JSON diagnostic schema is version 1.
Native diagnostics do not yet provide structured source spans.

The build manifest records the compiler, declared inputs and output hashes.
Declare every input used to produce the entry source. The tool does not
discover imports or generate a bundle. Identical inputs and compiler should
produce identical artifacts on the supported target. The build contract tests
check this property for a small program.

A seed promotion requires updating the checksum, checking the bootstrap
fixpoint, running the self-host and reject corpora, and running the inventory
and proof gates. Changes to language behavior or diagnostic schema should be
documented alongside regression tests. No stable cross-version binary ABI or
OS syscall ABI is promised by this contract.


## Raw system calls

Bundled Sigil programs can call `native_system::syscall0`, `syscall1`,
`syscall2`, `syscall3`, or `syscall6`. The first argument is the target's
syscall number, followed by raw machine-word arguments. The return value is
the target's signed result. The caller must validate pointer ranges, sizes and
permissions. Linux and MantleOS syscall numbers and semantics can differ.

The compiler continues to accept its historical intrinsic spellings for
existing source and ABI compatibility. New source can use the namespaced
interface. The wrappers do not change the target's syscall policy.
