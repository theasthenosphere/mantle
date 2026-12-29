# Contributing to Mantle

Follow the [shared Asthenosphere contribution standards](https://github.com/theasthenosphere/.github/blob/main/CONTRIBUTING.md). This repository's language contract, verification gates, and license take precedence.

## Scope

Mantle is the language, Sigil is its syntax, and Anvil is the compiler. The existing UBELoER paths and `.ub` sources remain compatible. Keep changes aligned with the [language contract](docs/LANGUAGE_CONTRACT.md).

- Compiler and code-generation changes must distinguish native Mantle implementation from external reference tools, test oracles, and temporary bootstrap helpers. Do not present a foreign compiled blob or interpreter result as native Mantle capability.
- MOM changes should state the exact input format, instruction/ABI coverage, rejection boundaries, and whether results were interpreted or materialized to native code. Include independent parity evidence and negative cases where applicable.
- Keep the compiler verification corpus separate from the reproducibles lab. For new lab experiments, follow [its contribution guide](reproducibles_lab/CONTRIBUTING.md) and include pinned inputs, expected outcomes, and known limits.
- Do not change compiler seed, language semantics, verification expectations, or dependency boundaries silently. Explain the change and provide the relevant reproducibility evidence.

## Verification

Use the instructions in [README.md](README.md) for the pinned seed checksum, inventory and proof gates, native/corpus checks, and self-host rebuild. Run the relevant tests on Linux x86-64 in scratch space. Report any tests skipped, known failures, and exact compiler/commit pins.

For a compiler regression or compatibility issue, include a minimal source or binary fixture, command, expected and observed results. For new capabilities, provide an independent oracle when practical; a passing fixture alone is not a claim of universal support.

Mantle's existing license and third-party notices remain in effect.
