# DinnerBell scalar rounding conversion

Source: DinnerBell-BBQ, src/engine/rounding_formula.c, function
formula_cpu_round, default preset PRESET_DEFAULT. Source file SHA-256:
da681bbbb3a556baced029167a35e7da9fc3b05c2d4c8f1d1c8ca6cc4d173ee0.
The source snapshot was a local non-Git directory; no revision is asserted.

dinnerbell_default_round accepts raw binary32 bits and unsigned index and
layer, and returns the source's raw upper-half result. It implements the
default Weyl RNG, prime alternating mode, triangle window and special value
pass through. CPU feedback is absent in the source. The signed right shift
assumes the arithmetic shift used by the source's Linux target. Index and
layer parity extend the source's defined signed arithmetic cases without
signed overflow. Other presets and GPU behavior are outside this conversion.

Run `python3 tools/test_dinnerbell_round.py --compiler PATH_TO_SEED`.
The compiled Mantle result is compared by digest against a Python integer
oracle over boundary combinations and deterministic binary32 patterns.
The compiled comparison uses one modular digest, so collisions are possible.
It does not establish collision-free equality for each output.
