# Seed promotion cadence

The bundled `rc2.seed` binary is a release artifact, not a per-commit build
output. It stays pinned at the last verified compiler milestone so ordinary
development and CI keep using one stable, checksummed compiler without adding
megabytes of binary churn to every commit.

## Rules

1. **Behavior-preserving or non-compiler changes do not promote the seed.**
   Refactors, docs, tests, tooling, and changes that preserve the language and
   emitted-code contract keep `bootstrap/seeds/rc2.seed` and `SHA256SUMS`
   untouched. Default `pytest`, `tools/ci_check.sh`, and the release contract
   continue to run against the pinned seed.

2. **Compiler behavior changes are batched into milestones.**
   Work that changes accepted syntax, diagnostics, or emitted code is developed
   on a feature branch. During development the candidate compiler is built in
   scratch and supplied through `UBELOER_TEST_COMPILER`; intermediate commits do
   not carry a new seed. New tests that require the new compiler behavior land
   in the same milestone commit as the seed promotion, so no published commit
   has tests that cannot run against its checked-in seed.

3. **A milestone commit promotes the seed only after the fixpoint chain passes.**
   Use the old pinned seed to build the current source bundle:
   `old seed -> stage1 -> stage2 -> stage3`. A promotion requires:
   - `stage2` and `stage3` are byte-identical;
   - `stage2` self-compiles the bundle byte-identically;
   - existing focused tests pass against the promoted seed;
   - `SHA256SUMS` matches the promoted `rc2.seed` and the release contract
     inventory check passes.
   The promoted seed is `stage2` (the first build produced entirely by the new
   compiler source), copied to `bootstrap/seeds/rc2.seed` and recorded in
   `SHA256SUMS` in that single milestone commit.

4. **Release checkpoints always sit on a milestone.**
   A tagged or announced release must have a seed whose source matches the
   tagged tree. When an urgent compiler fix must ship immediately, that fix is
   itself the milestone commit.

## Why this preserves default development and CI

`tools/mantle_compile.py` selects `CURRENT_SEED` and verifies it against
`SHA256SUMS`; it does not change. Because every published commit either keeps
semantics unchanged or carries its matching milestone seed, the default
`pytest tools ...`, `ci_check.sh inventory`, and `ci_check.sh proof` flows keep
working without a separate staging environment. Optional local bootstrap checks
for behavior-preserving commits can still use a scratch stage2/stage3 build, but
its binary is not committed unless the change is a milestone.


For focused tests, `MANTLE_TEST_COMPILER` selects a candidate compiler.
Tests that supported `UBELOER_TEST_COMPILER` continue to honor it when the
new variable is unset. Explicit `--compiler` arguments take precedence.
