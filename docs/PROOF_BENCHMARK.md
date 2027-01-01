# Proof concurrency benchmark

The normal release proof remains authoritative and defaults to sequential
execution. The opt-in benchmark runs the same literal proof commands at
one, two, three and four workers on the same clean commit, in that order.

```sh
python3 tools/benchmark_proof.py --out /path/to/new/external-directory
```

The output contains per-command logs and reports plus `summary.json`, with
the source SHA, command-list digest, elapsed times and pass status. Failures,
missing commands or a changed checkout produce a nonzero exit. Use a new
output directory outside the checkout. The benchmark does not change CI
defaults or replace inventory, proof, differential or guest gates.

GitHub Actions runs the benchmark for PRs changing the benchmark or runner,
and supports manual dispatch. CircleCI runs it on the dedicated
`codex/proof-benchmark-workflow` branch. Both retain the summary as an
artifact. These are single ordered runs on shared hosts. Repeat with different
orders and comparable load before selecting a default. Report failures and
resource constraints alongside timings.
