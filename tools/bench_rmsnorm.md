# Native RMSNorm benchmark

Run from a full Git checkout (the historical commit must be available):

```sh
python3 tools/bench_rmsnorm.py \
  --compiler ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed \
  --dims 64,256,1024,4096 --elements 4194304 --rounds 9
```

The script compiles two native executables per dimension using the same
compiler and bundle. One calls the exact historical RMSNorm function from
`da9c6fcce6983a7cfc23452eeb80d28ce8c81d12` (renamed); the other calls the
checkout's current native function. The historical function is also present
in the second executable but is not called. The synthetic input and weights,
number of calls, and checksum sampling are identical. Each executable is
warmed once, then measured in a seeded shuffled order per round. Output
includes every wall time, median, checksum and source bundle hashes. The
checksum is a smoke check, not a replacement for the numerical oracle tests.
Compilation is outside the timed interval. Temporary files are placed under
`~/Workspace/scratch`; the script removes its own temporary directory.

## Recorded run

At `e67bc5f44ae600f369d91a3aec0b177a78ab62a0`, on an AMD Ryzen 7 8700F
(x86-64), using the repository's rc2 seed
(SHA-256 `8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299`):

| Row width | Calls/process | Previous median (ms) | Compensated median (ms) | Change |
| ---: | ---: | ---: | ---: | ---: |
| 64 | 65536 | 153.99 | 165.56 | +7.51% |
| 256 | 16384 | 140.96 | 156.51 | +11.03% |
| 1024 | 4096 | 127.83 | 141.72 | +10.86% |
| 4096 | 1024 | 118.34 | 131.56 | +11.17% |

These are complete function calls, including input validation, scaling,
output allocation and process startup. They measure the incremental cost
of compensation for this compiler and synthetic input on one CPU. They do
not establish transformer throughput, GPU performance, or behavior under
other compilers. Other processes and CPU frequency can affect wall times.
The old and new checksums agreed within the script's tolerance; their
small rounding differences are expected.
