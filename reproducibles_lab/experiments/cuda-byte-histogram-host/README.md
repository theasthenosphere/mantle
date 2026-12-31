# CUDA-style byte histogram on the Mantle host

This independently authored conversion models a two-pass byte histogram.
Each simulated block counts grid-stride input positions into its own 256
unsigned counters. A second phase sums the block counters into global bins.
The native Sigil program accepts a byte vector in its histogram function.
The executable generates deterministic inputs for the differential suite.

## Replay

From the repository root on x86-64 Linux with Python 3:

```sh
python3 reproducibles_lab/experiments/cuda-byte-histogram-host/run.py \
  --work /home/eta235/Workspace/scratch/2026-12-31_codex_cuda-histogram
```

The runner verifies the rc2 seed SHA-256, compiles the Sigil source, runs
the executable, and compares every bin with Python's independent serial
counting oracle. It retains build output, native output and a JSON receipt
in a fresh subdirectory of the supplied work directory. The checker also
rejects a deliberately corrupted bin.

The suite covers 12 input lengths including empty and partial blocks,
three grid/block configurations, and five distributions including a single
hot bin, uniform bytes, skewed bins and deterministic full-range data.
The reference checks all 46,080 bins across 180 cases and 1,103,130 input
elements. The counters are sufficient for the tested sizes.

## Scope

This is an authored CUDA-style algorithm model. It does not claim parity
with a particular NVIDIA sample or library. The host executes lanes
sequentially, with an explicit phase boundary before merging. Real shared
memory, atomics, races, CUDA launch behavior, GPU code generation, GPU
performance and counter overflow for larger inputs remain untested. No
compiler, seed or runtime files are changed.
