# Mantle reproducibles lab

**Experimental reproducibility lab.** This lab makes demonstrated language maturity visible. It is an independent set of small experiments that readers can rerun, inspect, extend, or challenge. It is not the compiler's verification corpus; that existing corpus is isolated under the verification appendix category. No result here establishes universal correctness or production readiness.

## Start here

Linux x86-64, Python 3.11+ and Git. Individual modules declare their own additional dependencies and exact source/seed pins. All tests run on native host CPU unless expressly stated. No CUDA GPU device execution, ring-0 OS boot, whole-app compatibility or full formal proof is inferred.

```sh
python3 lab.py list
python3 lab.py show mom-prefix-scan-bridge
python3 lab.py validate
# Clone the pinned public revision identified by show, in a separate checkout.
git clone https://github.com/theasthenosphere/mantle.git /path/to/mantle
git -C /path/to/mantle checkout 11091c357bd4d8c6252a66b8469199e54676438a
python3 lab.py run mom-prefix-scan-bridge --mantle /path/to/mantle --receipt result.json
```

The checkout must be clean and its exact commit and compiler seed SHA-256 must match the manifest. Dependencies are not installed automatically. Most modules need GCC or the actual pinned upstream executable for an independent oracle; see `python3 lab.py show <id>`. The fzf module additionally requires official Go 1.27.5 Linux/amd64 and a separate clean pinned public fzf checkout, provided with `--input fzf_source=/path/to/fzf`. The Rust comparison requires rustc 1.85.0 and GCC/G++ 14.2.0. The native -O3 compiler comparison requires GCC 14.2.0 and Clang 19.1.7; set `MANTLE_LAB_BENCHMARK=1` for optional timings, never a correctness threshold. The STAM/TIDE ranking oracle requires NumPy (measured 2.3.5). The native executable smoke opens only local loopback; no model, provider, or external chain service is used. Tests use scratch directories and discard generated executables on exit.

Read [CATALOG.md](CATALOG.md) for each exact claim and boundary and [RESULTS.md](RESULTS.md) for the fresh run outcomes. Full independent source, fixture and oracle code is in each experiment directory; where the oracle is a frozen previously generated input, this is explicitly labeled. The historical archive catalog traces predecessor evidence without pretending each revision is a distinct capability or requiring unavailable private Drive files.

## Add an experiment

```sh
python3 lab.py new my-experiment --title "My experiment" --category native-codegen
# Fill manifest, README and run.py in experiments/my-experiment/
python3 lab.py validate
python3 lab.py run my-experiment --mantle /path/to/pinned/checkout --receipt my-result.json
python3 lab.py render > CATALOG.md
```

No hand-maintained registry. Discovery works by module directory and versioned JSON manifest. See [CONTRIBUTING.md](CONTRIBUTING.md) for the runner interface. Inspect fixtures and code before execution. A successful lab run means the stated observations matched the declared expectation, including **expected failures**, not that every original feature passed.

Available status: runnable (an executable module with exact pins); historical (prior measured result without a portable runner); blocked (explicit unsupported or inaccessible scope); draft (incomplete, not runnable). The verification appendix is a separate category, not part of the capability inventory.

## Trust boundaries

Compiler and upstream references are pinned, and test inputs are synthetic or published licensed material. The independent CPU CUDA phase models are not GPU kernels. The selected PE fixtures are synthetic GCC Microsoft-ABI binaries, not Windows applications or syscall translation. The integer benchmark reports named function symbol bytes, not a whole-language ranking, and timing must be measured on the same hardware. Cryptographic test vectors and branchless helpers are not security audits, and the inference smoke uses an untrained tiny model. No full OpenCode, fzf V2, ripgrep recursion, or STAM/TIDE service is claimed.

New contributions and redistribution should preserve provenance and applicable licenses. See [LICENSE-REVIEW.md](LICENSE-REVIEW.md) for the licensing and review checklist.
