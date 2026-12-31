# TinyExpr GCD in Sigil

This adaptation ports TinyExpr's `gcd` function from unsigned long long C to
Sigil `u64`. The original C and zlib license are retained in the existing
`tinyexpr-native-differential` directory. The manifest records the inherited
upstream revision and exact source, license and compiler seed hashes.

From the repository root, run

```sh
python3 reproducibles_lab/lab.py run tinyexpr-gcd-sigil --mantle /path/to/clean/d2c0bd8-checkout
```

The runner extracts the original C function, compiles it with a 64-bit
`unsigned long long` requirement, and compiles the Sigil port with the pinned
seed. It compares complete output for the 256 by 256 byte range and the
14 by 14 cross product of full-width boundary values. It also checks that
a changed result and truncated output are rejected. Temporary build files
are removed after the run.

The test covers the function on the listed inputs. It does not establish
exhaustive 64-bit equivalence, TinyExpr parser integration or performance.
