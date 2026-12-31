# rMox escape decoder

Sigil port of `escape_value` from SpawnC/rmox `src/lexer.c`. The upstream
file and MIT license are vendored unchanged; the commit and SHA-256 hashes
are in `manifest.json`. Numeric input represents an unsigned byte. Recognized
escape letters and punctuation return their decoded byte; all others return -1.

From the Mantle repository root:

```sh
python3 reproducibles_lab/experiments/rmox-escape-differential/run.py --mantle . --work /tmp --receipt /tmp/rmox-escape-receipt.json
```

The runner verifies the source, license and seed hashes, extracts the original
C function into a temporary C11 oracle, compiles the Sigil with Anvil and
compares the complete output for all 256 inputs. It also rejects a changed
result and truncated output. Temporary binaries are removed on exit.
`receipt.json` records the successful run.

Dependencies: Python 3, `cc` with C11 support, and the repository's pinned
x86-64 Linux seed. The oracle requires 8-bit bytes and uses the host C
implementation's conversion to `char`. This covers the decoder function only;
it does not validate lexer integration, string parsing, diagnostics or speed.
