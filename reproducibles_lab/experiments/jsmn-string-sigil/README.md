# JSMN string scanner in Sigil

This standalone adaptation ports `jsmn_parse_string` from the unchanged
JSMN header in the base. The original is by Serge A. Zaitsev, MIT licensed.
The base vendors it at
`reproducibles_lab/experiments/jsmn-native-differential/jsmn/jsmn.h`
with its license alongside it. The existing experiment records upstream
zserge/jsmn revision `25647e692c7906b96ffd2b05ca54c097948e879c`.
The runner pins the actual vendored bytes and license by SHA-256.

The Sigil function represents the C parser and token fields in a result
structure. It preserves the scanner's position on errors, token allocation
failure, count-only operation and parent assignment. The C harness calls the
original static function with parent links enabled. It initializes the parser
at offset 1 with parent index 7. The input starts with a dummy byte and an
opening quote. The test compares the return code, position, allocation count
and token fields for every case.

Run from the repository root with Python 3, a C11 compiler named `cc`, and
Linux x86-64 support for the pinned Anvil seed:

```sh
python3 reproducibles_lab/lab.py run jsmn-string-sigil --mantle /path/to/clean/b08b900-checkout
```

The runner builds both programs in a temporary directory and removes it afterward. It compares complete output byte for byte,
checks the expected row count, rejects two damaged traces, and prints a JSON
result. `result.json` records the successful run.

The 18,432 observations cover raw bytes, escape bytes, four Unicode hex
positions, truncated lengths and deterministic mixed byte strings, with
zero-capacity, one-token and count-only modes. Cases include embedded NUL.
The source deliberately accepts some nonstandard JSON strings, including raw
control bytes and certain truncated Unicode escapes followed by a quote.
The port follows that behavior. This test covers the helper under the stated
initial state and bounded inputs. It does not establish full JSON parser
parity, arbitrary parser-state safety, or performance.
