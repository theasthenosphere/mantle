# LuaJIT character classification

This Sigil port implements the LuaJIT byte classification table and the
`lj_char_toupper` / `lj_char_tolower` macros. The table is represented by
range tests in Sigil. Inputs are restricted to -1 (EOF) and 0 through 255.
The three output values are the raw flag byte, uppercase value and lowercase
value. High bytes retain LuaJIT's identifier flag and are unchanged by case
conversion.

The vendored `lj_char.c` and `lj_char.h` are unchanged from LuaJIT commit
`9d145d2ca3db58493859c495489a0f08f627834f`. Both files identify their
character data as donated to the public domain. The upstream distribution's
copyright and license notices are included in `COPYRIGHT`. See
`manifest.json` for hashes and paths.

From the repository root, with Python 3, a C11 compiler named `cc`, and a
Linux x86-64 environment capable of running the repository's pinned seed

```sh
python3 reproducibles_lab/experiments/luajit-char-differential/run.py --mantle . --work /tmp --receipt /tmp/luajit-char-receipt.json
```

The runner compiles the original C table and macros with a minimal declaration
shim, builds the Sigil program with Anvil, and compares the complete output
for all 257 inputs. It also checks that a modified value and a truncated
output are rejected. Temporary builds are removed on exit.

This checks the standalone table and case macros on the specified input
domain. It does not test LuaJIT lexer integration, Unicode case conversion,
performance, or inputs outside the documented domain.
