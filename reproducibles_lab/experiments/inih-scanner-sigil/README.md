# inih comment and delimiter scanner

Standalone Sigil adaptation of `ini_find_chars_or_comment` from the inih C
source already vendored in `../inih-native-differential/ini.c`. The original
source and BSD-3-Clause license remain in that directory. The upstream
reference recorded there is benhoyt/inih commit
`523093ea012a3591550a676f9d811557a1243ee0`.

The function returns the offset of the first delimiter, whitespace-prefixed
semicolon, or terminating NUL. The port represents C pointers as byte-vector
offsets and passes the inline-comment configuration explicitly. The C oracle
extracts the unchanged function and compiles both preprocessor configurations.
It uses the C locale and the upstream default semicolon prefix.

From the repository root, with Python 3, a C11 compiler named `cc`, and the
pinned Linux x86-64 seed available

```sh
python3 reproducibles_lab/experiments/inih-scanner-sigil/run.py \
  --mantle . --work /tmp --receipt /tmp/inih-scanner-receipt.json
```

The runner verifies source, license, and seed hashes, compiles both
implementations, compares complete output, and checks that altered and
truncated output are rejected. It tests all 65,536 two-byte inputs and 4,096
deterministic 16-byte inputs across four delimiter configurations and both
inline-comment modes. Embedded NUL terminates scanning.

The test covers this helper with the default comment prefix. It does not
establish full INI parser parity, locale-dependent whitespace behavior,
arbitrary prefix configuration, or performance.
