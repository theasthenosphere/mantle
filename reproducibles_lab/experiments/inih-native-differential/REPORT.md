# UBELoER fresh C-to-native portability target: inih
Date: 2026-12-23; isolated conversion, no repository modifications.

## Provenance
Upstream inih by Ben Hoyt, pinned at https://github.com/benhoyt/inih/tree/523093ea012a3591550a676f9d811557a1243ee0. Original ini.c, ini.h and BSD-3-Clause LICENSE.txt retained. UBELoER compiler public revision f24d1f204c4893ade9ac37216ffcaefa05001c7e, seed SHA-256 d0dc0d185fa17c85cc70bf51ecd547850fb1b8edb3eba124a77045308c537563 (verified by runner). Translation is native UBELoER source, not a C shim. C is compiled separately solely as differential oracle.

## Result
- 8 compile configurations, 475 independent file cases per configuration: **3,800/3,800 matched**, 0 mismatches. Total 7,283 emitted callback events compared, including line number, section, key, value and NULL markers as appropriate; comparison includes stdout, stderr and process return status. Parser return value is reported separately in stdout.
- Default semantics plus line-number callback ABI: 475/475, 946 events; 198 parser successes, 276 positive parser error-line results, 1 missing-file -1 result.
- Overall 1,604 parser successes, 2,188 positive error-line results, 8 missing-file results.
- 18 named basic cases, 72 boundary cases, 128 factorial cases, 256 deterministic multi-line mixed cases and one missing-file case. Tests include CRLF/no final newline, BOM, UTF-8 and raw high bytes, malformed sections/missing delimiters, empty keys/values, duplicate entries, inline vs whole-line comments, multiline continuation, 49-character key/section truncation, overlong physical lines, first-error retention, and a callback that deliberately rejects the key 'reject'.
- Configurations: default, multiline disabled, BOM disabled, inline comments disabled, stop on first error, allow no-value, notify new section, and combined variant (multiline/BOM/inline disabled plus stop/no-value/notify enabled). All builds succeeded. The C oracle always enables INI_HANDLER_LINENO=1 to observe callback line numbers; this is a callback ABI deviation from upstream default, not a change to parsing.
- No assertion of full upstream parity: finite deterministic tested corpus only.

## Coverage gaps / implementation tradeoffs
The native adapter parses a file read by UBELoER std::fs::read and stores immutable spans into its bytes instead of C's mutable line buffers. It emits one fixed callback trace and hard-coded rejection behavior; it does not yet expose upstream's arbitrary callback/user-data ABI, stream reader API, string/length parser APIs, heap/custom allocator mode, dynamic line allocation, custom prefix sets, or configurable buffer sizes (fixed 200/50/50). Input assumptions: NUL-free bytes, C-locale whitespace, file size within UBELoER std::fs::read limit. Missing-file handling matches; other filesystem failures, NUL-containing content, malloc/read-error codes and arbitrary custom handlers not certified. A separate reusable public native library interface is future work, not claimed here. UBELoER did not require a compiler patch for this test.

## Reproduction
From this directory use Python 3 and a C compiler and run:
    python test.py /path/to/verified/rc2.seed
The runner checks seed SHA, builds C and native separately for each configuration, generates cases.json, stores per-configuration source and compile logs in runs/, and writes results.json and mismatches.json. Exactly compare event ordering and raw bytes rendered as decimal records rather than interpreting values or relying on a summary hash. No generated binary is included in the archive. MANIFEST.sha256 covers all archived payload files other than itself.
