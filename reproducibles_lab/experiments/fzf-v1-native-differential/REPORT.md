# UBELoER production Go portability target: fzf matching engine
Date 2026-12-23. Independent isolated evaluation; no user-repository edits.

## Provenance and implementation
Pinned actual upstream fzf source https://github.com/junegunn/fzf/tree/9438a918fbdefe05b1ead1fcfe598d906c3011f1, MIT license. Original source archive SHA256 847f8073bd12b024829875e604a18497f8bba4d22ba26e7205498d46b9c903a4 retained. UBELoER public f24d1f204c4893ade9ac37216ffcaefa05001c7e, seed SHA256 d0dc0d185fa17c85cc70bf51ecd547850fb1b8edb3eba124a77045308c537563 verified. Upstream oracle uses official Go 1.27.5 linux/amd64 (toolchain archive hash 174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91). Go imports actual pinned fzf algorithms; the full original fzf CLI built separately. Native matching engine uses UBELoER code with no Go/C shim, file-backed data, UTF-8 codepoint decoding, class/boundary bonuses, directional scan and shortening pass, match/gap/consecutive scoring and explicit match positions. Unicode property data (49,792 bytes, 3,112 intervals) generated from Go Unicode classes/lowercase and fzf NormalizeRunes; data SHA256 dff8e19c9a3a3b98ee314ca6b52fd9772056e52c4dd8b45e5d188b4689bb97e0. Native binary searches this read-only generated table; it does not execute Go code. Table regenerated on reproduction instead of storing binary payload.

## Results
- Raw upstream actual FuzzyMatchV1 oracle: **2,208/2,208** exact equality, 276 text/query pairs x 8 combinations of case-sensitive/insensitive, normalization on/off and scanning forward/backward. Start/end offsets (Unicode rune indices), integer score, each matched position, stdout/stderr and process return code match. 36 hand-written cases plus 240 seeded cases. Mixed ASCII, accent folding, uppercase/lowercase, fullwidth forms, Greek, Cyrillic, CJK, emoji, Unicode spaces, combining marks, numbers, camel case, punctuation, empty query, unmatched terms, long spans and gaps.
- Real original fzf CLI filter output-order test: **96/96** exact output lists after implementing native simple-query normalization gate. 24 queries x 4 combinations of case/normalization, on three fixed candidate pools with paths and Unicode. Actual CLI uses --algo=v1 --no-extended --scheme=default --tiebreak=index and explicit case/normalization flags. Test ranks native scores in Python by descending score then input index, not a native sorter. It compares exact emitted line ordering and membership, not terminal UI or full CLI functionality.
- Diagnostic progression: initial rank check 72/96 due to CLI option precedence (scheme reset tiebreak criteria); fixed argument order, 94/96. Remaining two errors were accent-sensitive query policy, not V1 core: upstream BuildPattern deliberately disables Latin accent folding when query lowercase differs under NormalizeRunes. Implemented that gate in native matching adapter; final 96/96; both earlier sets preserved.
- All source build checks succeed without UBELoER compiler changes.

## Real application surface, blockers, and specifically measured language gaps
The matching algorithm is one real production subsystem, not the whole application. fzf defaults to V2 (Smith-Waterman-style affine gap DP and scratch slab) and the port targets actual V1, not a toy substitute. V2, alternate scoring schemes, full extended search, caches, token selection, input ingest and merge/terminal event lifecycle remain unported. Native table lookup covers supported valid UTF-8 corpus, not invalid UTF-8 recovery. The upstream simple-query NFC/NFD alternative matching is not yet implemented; ranking tests do not establish combining-query parity or general extended-mode compatibility.

| Upstream anchor | Requirement | Native state |
|---|---|---|
| src/algo/algo.go FuzzyMatchV1, calculateScore; src/util/chars.go | Unicode rune offsets, classification, normalization, scoring, typed dynamic vectors | measured as above. Compact byte/rune union, SIMD prefilter and slab optimization not reproduced. |
| src/algo/algo.go FuzzyMatchV2 and alloc16/alloc32 | DP, reusable scratch slices, allocation and lifetime, backtracking, SIMD paths | unported; deliberate next matching target. |
| src/pattern.go BuildPattern/parseTerms | term parser, callbacks and dispatch, cache, NFC/NFD alternatives | tested simple accent gate only; extended syntax and full normalization alternatives unported. |
| src/matcher.go ~181-224 | atomic next-chunk scheduler, goroutine captures, waitgroup, result/count channels, cancellation, sort merge | unported; direct local capture and native thread join controls pass; escaping capturing callback rejects (below); channel/cancellation semantics not verified. |
| src/reader.go ~35-80 | streaming byte pusher callback, finish channel, atomic progress, mutex, poll loop and cancellation | fixed file reads substitute in this subsystem only; reader lifecycle unported. |
| src/terminal.go ~1221-1231, ~6077, ~6882, ~7123 | key/event/render queues, context cancellation, timer, interactive terminal effects | interactive terminal stack and dependencies not exercised. No hooks or shell command execution tested. |

Benign minimized tests on exact seed: direct local capture (score bias 40 + 2) compile 0, run 42. Native noncapturing worker thread spawn/join compile 0, run 42. Escaping captured callback factory (two independent environments) compile 73, E0308 "capturing closure cannot be returned or converted to fn pointer". This is one actual binding/lifetime gap for callback-bearing implementations, not proof every concurrency use is impossible: explicit state struct + ordinary function may be a valid translation, native thread itself is already supported. Go channel creation/select, cancellation ordering, safe shared state, the terminal library and UI integration need independent dedicated tests rather than assumptions of compatibility.

## Reproduction
Unpack archived fzf.tar.gz into a fresh directory using tar --strip-components=1; copy cmd/cairn-oracle and port/ source/tests into that directory. With verified Go on PATH, from source root:
    go build -buildvcs=false -o port/oracle ./cmd/cairn-oracle
    go build -buildvcs=false -o port/fzf .
    cd port
    ./oracle table
    python test.py /absolute/path/to/rc2.seed
    python rank_test.py
run the three probe sources independently with `rc2.seed source.ub executable`. Python scripts leave generated executables and output only in local test dir. Checksums can be checked using MANIFEST.sha256. Binary executables, Go toolchain, caches, and generated binary table excluded. No remote repo modifications.
