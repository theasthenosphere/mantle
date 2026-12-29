# Fixed Anvil checker rejects historical false successes

Pinned public Mantle commit: `5c7424329d2e3c60374e6fff9793ccb832e0e693`.
Seed SHA-256: `8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299`.

## Claim

At `5c742432`, `tools/anvil_check.py` rejects the four historical `7e54bae` false-success source edits after a warm cache and still rejects them when a poisoned schema-v2 cache entry is planted with the invalid file's hash; the full compiler also rejects each source. The unchanged-source warm fast path still skips parsing, probing, and compiler invocation.

Historical contrast: Cairn's `checker-cache-20261228` reproduces the older `7e54bae` false acceptance (`initial=warm=0`, forced checker `1,1,1,0`, compiler `50,82,67,91`) and remains the historical evidence module. This module pins the fixed public commit and verifies the current fail-closed behavior on the same four synthetic cases without modifying or duplicating that historical module.

## Observations (5/5 expected)

1-4. `historical_parse_error`, `historical_borrow_error`, `historical_type_error`, `historical_unresolved_symbol`: each valid-source cache is primed, the source is edited after the `//` inside the quoted string, and the fixed checker must fail `ok=False` on both the normal warm run and a poisoned schema-v2 cache run with `files_checked` containing the edited file; the pinned seed must also reject the invalid source via full compile.
5. `unchanged_warm_fast_path`: rechecking unchanged valid source returns `ok=True`, `files_checked=[]`, `files_skipped=['main.ub']`, `cached_defs=1` without calling `extract_definitions`, `probe_supports_native_check`, or `run_anvil_check_on_file`.

## Limits

- Only the four historical synthetic edits plus the unchanged warm-path regression are asserted; no general checker-soundness claim.
- Uses temporary caches/sources in the lab scratch work directory; does not modify the pinned checkout or GitHub settings.
- Historical `7e54bae` failure codes are cited from Cairn's module; this runner does not execute the old checker.
