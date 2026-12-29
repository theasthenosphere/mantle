"""Verify the fixed anvil_check behavior for four historical false-success cases."""
import json
import pathlib
import subprocess
import sys
import tempfile
from unittest.mock import patch


def main() -> None:
    mantle = pathlib.Path(sys.argv[1]).resolve()
    work = pathlib.Path(sys.argv[2]).resolve()
    sys.path.insert(0, str(mantle))
    sys.path.insert(0, str(mantle / "tools"))
    import anvil_check
    from ubeloer_compile import default_compiler

    compiler = default_compiler()
    valid = 'fn main() -> i32 { let x: &str = "http://example"; 0 }\n'
    historical = [
        ("parse_error", "let ; 0"),
        ("borrow_error", "let mut y: i32 = 0; let r: &mut i32 = &mut y; let t: &mut i32 = &mut y; *r + *t"),
        ("type_error", 'let z: i32 = "bad"; z'),
        ("unresolved_symbol", "missing_function()"),
    ]
    cases = []

    for label, tail in historical:
        with tempfile.TemporaryDirectory(prefix=f"lab-anvil-{label}-", dir=work) as td:
            root = pathlib.Path(td)
            src = root / "main.ub"
            cache = root / "cache.json"
            out = root / "program"
            src.write_text(valid, encoding="utf-8")
            initial = anvil_check.check_sources([src], compiler, cache, rel_root=root)
            assert initial["ok"] and initial["files_checked"] == ["main.ub"], initial
            valid_cache = json.loads(cache.read_text(encoding="utf-8"))

            src.write_text(f'fn main() -> i32 {{ let x: &str = "http://example"; {tail} }}\n', encoding="utf-8")
            warm_bad = anvil_check.check_sources([src], compiler, cache, rel_root=root)
            assert not warm_bad["ok"], (label, warm_bad)
            assert warm_bad["files_checked"] == ["main.ub"], (label, warm_bad)
            assert [e["file"] for e in warm_bad["errors"]] == ["main.ub"], (label, warm_bad)

            # Simulate a poisoned schema-v2 cache that matched the invalid bytes
            # and retained the earlier clean definitions. Schema v3 must ignore it.
            poisoned = dict(valid_cache)
            poisoned["schema_version"] = 2
            poisoned["files"] = {"main.ub": anvil_check._sha256_file(src)}
            cache.write_text(json.dumps(poisoned), encoding="utf-8")
            poisoned_bad = anvil_check.check_sources([src], compiler, cache, rel_root=root)
            assert not poisoned_bad["ok"], (label, poisoned_bad)
            assert poisoned_bad["files_checked"] == ["main.ub"], (label, poisoned_bad)

            full = subprocess.run([str(compiler), str(src), str(out)], capture_output=True, text=True, timeout=30)
            assert full.returncode != 0, (label, full.returncode, full.stderr)
            cases.append({
                "id": f"historical_{label}",
                "passed": True,
                "full_compile_rc": full.returncode,
                "warm_rejected": True,
                "poisoned_v2_rejected": True,
            })

    # Unchanged valid source must still take the warm fast path with no
    # parsing, probing, or compiler subprocess invocation.
    with tempfile.TemporaryDirectory(prefix="lab-anvil-warm-", dir=work) as td:
        root = pathlib.Path(td)
        src = root / "main.ub"
        cache = root / "cache.json"
        src.write_text(valid, encoding="utf-8")
        first = anvil_check.check_sources([src], compiler, cache, rel_root=root)
        assert first["ok"] and first["files_checked"] == ["main.ub"], first
        with patch.object(anvil_check, "extract_definitions", side_effect=AssertionError("should skip parse")), \
             patch.object(anvil_check, "probe_supports_native_check", side_effect=AssertionError("should skip probe")), \
             patch.object(anvil_check, "run_anvil_check_on_file", side_effect=AssertionError("should skip check")):
            second = anvil_check.check_sources([src], compiler, cache, rel_root=root)
        assert second["ok"] and second["files_checked"] == [], second
        assert second["files_skipped"] == ["main.ub"], second
        assert second["cached_defs"] == 1, second
        cases.append({"id": "unchanged_warm_fast_path", "passed": True})

    (work / "result.json").write_text(json.dumps({
        "schema_version": anvil_check.CACHE_SCHEMA_VERSION,
        "cases": cases,
    }, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
