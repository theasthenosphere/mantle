#!/usr/bin/env python3
"""Unit and integration tests for tools/anvil_check.py (definition-level incremental check)."""

from pathlib import Path
import json
import sys
import tempfile
import unittest
from unittest.mock import patch

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import anvil_check
from ubeloer_compile import default_compiler


class AnvilCheckTests(unittest.TestCase):
    def test_body_edit_vs_signature_edit_invalidation_rust(self) -> None:
        with tempfile.TemporaryDirectory(prefix="anvil-check-ut-") as td:
            root = Path(td)
            f = root / "app.sigil"
            f.write_text(
                "fn leaf(x: i32) -> i32 { x + 1 }\n"
                "fn mid(x: i32) -> i32 { leaf(x) * 2 }\n"
                "fn main() -> i32 { mid(20) }\n",
                encoding="utf-8",
            )
            compiler = default_compiler()
            cache = root / "cache.json"

            # 1. Cold check: all 3 defs dirty
            r1 = anvil_check.check_sources([f], compiler, cache, rel_root=root)
            self.assertTrue(r1["ok"], r1)
            self.assertEqual(r1["total_defs"], 3)
            self.assertEqual(r1["cached_defs"], 0)
            self.assertEqual(len(r1["files_checked"]), 1)

            # 2. Unchanged re-check: 100% cache hit, 0 files checked
            r2 = anvil_check.check_sources([f], compiler, cache, rel_root=root)
            self.assertTrue(r2["ok"])
            self.assertEqual(r2["cached_defs"], 3)
            self.assertEqual(r2["files_checked"], [])
            self.assertEqual(len(r2["files_skipped"]), 1)

            # 3. Body-only edit to `leaf`: ONLY `leaf` is body_dirty; callers `mid` and `main` are NOT invalidated!
            f.write_text(
                "fn leaf(x: i32) -> i32 { x + 2 }\n"
                "fn mid(x: i32) -> i32 { leaf(x) * 2 }\n"
                "fn main() -> i32 { mid(20) }\n",
                encoding="utf-8",
            )
            r3 = anvil_check.check_sources([f], compiler, cache, rel_root=root)
            self.assertTrue(r3["ok"])
            self.assertEqual(r3["body_dirty_defs"], ["app.sigil::fn::leaf"])
            self.assertEqual(r3["sig_dirty_defs"], [])
            self.assertEqual(r3["invalidated_callers"], [])
            self.assertEqual(r3["cached_defs"], 2)

            # 4. Signature edit to `leaf`: invalidates `leaf` AND transitive callers `mid` and `main`!
            f.write_text(
                "fn leaf(x: i32, y: i32) -> i32 { x + y }\n"
                "fn mid(x: i32) -> i32 { leaf(x, 1) * 2 }\n"
                "fn main() -> i32 { mid(20) }\n",
                encoding="utf-8",
            )
            r4 = anvil_check.check_sources([f], compiler, cache, rel_root=root)
            self.assertTrue(r4["ok"])
            self.assertIn("app.sigil::fn::leaf", r4["sig_dirty_defs"])
            self.assertIn("app.sigil::fn::main", r4["invalidated_callers"])

    def test_failed_check_never_poisons_cache(self) -> None:
        with tempfile.TemporaryDirectory(prefix="anvil-check-err-") as td:
            root = Path(td)
            f = root / "bad.sigil"
            f.write_text(
                "fn main() -> i32 { let s = String::from(\"hi\"); let t = s; s.len() as i32 }\n",
                encoding="utf-8",
            )
            compiler = default_compiler()
            cache = root / "cache.json"

            r1 = anvil_check.check_sources([f], compiler, cache, rel_root=root)
            self.assertFalse(r1["ok"])
            self.assertFalse(cache.exists())

            # Re-running must STILL fail (never cached a failure)
            r2 = anvil_check.check_sources([f], compiler, cache, rel_root=root)
            self.assertFalse(r2["ok"])

    def test_sigil_definition_extraction_and_affected_tests(self) -> None:
        with tempfile.TemporaryDirectory(prefix="anvil-check-sigil-") as td:
            root = Path(td)
            src = root / "mod.ub"
            src.write_text(
                "{fn: helper}\n"
                "  {params}\n"
                "    @x :: i32 :\n"
                "  {/params}\n"
                "  @ret :: i32 :\n"
                "  ~result (add x 1)\n"
                "{/fn: helper}\n"
                "{fn: main}\n"
                "  @ret :: i32 :\n"
                "  ~result (fcall helper 41)\n"
                "{/fn: main}\n",
                encoding="utf-8",
            )
            t1 = root / "test_helper.sigil"
            t1.write_text("fn main() -> i32 { helper(1) }\n", encoding="utf-8")
            t2 = root / "test_unrelated.sigil"
            t2.write_text("fn main() -> i32 { 0 }\n", encoding="utf-8")

            compiler = default_compiler()
            cache = root / "cache.json"
            r1 = anvil_check.check_sources([src], compiler, cache, rel_root=root, test_files=[t1, t2])
            self.assertTrue(r1["ok"], r1)
            self.assertEqual(r1["total_defs"], 2)

            # Edit helper body -> only test_helper.sigil is affected, NOT test_unrelated.sigil
            src.write_text(
                "{fn: helper}\n"
                "  {params}\n"
                "    @x :: i32 :\n"
                "  {/params}\n"
                "  @ret :: i32 :\n"
                "  ~result (add x 2)\n"
                "{/fn: helper}\n"
                "{fn: main}\n"
                "  @ret :: i32 :\n"
                "  ~result (fcall helper 41)\n"
                "{/fn: main}\n",
                encoding="utf-8",
            )
            r2 = anvil_check.check_sources([src], compiler, cache, rel_root=root, test_files=[t1, t2])
            self.assertTrue(r2["ok"], r2)
            self.assertEqual(r2["body_dirty_defs"], ["mod.ub::fn::helper"])
            self.assertEqual(r2["invalidated_callers"], [])
            self.assertEqual(r2["affected_tests"], [str(t1)])

    def test_warm_fast_path_skips_parse_and_probe_and_invalidates_on_edit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="anvil-check-fp-") as td:
            root = Path(td)
            f = root / "app.sigil"
            f.write_text("fn main() -> i32 { 7 }\n", encoding="utf-8")
            compiler = default_compiler()
            cache = root / "cache.json"

            r1 = anvil_check.check_sources([f], compiler, cache, rel_root=root)
            self.assertTrue(r1["ok"], r1)
            self.assertEqual(r1["files_checked"], ["app.sigil"])

            # Warm hit must not re-parse or re-probe the compiler subprocess.
            with patch.object(anvil_check, "extract_definitions", side_effect=AssertionError("should skip parse")), \
                 patch.object(anvil_check, "probe_supports_native_check", side_effect=AssertionError("should skip probe")):
                r2 = anvil_check.check_sources([f], compiler, cache, rel_root=root)
            self.assertTrue(r2["ok"])
            self.assertEqual(r2["total_defs"], 1)
            self.assertEqual(r2["cached_defs"], 1)
            self.assertEqual(r2["files_checked"], [])
            self.assertEqual(r2["files_skipped"], ["app.sigil"])

            # Content edit of identical byte length must still invalidate fast path.
            f.write_text("fn main() -> i32 { 8 }\n", encoding="utf-8")
            r3 = anvil_check.check_sources([f], compiler, cache, rel_root=root)
            self.assertTrue(r3["ok"])
            self.assertEqual(r3["body_dirty_defs"], ["app.sigil::fn::main"])
            self.assertEqual(r3["files_checked"], ["app.sigil"])

    def test_parallel_multi_file_check_deterministic_and_v1_cache_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="anvil-check-par-") as td:
            root = Path(td)
            files = []
            for i in range(6):
                p = root / f"m{i}.sigil"
                p.write_text(f"fn main() -> i32 {{ {i} }}\n", encoding="utf-8")
                files.append(p)
            compiler = default_compiler()
            cache = root / "cache.json"
            # Seed a stale schema_version=1 cache; must fail closed and check all files.
            cache.write_text(json.dumps({"schema_version": 1, "compiler_sha256": anvil_check._sha256_file(compiler), "defs": {}}))

            r_par = anvil_check.check_sources(files, compiler, cache, rel_root=root, jobs=4)
            self.assertTrue(r_par["ok"], r_par)
            self.assertEqual(r_par["files_checked"], [f"m{i}.sigil" for i in range(6)])
            self.assertEqual(r_par["cached_defs"], 0)
            self.assertEqual(json.loads(cache.read_text())["schema_version"], anvil_check.CACHE_SCHEMA_VERSION)

            # Introducing an error in one file preserves deterministic error order and doesn't poison cache.
            (root / "m2.sigil").write_text("fn main() -> i32 { let s = String::from(\"x\"); let t = s; s.len() as i32 }\n", encoding="utf-8")
            r_err = anvil_check.check_sources(files, compiler, cache, rel_root=root, jobs=4)
            self.assertFalse(r_err["ok"])
            self.assertEqual([e["file"] for e in r_err["errors"]], ["m2.sigil"])


if __name__ == "__main__":
    unittest.main()
