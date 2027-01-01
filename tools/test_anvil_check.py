#!/usr/bin/env python3
"""Unit and integration tests for tools/anvil_check.py (definition-level incremental check)."""

from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import json
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import anvil_check
from mantle_compile import default_compiler


class AnvilCheckTests(unittest.TestCase):
    def test_concurrent_cache_publication(self) -> None:
        with tempfile.TemporaryDirectory(prefix="anvil-check-writers-") as td:
            root = Path(td)
            cache = root / "cache.json"

            def publish(i: int) -> None:
                for _ in range(20):
                    anvil_check.save_cache(cache, "compiler", [], {"source": str(i)}, True)

            with ThreadPoolExecutor(max_workers=8) as pool:
                list(pool.map(publish, range(8)))
            entry = json.loads(cache.read_text())
            self.assertEqual(entry["compiler_sha256"], "compiler")
            self.assertIn(entry["files"]["source"], {str(i) for i in range(8)})
            self.assertEqual(list(root.iterdir()), [cache])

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

    def test_lexical_comment_normalization_preserves_literals(self) -> None:
        norm = anvil_check._strip_comments_and_norm
        self.assertEqual(
            norm('let a = "http://x/*y*/"; // tail\nlet b = 1;'),
            'let a = "http://x/*y*/"; let b = 1;',
        )
        self.assertEqual(
            norm('let a = "a\\"//b"; /* c */ let b = 2;'),
            'let a = "a\\"//b"; let b = 2;',
        )
        self.assertEqual(
            norm("let c = '/'; let d = '\\''; // tail\n"),
            "let c = '/'; let d = '\\'';",
        )
        self.assertEqual(
            norm('let s = r#"http://x /* y */"#; // t\n'),
            'let s = r#"http://x /* y */"#;',
        )
        self.assertEqual(
            norm('let s = br#"a//b"#; /* nested /* inner */ outer */ x'),
            'let s = br#"a//b"#; x',
        )
        self.assertEqual(
            norm("fn f<'a>(x: &'a str) -> &'a str { x } // c\n"),
            "fn f<'a>(x: &'a str) -> &'a str { x }",
        )
        self.assertEqual(norm('let a = "a  b"; let b = 1;'), 'let a = "a  b"; let b = 1;')

    def test_comment_marker_inside_string_cannot_hide_invalid_edit_and_old_cache_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="anvil-check-lex-") as td:
            root = Path(td)
            f = root / "app.sigil"
            cache = root / "cache.json"
            compiler = default_compiler()
            valid = 'fn main() -> i32 { let s = "http://example"; let y: i32 = 7; y }\n'
            bad = 'fn main() -> i32 { let s = "http://example"; let y: i32 = @; y }\n'

            f.write_text(valid, encoding="utf-8")
            r1 = anvil_check.check_sources([f], compiler, cache, rel_root=root)
            self.assertTrue(r1["ok"], r1)
            self.assertEqual(r1["files_checked"], ["app.sigil"])
            self.assertEqual(r1["total_defs"], 1)
            valid_cache = json.loads(cache.read_text(encoding="utf-8"))

            # Real warm unchanged-source fast path still skips parse/probe/check.
            with patch.object(anvil_check, "extract_definitions", side_effect=AssertionError("should skip parse")), \
                 patch.object(anvil_check, "probe_supports_native_check", side_effect=AssertionError("should skip probe")), \
                 patch.object(anvil_check, "run_anvil_check_on_file", side_effect=AssertionError("should skip check")):
                r_warm = anvil_check.check_sources([f], compiler, cache, rel_root=root)
            self.assertTrue(r_warm["ok"])
            self.assertEqual(r_warm["files_checked"], [])
            self.assertEqual(r_warm["files_skipped"], ["app.sigil"])
            self.assertEqual(r_warm["cached_defs"], 1)

            old_defs = anvil_check.extract_definitions(f, rel_root=root)
            f.write_text(bad, encoding="utf-8")
            new_defs = anvil_check.extract_definitions(f, rel_root=root)
            self.assertNotEqual(old_defs[0].body_hash, new_defs[0].body_hash)

            out = root / "bad.elf"
            full = subprocess.run(
                [str(compiler), str(f), str(out)], capture_output=True, text=True
            )
            self.assertNotEqual(full.returncode, 0)

            # Incremental path reruns the file and fails like the full compiler.
            r_bad_inc = anvil_check.check_sources([f], compiler, cache, rel_root=root)
            self.assertFalse(r_bad_inc["ok"])
            self.assertEqual(r_bad_inc["files_checked"], ["app.sigil"])
            self.assertEqual([e["file"] for e in r_bad_inc["errors"]], ["app.sigil"])

            # Simulate a poisoned pre-v3 cache: matching bad-file hash + old defs.
            # Old schema must fail closed and never hide the invalid source.
            poisoned = dict(valid_cache)
            poisoned["schema_version"] = 2
            poisoned["files"] = {"app.sigil": anvil_check._sha256_file(f)}
            cache.write_text(json.dumps(poisoned), encoding="utf-8")
            r_bad = anvil_check.check_sources([f], compiler, cache, rel_root=root)
            self.assertFalse(r_bad["ok"])
            self.assertEqual(r_bad["files_checked"], ["app.sigil"])
            self.assertEqual([e["file"] for e in r_bad["errors"]], ["app.sigil"])
            r_bad2 = anvil_check.check_sources([f], compiler, cache, rel_root=root)
            self.assertFalse(r_bad2["ok"])
            self.assertEqual(r_bad2["files_checked"], ["app.sigil"])

            # Restoring valid source succeeds and refreshes to current schema.
            f.write_text(valid, encoding="utf-8")
            r_fixed = anvil_check.check_sources([f], compiler, cache, rel_root=root)
            self.assertTrue(r_fixed["ok"], r_fixed)
            self.assertEqual(
                json.loads(cache.read_text(encoding="utf-8"))["schema_version"],
                anvil_check.CACHE_SCHEMA_VERSION,
            )

    def test_fresh_cache_unresolved_call_matches_full_compiler_and_never_hides_failure(self) -> None:
        with tempfile.TemporaryDirectory(prefix="anvil-check-unresolved-") as td:
            root = Path(td)
            f = root / "unresolved.sigil"
            f.write_text("fn main() -> i32 { missing_fn(1) }\n", encoding="utf-8")
            compiler = default_compiler()
            cache = root / "cache.json"

            # Native checking and full compilation must both reject link errors.
            check_proc = subprocess.run(
                [str(compiler), "--check", str(f)], capture_output=True, text=True
            )
            self.assertNotEqual(check_proc.returncode, 0)
            self.assertIn("unresolved symbol", check_proc.stderr)
            out = root / "unresolved.elf"
            full_proc = subprocess.run(
                [str(compiler), str(f), str(out)], capture_output=True, text=True
            )
            self.assertNotEqual(full_proc.returncode, 0)
            self.assertIn("unresolved symbol", full_proc.stderr)

            # Fresh cache: anvil_check must match full compiler and fail closed.
            r1 = anvil_check.check_sources([f], compiler, cache, rel_root=root)
            self.assertFalse(r1["ok"])
            self.assertEqual(r1["files_checked"], ["unresolved.sigil"])
            self.assertEqual([e["file"] for e in r1["errors"]], ["unresolved.sigil"])
            self.assertFalse(cache.exists())
            r2 = anvil_check.check_sources([f], compiler, cache, rel_root=root)
            self.assertFalse(r2["ok"])

            # Warm unchanged-source skip is preserved after a valid check.
            good = root / "good.sigil"
            good.write_text("fn main() -> i32 { 7 }\n", encoding="utf-8")
            good_cache = root / "good_cache.json"
            r_good = anvil_check.check_sources([good], compiler, good_cache, rel_root=root)
            self.assertTrue(r_good["ok"], r_good)
            with patch.object(anvil_check, "probe_supports_native_check", side_effect=AssertionError("should skip probe")), \
                 patch.object(anvil_check, "extract_definitions", side_effect=AssertionError("should skip parse")), \
                 patch.object(anvil_check, "run_anvil_check_on_file", side_effect=AssertionError("should skip check")):
                r_skip = anvil_check.check_sources([good], compiler, good_cache, rel_root=root)
            self.assertTrue(r_skip["ok"])
            self.assertEqual(r_skip["files_checked"], [])

    def test_changed_file_outside_defs_is_rechecked_and_not_laundered(self) -> None:
        with tempfile.TemporaryDirectory(prefix="anvil-check-changed-") as td:
            root = Path(td)
            f = root / "app.sigil"
            cache = root / "cache.json"
            compiler = default_compiler()
            f.write_text("fn main() -> i32 { 7 }\n", encoding="utf-8")
            r1 = anvil_check.check_sources([f], compiler, cache, rel_root=root)
            self.assertTrue(r1["ok"], r1)
            old_hash = json.loads(cache.read_text(encoding="utf-8"))["files"]["app.sigil"]

            # Invalid syntax outside extracted defs still changes file bytes; must recheck.
            f.write_text("fn main() -> i32 { 7 }\nthis is garbage\n", encoding="utf-8")
            r2 = anvil_check.check_sources([f], compiler, cache, rel_root=root)
            self.assertFalse(r2["ok"])
            self.assertEqual(r2["files_checked"], ["app.sigil"])
            self.assertEqual(json.loads(cache.read_text(encoding="utf-8"))["files"]["app.sigil"], old_hash)

            # Restoring the previously checked content is a valid warm hit.
            f.write_text("fn main() -> i32 { 7 }\n", encoding="utf-8")
            r3 = anvil_check.check_sources([f], compiler, cache, rel_root=root)
            self.assertTrue(r3["ok"], r3)


class AnvilCliReliabilityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="anvil-cli-test-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / "app.sigil"
        self.source.write_text("fn main() -> i32 { 7 }\n")
        self.compiler = self.root / "compiler"
        self.compiler.write_text(
            f"#!{sys.executable}\n"
            "import os, sys, time\n"
            "mode = os.environ.get('ANVIL_FIXTURE_MODE', '')\n"
            "probe = '--check' in sys.argv and any(a.endswith('probe.sigil') for a in sys.argv)\n"
            "preflight = '--check' in sys.argv\n"
            "if (mode == 'probe-timeout' and probe) or (mode == 'check-timeout' and preflight and not probe) or (mode == 'compile-timeout' and not preflight): time.sleep(5)\n"
            "if (mode == 'reject-check' and preflight and not probe) or (mode == 'reject-compile' and not preflight):\n"
            "    print('error: fixture source diagnostic', file=sys.stderr); sys.exit(1)\n"
        )
        self.compiler.chmod(0o700)
        self.cache = self.root / "cache"

    def cli(self, *extra, mode="", json_mode=True):
        import os
        env = dict(os.environ, ANVIL_FIXTURE_MODE=mode)
        cmd = [sys.executable, str(TOOLS_DIR / "anvil_check.py"),
               str(self.source), "--compiler", str(self.compiler),
               "--cache-dir", str(self.cache), "--timeout", "1"]
        if json_mode:
            cmd.append("--json")
        return subprocess.run(cmd + list(extra), capture_output=True, text=True,
                              env=env, timeout=15)

    def assert_failure(self, result, code, json_mode):
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stdout + result.stderr)
        if json_mode:
            report = json.loads(result.stdout)
            self.assertFalse(report["ok"])
            self.assertTrue(report["errors"])
            self.assertTrue(all(e.get("stderr") for e in report["errors"]))
        else:
            self.assertTrue((result.stdout + result.stderr).strip())

    def test_probe_retains_its_upper_timeout_bound(self):
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run:
            self.assertTrue(anvil_check.probe_supports_native_check(self.compiler, timeout=120))
        self.assertEqual(run.call_args.kwargs["timeout"], 15)

    def test_missing_files_and_nonexecutable_compiler(self):
        for json_mode in (False, True):
            with self.subTest(json=json_mode):
                self.source.unlink()
                self.assert_failure(self.cli(json_mode=json_mode), 2, json_mode)
                self.source.write_text("fn main() -> i32 { 7 }\n")
                self.compiler.chmod(0o600)
                self.assert_failure(self.cli(json_mode=json_mode), 2, json_mode)
                self.compiler.chmod(0o700)
                self.compiler.unlink()
                self.assert_failure(self.cli(json_mode=json_mode), 2, json_mode)
                self.compiler.write_text(f"#!{sys.executable}\n")
                self.compiler.chmod(0o700)
        self.assertFalse(self.cache.exists())

    def test_timeouts_and_compiler_diagnostics(self):
        for mode, code in (("probe-timeout", 2), ("check-timeout", 2),
                           ("compile-timeout", 2), ("reject-check", 1),
                           ("reject-compile", 1)):
            for json_mode in (False, True):
                with self.subTest(mode=mode, json=json_mode):
                    self.assert_failure(self.cli(mode=mode, json_mode=json_mode), code, json_mode)
                    self.assertFalse(list(self.cache.glob("*.json")))

    def test_success_warm_cache_and_parallel_failure_preservation(self):
        first = self.cli()
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertTrue(json.loads(first.stdout)["ok"])
        cache_file, = self.cache.glob("*.json")
        original = cache_file.read_bytes()
        warm = self.cli()
        self.assertEqual(json.loads(warm.stdout)["files_checked"], [])
        self.assertEqual(cache_file.read_bytes(), original)
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(lambda _: self.cli("--force"), range(12)))
        self.assertTrue(all(r.returncode == 0 and json.loads(r.stdout)["ok"] for r in results))
        original = cache_file.read_bytes()
        self.source.write_text("fn main() -> i32 { 8 }\n")
        self.assert_failure(self.cli(mode="reject-compile"), 1, True)
        self.assert_failure(self.cli(mode="compile-timeout"), 2, True)
        self.assertEqual(cache_file.read_bytes(), original)
        json.loads(original)

    def test_default_selection_and_discovery_failure_do_not_publish(self):
        from contextlib import redirect_stdout, redirect_stderr
        import io
        for json_mode in (False, True):
            args = [str(self.source), "--cache-dir", str(self.cache)]
            if json_mode:
                args.append("--json")
            out, err = io.StringIO(), io.StringIO()
            with patch.object(anvil_check, "default_compiler", side_effect=FileNotFoundError("compiler missing")), \
                 redirect_stdout(out), redirect_stderr(err):
                code = anvil_check.main(args)
            self.assertEqual(code, 2)
            self.assertNotIn("Traceback", out.getvalue() + err.getvalue())
            if json_mode:
                self.assertFalse(json.loads(out.getvalue())["ok"])
        good = self.cli()
        self.assertEqual(good.returncode, 0)
        cache_file, = self.cache.glob("*.json")
        original = cache_file.read_bytes()
        self.source.write_text("fn main() -> i32 { 9 }\n")
        out, err = io.StringIO(), io.StringIO()
        with patch.object(anvil_check, "find_affected_tests", side_effect=OSError("test discovery failed")), \
             redirect_stdout(out), redirect_stderr(err):
            code = anvil_check.main([str(self.source), "--compiler", str(self.compiler),
                                     "--cache-dir", str(self.cache), "--test-dir", str(self.root),
                                     "--json", "--force"])
        self.assertEqual(code, 2)
        self.assertFalse(json.loads(out.getvalue())["ok"])
        self.assertEqual(cache_file.read_bytes(), original)

    def test_bundle_setup_failure_reports_without_publishing(self):
        from contextlib import redirect_stdout, redirect_stderr
        import io
        from mantle_primitives.self_compiler.tools import bundle_sources
        real_run = subprocess.run
        self.cache.mkdir()
        cache_file = self.cache / "self_compiler_check_cache.json"
        original = b'{"previous": "valid"}\n'
        cache_file.write_bytes(original)

        def fail_bundle(cmd, *args, **kwargs):
            if any(str(part).endswith("bundle_sources.py") for part in cmd):
                raise subprocess.CalledProcessError(7, cmd, stderr="bundle setup failed")
            return real_run(cmd, *args, **kwargs)

        for json_mode in (False, True):
            args = ["--self-compiler", "--compiler", str(self.compiler),
                    "--cache-dir", str(self.cache), "--force"]
            if json_mode:
                args.append("--json")
            out, err = io.StringIO(), io.StringIO()
            with patch.object(bundle_sources, "collect_bundle", return_value=[TOOLS_DIR / "anvil_check.py"]), \
                 patch.object(subprocess, "run", side_effect=fail_bundle), \
                 redirect_stdout(out), redirect_stderr(err):
                code = anvil_check.main(args)
            self.assertEqual(code, 2)
            self.assertNotIn("Traceback", out.getvalue() + err.getvalue())
            if json_mode:
                report = json.loads(out.getvalue())
                self.assertFalse(report["ok"])
                self.assertIn("bundle setup failed", report["errors"][0]["stderr"])
            else:
                self.assertIn("bundle setup failed", err.getvalue())
            self.assertEqual(cache_file.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
