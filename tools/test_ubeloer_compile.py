#!/usr/bin/env python3
"""Regression tests for the production compile wrapper."""
from pathlib import Path
import struct
import json
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ubeloer_compile as compiler


class CompileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.source = self.root / "input.ub"
        self.source.write_text("fn main() -> i32 { 42 }\n")
        self.output = self.root / "program"

    def tearDown(self):
        self.temp.cleanup()

    def cli(self, *args):
        return subprocess.run(
            [sys.executable, str(Path(compiler.__file__)), str(self.source),
             "-o", str(self.output), *map(str, args)],
            capture_output=True, text=True, timeout=30,
        )

    def test_default_seed_compiles_and_runs(self):
        self.assertTrue(compiler.default_compiler().is_file())
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        compiler.validate_linux_elf(self.output)
        self.assertEqual(subprocess.run([str(self.output)]).returncode, 42)

    def test_existing_output_preserved_on_failure(self):
        self.output.write_bytes(b"previous")
        self.assertNotEqual(self.cli().returncode, 0)
        self.assertEqual(self.output.read_bytes(), b"previous")
        fake = self.root / "fake"
        fake.write_text("#!/usr/bin/env python3\nimport pathlib,sys\npathlib.Path(sys.argv[2]).write_bytes(b'not ELF')\n")
        fake.chmod(0o755)
        result = self.cli("--compiler", fake, "--force")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ELF64", result.stderr)
        self.assertEqual(self.output.read_bytes(), b"previous")

    def test_source_limit_and_same_path(self):
        with self.source.open("wb") as f:
            f.truncate(compiler.MAX_SOURCE_BYTES + 1)
        result = self.cli()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("native limit", result.stderr)
        self.assertFalse(self.output.exists())
        self.output = self.source
        result = self.cli("--force")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("differ from the source", result.stderr)

    def test_invalid_program_headers_rejected(self):
        header = struct.pack("<16sHHIQQQIHHHHHH",
            b"\x7fELF\x02\x01\x01" + bytes(9), 2, 62, 1, 0x400000,
            64, 0, 0, 64, 56, 1, 0, 0, 0)
        self.output.write_bytes(header)
        with self.assertRaisesRegex(ValueError, "program header"):
            compiler.validate_linux_elf(self.output)

    def test_seed_checksum_mismatch_and_escape_rejected(self):
        root = self.root / "compiler"
        (root / "tools").mkdir(parents=True)
        (root / "seeds").mkdir()
        (root / "tools/CURRENT_SEED").write_text("seeds/test.seed\n")
        (root / "seeds/test.seed").write_bytes(b"changed")
        (root / "seeds/SHA256SUMS").write_text("0" * 64 + "  test.seed\n")
        with patch.object(compiler, "COMPILER_ROOT", root):
            with self.assertRaisesRegex(ValueError, "checksum"):
                compiler.default_compiler()
            (root / "tools/CURRENT_SEED").write_text("../input.ub\n")
            with self.assertRaisesRegex(ValueError, "Invalid compiler path"):
                compiler.default_compiler()

    def test_wrong_machine_and_nonexecutable_entry_rejected(self):
        ident = b"\x7fELF\x02\x01\x01" + bytes(9)
        def image(machine, flags):
            header = struct.pack("<16sHHIQQQIHHHHHH", ident, 2, machine, 1,
                                 0x400000, 64, 0, 0, 64, 56, 1, 0, 0, 0)
            segment = struct.pack("<IIQQQQQQ", 1, flags, 0, 0x400000, 0, 120, 120, 4096)
            return header + segment
        self.output.write_bytes(image(183, 5))
        with self.assertRaisesRegex(ValueError, "x86-64"):
            compiler.validate_linux_elf(self.output)
        self.output.write_bytes(image(62, 4))
        with self.assertRaisesRegex(ValueError, "executable entry"):
            compiler.validate_linux_elf(self.output)

    def test_json_success_and_input_error(self):
        result = self.cli("--diagnostics-format", "json")
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["status"], "ok")
        self.assertEqual(report["output"], str(self.output))
        self.assertEqual(report["diagnostics"], [])
        self.source.unlink()
        result = self.cli("--diagnostics-format", "json", "--force")
        self.assertNotEqual(result.returncode, 0)
        report = json.loads(result.stdout)
        self.assertEqual(report["diagnostics"][0]["code"], "U1002")
        self.assertIsNone(report["output"])
        self.assertEqual(result.stderr, "")

    def test_json_preserves_native_diagnostics_and_exit(self):
        fake = self.root / "fake"
        fake.write_text("#!/usr/bin/env python3\nimport sys\nprint('trace')\nprint('error[E0308]: type mismatch', file=sys.stderr)\nsys.exit(67)\n")
        fake.chmod(0o755)
        result = self.cli("--compiler", fake, "--diagnostics-format", "json")
        self.assertEqual(result.returncode, 67)
        report = json.loads(result.stdout)
        self.assertEqual(report["diagnostics"][0]["code"], "E0308")
        self.assertEqual(report["compiler_output"]["exit_code"], 67)
        self.assertIn("type mismatch", report["compiler_output"]["stderr"])
        self.assertEqual(report["compiler_output"]["stdout"], "trace\n")
        self.assertFalse(self.output.exists())

    def test_json_timeout_preserves_existing_output(self):
        fake = self.root / "slow"
        fake.write_text("#!/usr/bin/env python3\nimport time\ntime.sleep(3)\n")
        fake.chmod(0o755)
        self.output.write_bytes(b"previous")
        result = self.cli("--compiler", fake, "--timeout", "1", "--force",
                          "--diagnostics-format", "json")
        self.assertNotEqual(result.returncode, 0)
        report = json.loads(result.stdout)
        self.assertEqual(report["diagnostics"][0]["code"], "U2002")
        self.assertEqual(self.output.read_bytes(), b"previous")

    def test_check_and_compile_classify_aggregate_equality_u2101(self):
        fake = self.root / "fake_agg"
        fake.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "print('error: aggregate equality is unsupported at line 4:12', file=sys.stderr)\n"
            "sys.exit(2)\n"
        )
        fake.chmod(0o755)
        for extra, expected_phase in (
            (["--check"], "check"),
            ([], "compile"),
        ):
            result = subprocess.run(
                [sys.executable, str(Path(compiler.__file__)), str(self.source),
                 *([] if extra else ["-o", str(self.output)]),
                 *extra, "--compiler", str(fake), "--diagnostics-format", "json"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(result.returncode, 2)
            report = json.loads(result.stdout)
            diag = report["diagnostics"][0]
            self.assertEqual(diag["code"], "U2101")
            self.assertEqual(diag["phase"], expected_phase)
            self.assertEqual(diag["span"], {"line": 4, "column": 12})
            self.assertFalse(self.output.exists())

    def test_json_extracts_structured_span_formats_and_omits_when_absent(self):
        fake_colon = self.root / "fake_colon"
        fake_colon.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "print('input.ub:7:19: error[E0308]: mismatched types', file=sys.stderr)\n"
            "sys.exit(1)\n"
        )
        fake_colon.chmod(0o755)
        result = self.cli("--compiler", fake_colon, "--diagnostics-format", "json")
        self.assertEqual(result.returncode, 1)
        diag = json.loads(result.stdout)["diagnostics"][0]
        self.assertEqual(diag["code"], "E0308")
        self.assertEqual(diag["span"], {"line": 7, "column": 19})

        fake_nospan = self.root / "fake_nospan"
        fake_nospan.write_text(
            "#!/usr/bin/env python3\n"
            "import sys\n"
            "print('error[E0101]: bare error', file=sys.stderr)\n"
            "sys.exit(1)\n"
        )
        fake_nospan.chmod(0o755)
        result = self.cli("--compiler", fake_nospan, "--diagnostics-format", "json")
        diag = json.loads(result.stdout)["diagnostics"][0]
        self.assertEqual(diag["code"], "E0101")
        self.assertNotIn("span", diag)

    def test_cache_dir_hit_miss_parity_and_invalidation(self):
        import argparse
        import hashlib

        # Uncached baseline: JSON report must omit "cache" key
        uncached = self.cli("--diagnostics-format", "json")
        self.assertEqual(uncached.returncode, 0, uncached.stderr)
        uncached_report = json.loads(uncached.stdout)
        self.assertNotIn("cache", uncached_report)
        uncached_sha = hashlib.sha256(self.output.read_bytes()).hexdigest()
        self.assertEqual(subprocess.run([str(self.output)]).returncode, 42)

        cache_dir = self.root / "cache"
        out_cold = self.root / "prog_cold"
        cold = subprocess.run(
            [sys.executable, str(Path(compiler.__file__)), str(self.source),
             "-o", str(out_cold), "--cache-dir", str(cache_dir), "--diagnostics-format", "json"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(cold.returncode, 0, cold.stderr)
        self.assertEqual(json.loads(cold.stdout)["cache"], "miss")
        self.assertEqual(hashlib.sha256(out_cold.read_bytes()).hexdigest(), uncached_sha)
        entries = [p for p in cache_dir.iterdir() if p.is_dir() and not p.name.startswith(".")]
        self.assertEqual(len(entries), 1)
        self.assertTrue(entries[0].name.startswith("compile-"))

        # Warm hit in-process must not invoke subprocess.run
        out_warm = self.root / "prog_warm"
        args = argparse.Namespace(
            source=self.source, output=out_warm, check=False, timings=False,
            compiler=None, cache_dir=cache_dir, force=False, timeout=180,
        )
        out_info = {"stdout": "", "stderr": "", "exit_code": None}
        cache_info = {}
        with patch.object(compiler.subprocess, "run", side_effect=AssertionError("should not invoke compiler")):
            res = compiler.build(args, out_info, cache_info=cache_info)
        self.assertEqual(res, out_warm)
        self.assertEqual(cache_info["status"], "hit")
        self.assertEqual(out_info["exit_code"], 0)
        self.assertEqual(hashlib.sha256(out_warm.read_bytes()).hexdigest(), uncached_sha)
        self.assertEqual(subprocess.run([str(out_warm)]).returncode, 42)

        # Wrapper digest change invalidates cache
        out_wrap = self.root / "prog_wrap"
        args_wrap = argparse.Namespace(
            source=self.source, output=out_wrap, check=False, timings=False,
            compiler=None, cache_dir=cache_dir, force=False, timeout=180,
        )
        cache_info_wrap = {}
        with patch.object(compiler, "_wrapper_digest", return_value="f" * 64):
            compiler.build(args_wrap, {"stdout": "", "stderr": "", "exit_code": None}, cache_info=cache_info_wrap)
        self.assertEqual(cache_info_wrap["status"], "miss")
        self.assertEqual(hashlib.sha256(out_wrap.read_bytes()).hexdigest(), uncached_sha)

        # Source content change invalidates cache
        self.source.write_text("fn main() -> i32 { 77 }\n")
        out_changed = self.root / "prog_changed"
        changed = subprocess.run(
            [sys.executable, str(Path(compiler.__file__)), str(self.source),
             "-o", str(out_changed), "--cache-dir", str(cache_dir), "--diagnostics-format", "json"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(changed.returncode, 0, changed.stderr)
        self.assertEqual(json.loads(changed.stdout)["cache"], "miss")
        self.assertEqual(subprocess.run([str(out_changed)]).returncode, 77)

        # Distinct compiler binary invalidates cache
        alt_compiler = self.root / "alt_compiler.sh"
        alt_compiler.write_text(
            f"#!/bin/sh\nexec {compiler.default_compiler()} \"$@\"\n"
        )
        alt_compiler.chmod(0o755)
        out_alt = self.root / "prog_alt"
        alt = subprocess.run(
            [sys.executable, str(Path(compiler.__file__)), str(self.source),
             "-o", str(out_alt), "--compiler", str(alt_compiler),
             "--cache-dir", str(cache_dir), "--diagnostics-format", "json"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(alt.returncode, 0, alt.stderr)
        self.assertEqual(json.loads(alt.stdout)["cache"], "miss")
        self.assertEqual(subprocess.run([str(out_alt)]).returncode, 77)

    def test_cache_dir_bypass_on_check_and_timings(self):
        cache_dir = self.root / "cache"
        # Populate cache first
        warm = self.cli("--cache-dir", cache_dir, "--diagnostics-format", "json")
        self.assertEqual(warm.returncode, 0, warm.stderr)
        self.assertEqual(json.loads(warm.stdout)["cache"], "miss")

        # --check bypasses cache
        chk = subprocess.run(
            [sys.executable, str(Path(compiler.__file__)), str(self.source),
             "--check", "--cache-dir", str(cache_dir), "--diagnostics-format", "json"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(chk.returncode, 0, chk.stderr)
        chk_report = json.loads(chk.stdout)
        self.assertEqual(chk_report["output"], "check-ok")
        self.assertEqual(chk_report["cache"], "bypass")

        # --timings bypasses warm cache and preserves real compiler stderr output
        out_t = self.root / "prog_timings"
        timed = subprocess.run(
            [sys.executable, str(Path(compiler.__file__)), str(self.source),
             "-o", str(out_t), "--timings", "--cache-dir", str(cache_dir), "--diagnostics-format", "json"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(timed.returncode, 0, timed.stderr)
        timed_report = json.loads(timed.stdout)
        self.assertEqual(timed_report["cache"], "bypass")
        self.assertTrue(timed_report["compiler_output"]["stderr"].strip())

    def test_cache_dir_preflight_guard_parity_on_warm_hit(self):
        import argparse

        cache_dir = self.root / "cache"
        warm = self.cli("--cache-dir", cache_dir, "--diagnostics-format", "json")
        self.assertEqual(warm.returncode, 0, warm.stderr)

        # Existing output without --force still rejected on warm cache hit
        self.output.write_bytes(b"keep-me")
        no_force = self.cli("--cache-dir", cache_dir, "--diagnostics-format", "json")
        self.assertNotEqual(no_force.returncode, 0)
        self.assertEqual(json.loads(no_force.stdout)["diagnostics"][0]["code"], "U1004")
        self.assertEqual(self.output.read_bytes(), b"keep-me")

        # Non-Linux platform fails closed before cache lookup
        args_plat = argparse.Namespace(
            source=self.source, output=self.root / "out_plat", check=False, timings=False,
            compiler=None, cache_dir=cache_dir, force=False, timeout=180,
        )
        with patch.object(compiler.platform, "system", return_value="Darwin"):
            with self.assertRaises(compiler.BuildError) as ctx:
                compiler.build(args_plat, {"stdout": "", "stderr": "", "exit_code": None})
        self.assertEqual(ctx.exception.code, "U1001")

        # Non-executable compiler fails closed before cache lookup
        bad_comp = self.root / "nonexec"
        bad_comp.write_bytes(b"#!/bin/sh\n")
        bad_comp.chmod(0o644)
        res_comp = subprocess.run(
            [sys.executable, str(Path(compiler.__file__)), str(self.source),
             "-o", str(self.root / "out_badcomp"), "--compiler", str(bad_comp),
             "--cache-dir", str(cache_dir), "--diagnostics-format", "json"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertNotEqual(res_comp.returncode, 0)
        self.assertEqual(json.loads(res_comp.stdout)["diagnostics"][0]["code"], "U1005")

        # Cache path pointing to a regular file fails closed with U1006
        bad_cache = self.root / "cache_is_file"
        bad_cache.write_text("not a dir")
        res_cdir = subprocess.run(
            [sys.executable, str(Path(compiler.__file__)), str(self.source),
             "-o", str(self.root / "out_badcdir"), "--cache-dir", str(bad_cache),
             "--diagnostics-format", "json"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertNotEqual(res_cdir.returncode, 0)
        self.assertEqual(json.loads(res_cdir.stdout)["diagnostics"][0]["code"], "U1006")

    def test_cache_dir_corrupt_artifact_and_meta_recovery(self):
        cache_dir = self.root / "cache"
        first = self.cli("--cache-dir", cache_dir, "--diagnostics-format", "json")
        self.assertEqual(first.returncode, 0, first.stderr)
        entry_dir = next(p for p in cache_dir.iterdir() if p.is_dir() and p.name.startswith("compile-"))

        # Corrupt cached binary -> quarantine + recompile + heal
        (entry_dir / "program").write_bytes(b"corrupted-elf")
        out2 = self.root / "prog2"
        rec1 = subprocess.run(
            [sys.executable, str(Path(compiler.__file__)), str(self.source),
             "-o", str(out2), "--cache-dir", str(cache_dir), "--diagnostics-format", "json"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(rec1.returncode, 0, rec1.stderr)
        self.assertEqual(json.loads(rec1.stdout)["cache"], "miss")
        self.assertEqual(subprocess.run([str(out2)]).returncode, 42)

        # Corrupt meta.json -> quarantine + recompile + heal -> subsequent hit
        entry_dir = next(p for p in cache_dir.iterdir() if p.is_dir() and p.name.startswith("compile-"))
        (entry_dir / "meta.json").write_text('{"bad": true}\n')
        out3 = self.root / "prog3"
        rec2 = subprocess.run(
            [sys.executable, str(Path(compiler.__file__)), str(self.source),
             "-o", str(out3), "--cache-dir", str(cache_dir), "--diagnostics-format", "json"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(rec2.returncode, 0, rec2.stderr)
        self.assertEqual(json.loads(rec2.stdout)["cache"], "miss")

        out4 = self.root / "prog4"
        healed = subprocess.run(
            [sys.executable, str(Path(compiler.__file__)), str(self.source),
             "-o", str(out4), "--cache-dir", str(cache_dir), "--diagnostics-format", "json"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(healed.returncode, 0, healed.stderr)
        self.assertEqual(json.loads(healed.stdout)["cache"], "hit")
        self.assertEqual(subprocess.run([str(out4)]).returncode, 42)

    def test_cache_dir_forced_swap_quarantine_preserves_valid_replacement(self):
        import argparse
        import os
        import shutil

        cache_dir = self.root / "cache"
        first = self.cli("--cache-dir", cache_dir, "--diagnostics-format", "json")
        self.assertEqual(first.returncode, 0, first.stderr)
        entry_dir = next(p for p in cache_dir.iterdir() if p.is_dir() and p.name.startswith("compile-"))
        entry_name = entry_dir.name

        # Save a valid copy outside cache_dir
        valid_backup = self.root / "valid_entry_backup"
        shutil.copytree(entry_dir, valid_backup)
        seed = compiler.default_compiler()
        identity = compiler._cache_identity(
            compiler._digest(self.source), compiler._digest(seed), compiler._wrapper_digest()
        )

        # 1. Forced swap on load quarantine: replace corrupt entry with valid_replacement before quarantine executes
        (entry_dir / "program").write_bytes(b"corrupt")
        bad_ino = os.lstat(entry_dir).st_ino
        replacement = cache_dir / ".replacement_load"
        shutil.copytree(valid_backup, replacement)
        good_ino = os.lstat(replacement).st_ino
        shutil.rmtree(entry_dir)
        replacement.rename(entry_dir)
        compiler._quarantine_corrupt_entry(cache_dir.resolve(), entry_name, bad_ino, identity)
        self.assertTrue(entry_dir.is_dir())
        self.assertEqual(os.lstat(entry_dir).st_ino, good_ino)
        self.assertTrue(compiler._is_valid_cached_entry(cache_dir.resolve(), entry_dir, identity))

        # 2. Forced swap on staged post-copy failure: simulate copy corruption + concurrent valid swap
        real_copy2 = compiler.shutil.copy2
        swapped_ino = None

        def corrupting_copy2(src_p, dst_p, *a, **kw):
            nonlocal swapped_ino
            if Path(dst_p).name == "program" and Path(src_p).parent == entry_dir.resolve():
                # Simulate another writer replacing entry_dir with a fresh valid inode during copy
                repl = cache_dir / ".replacement_stage"
                shutil.copytree(valid_backup, repl)
                swapped_ino = os.lstat(repl).st_ino
                shutil.rmtree(entry_dir)
                repl.rename(entry_dir)
                Path(dst_p).write_bytes(b"corrupted-during-copy")
                return dst_p
            return real_copy2(src_p, dst_p, *a, **kw)

        out_stage = self.root / "prog_stage_swap"
        args_stage = argparse.Namespace(
            source=self.source, output=out_stage, check=False, timings=False,
            compiler=None, cache_dir=cache_dir, force=False, timeout=180,
        )
        cache_info_stage = {}
        with patch.object(compiler.shutil, "copy2", side_effect=corrupting_copy2):
            compiler.build(args_stage, {"stdout": "", "stderr": "", "exit_code": None}, cache_info=cache_info_stage)
        self.assertIsNotNone(swapped_ino)
        self.assertEqual(cache_info_stage["status"], "miss")
        self.assertEqual(os.lstat(entry_dir).st_ino, swapped_ino)
        self.assertEqual(subprocess.run([str(out_stage)]).returncode, 42)

    def test_cache_dir_concurrent_multi_writer_race(self):
        import concurrent.futures
        import hashlib

        cache_dir = self.root / "concurrent_cache"

        def worker(idx):
            out_p = self.root / f"conc_{idx}"
            proc = subprocess.run(
                [sys.executable, str(Path(compiler.__file__)), str(self.source),
                 "-o", str(out_p), "--cache-dir", str(cache_dir), "--diagnostics-format", "json"],
                capture_output=True, text=True, timeout=30,
            )
            return proc.returncode, proc.stdout, proc.stderr, out_p

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(worker, range(6)))

        hashes = set()
        for rc, stdout, stderr, out_p in results:
            self.assertEqual(rc, 0, stderr)
            rep = json.loads(stdout)
            self.assertIn(rep["cache"], ("hit", "miss"))
            hashes.add(hashlib.sha256(out_p.read_bytes()).hexdigest())
            self.assertEqual(subprocess.run([str(out_p)]).returncode, 42)
        self.assertEqual(len(hashes), 1)

    def test_cache_hit_hashes_default_seed_once_and_preserves_cache_key(self):
        import argparse
        import hashlib

        seed_path, seed_digest = compiler._default_compiler_with_digest()
        self.assertEqual(seed_path, compiler.default_compiler())
        self.assertEqual(seed_digest, hashlib.sha256(seed_path.read_bytes()).hexdigest())

        cache_dir = self.root / "single_pass_cache"
        first = self.cli("--cache-dir", cache_dir, "--diagnostics-format", "json")
        self.assertEqual(first.returncode, 0, first.stderr)
        expected_identity = compiler._cache_identity(
            compiler._digest(self.source), seed_digest, compiler._wrapper_digest()
        )
        expected_entry = compiler._cache_entry_name(expected_identity)
        self.assertTrue((cache_dir / expected_entry).is_dir())

        out_warm = self.root / "prog_single_pass"
        args = argparse.Namespace(
            source=self.source, output=out_warm, check=False, timings=False,
            compiler=None, cache_dir=cache_dir, force=False, timeout=180,
        )
        cache_info = {}
        digested_paths = []
        real_digest = compiler._digest

        def spy_digest(path):
            digested_paths.append(Path(path).resolve())
            return real_digest(path)

        with patch.object(
            compiler, "_default_compiler_with_digest", wraps=compiler._default_compiler_with_digest
        ) as spy_seed, patch.object(compiler, "_digest", side_effect=spy_digest):
            compiler.build(args, {"stdout": "", "stderr": "", "exit_code": None}, cache_info=cache_info)

        self.assertEqual(cache_info["status"], "hit")
        self.assertEqual(spy_seed.call_count, 1)
        self.assertNotIn(seed_path.resolve(), digested_paths)
        self.assertEqual(subprocess.run([str(out_warm)]).returncode, 42)

    def test_descriptor_bound_reads_reject_fifo_swaps_and_close_fd_on_fdopen_error(self):
        import argparse
        import multiprocessing
        import os
        import time

        def run_with_timeout(fn, timeout=5.0):
            ctx = multiprocessing.get_context("fork")
            parent_conn, child_conn = ctx.Pipe(duplex=False)

            def _worker():
                try:
                    res = fn()
                    child_conn.send(("ok", res))
                except BaseException as exc:
                    child_conn.send(("err", type(exc), str(exc)))
                finally:
                    child_conn.close()

            proc = ctx.Process(target=_worker)
            proc.start()
            child_conn.close()
            try:
                proc.join(timeout)
                if proc.is_alive():
                    proc.terminate()
                    proc.join(0.5)
                    if proc.is_alive():
                        proc.kill()
                        proc.join(1.0)
                    raise TimeoutError(f"isolated worker exceeded {timeout}s timeout")
                if not parent_conn.poll(0.1):
                    raise RuntimeError(f"isolated worker exited with code {proc.exitcode} without result")
                kind, *payload = parent_conn.recv()
                if kind == "ok":
                    return payload[0]
                exc_type, exc_msg = payload
                raise exc_type(exc_msg)
            finally:
                parent_conn.close()
                if proc.is_alive():
                    proc.kill()
                    proc.join(1.0)

        # 0. Meta-proof: deliberate blocking FIFO open (without O_NONBLOCK) is terminated within deadline
        hang_fifo = self.root / "blocking_proof.fifo"
        os.mkfifo(hang_fifo)
        t0 = time.monotonic()
        with self.assertRaises(TimeoutError):
            run_with_timeout(lambda: os.open(str(hang_fifo), os.O_RDONLY), timeout=0.2)
        self.assertLess(time.monotonic() - t0, 2.0)

        # 1. Valid symlink to a regular source file works cleanly with --cache-dir
        cache_dir = self.root / "sym_cache"
        sym_src = self.root / "sym_input.ub"
        sym_src.symlink_to(self.source)
        out_sym = self.root / "prog_sym"
        r_sym = subprocess.run(
            [sys.executable, str(Path(compiler.__file__)), str(sym_src),
             "-o", str(out_sym), "--cache-dir", str(cache_dir), "--diagnostics-format", "json"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(r_sym.returncode, 0, r_sym.stderr or r_sym.stdout)
        self.assertEqual(subprocess.run([str(out_sym)]).returncode, 42)

        # 2. Forced-swap to FIFO on os.open for source file in cached build() fails closed without hanging
        real_open = os.open
        swap_src = self.root / "swap_src.ub"
        swap_src.write_text("fn main() -> i32 { 42 }\n")

        def run_swap_src():
            swapped = False

            def swap_src_on_open(p, flags, *a, **kw):
                nonlocal swapped
                if Path(p) == swap_src.resolve() and not swapped:
                    swapped = True
                    swap_src.unlink()
                    os.mkfifo(swap_src)
                return real_open(p, flags, *a, **kw)

            args_swap = argparse.Namespace(
                source=swap_src, output=self.root / "out_swap", check=False, timings=False,
                compiler=None, cache_dir=cache_dir, force=False, timeout=180,
            )
            with patch.object(compiler.os, "open", side_effect=swap_src_on_open):
                compiler.build(args_swap, {"stdout": "", "stderr": "", "exit_code": None})

        with self.assertRaisesRegex(ValueError, "not a regular file"):
            run_with_timeout(run_swap_src, timeout=5.0)
        self.assertTrue(os.path.exists(swap_src) and not swap_src.is_file())

        # 3. Forced-swap to FIFO on os.open for default seed inside _default_compiler_with_digest()
        fake_root = self.root / "fake_compiler_root"
        (fake_root / "tools").mkdir(parents=True)
        (fake_root / "seeds").mkdir()
        (fake_root / "tools/CURRENT_SEED").write_text("seeds/fake.seed\n")
        fake_seed = fake_root / "seeds/fake.seed"
        fake_seed.write_bytes(b"seed-bytes")
        (fake_root / "seeds/SHA256SUMS").write_text(
            f"{compiler._digest_regular_file(fake_seed)}  fake.seed\n"
        )

        def run_swap_seed():
            swapped = False

            def swap_seed_on_open(p, flags, *a, **kw):
                nonlocal swapped
                if Path(p) == fake_seed.resolve() and not swapped:
                    swapped = True
                    fake_seed.unlink()
                    os.mkfifo(fake_seed)
                return real_open(p, flags, *a, **kw)

            with patch.object(compiler, "COMPILER_ROOT", fake_root), patch.object(
                compiler.os, "open", side_effect=swap_seed_on_open
            ):
                compiler._default_compiler_with_digest()

        with self.assertRaisesRegex(ValueError, "not a regular file"):
            run_with_timeout(run_swap_seed, timeout=5.0)
        self.assertTrue(os.path.exists(fake_seed) and not fake_seed.is_file())

        # 4. Ownership-transfer failure in os.fdopen closes the opened fd cleanly
        opened_fds = []
        closed_fds = []
        real_close = os.close

        def track_open(p, flags, *a, **kw):
            fd = real_open(p, flags, *a, **kw)
            opened_fds.append(fd)
            return fd

        def track_close(fd):
            closed_fds.append(fd)
            return real_close(fd)

        with patch.object(compiler.os, "open", side_effect=track_open), patch.object(
            compiler.os, "close", side_effect=track_close
        ), patch.object(compiler.os, "fdopen", side_effect=OSError("simulated fdopen failure")):
            with self.assertRaisesRegex(OSError, "simulated fdopen failure"):
                compiler._read_regular_bytes(self.source)
        self.assertEqual(len(opened_fds), 1)
        self.assertEqual(closed_fds, opened_fds)

    def test_cache_dir_deep_json_meta_recovers_cleanly(self):
        import hashlib

        cache_dir = self.root / "deep_json_cache"
        first = self.cli("--cache-dir", cache_dir, "--diagnostics-format", "json")
        self.assertEqual(first.returncode, 0, first.stderr)
        baseline_sha = hashlib.sha256(self.output.read_bytes()).hexdigest()

        entry_dir = next(p for p in cache_dir.iterdir() if p.is_dir() and p.name.startswith("compile-"))
        (entry_dir / "meta.json").write_text("[" * 10000 + "]" * 10000, encoding="utf-8")

        out_rec = self.root / "prog_deep_rec"
        rec = subprocess.run(
            [sys.executable, str(Path(compiler.__file__)), str(self.source),
             "-o", str(out_rec), "--cache-dir", str(cache_dir), "--diagnostics-format", "json"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(rec.returncode, 0, rec.stderr)
        self.assertNotIn("Traceback", rec.stderr)
        self.assertEqual(json.loads(rec.stdout)["cache"], "miss")
        self.assertEqual(hashlib.sha256(out_rec.read_bytes()).hexdigest(), baseline_sha)
        self.assertEqual(subprocess.run([str(out_rec)]).returncode, 42)

        # Subsequent run hits the rebuilt cache cleanly
        out_hit = self.root / "prog_deep_hit"
        hit = subprocess.run(
            [sys.executable, str(Path(compiler.__file__)), str(self.source),
             "-o", str(out_hit), "--cache-dir", str(cache_dir), "--diagnostics-format", "json"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(hit.returncode, 0, hit.stderr)
        self.assertEqual(json.loads(hit.stdout)["cache"], "hit")
        self.assertEqual(hashlib.sha256(out_hit.read_bytes()).hexdigest(), baseline_sha)
        self.assertEqual(subprocess.run([str(out_hit)]).returncode, 42)

    def test_open_regular_file_fails_closed_when_o_nonblock_unavailable(self):
        import contextlib
        import io
        import os
        from unittest.mock import patch

        with patch.object(compiler.os, "O_NONBLOCK", None), patch.object(
            compiler.os, "open", side_effect=AssertionError("os.open must not be called without O_NONBLOCK")
        ):
            with self.assertRaisesRegex(OSError, "O_NONBLOCK"):
                compiler._read_regular_bytes(self.source)

            buf = io.StringIO()
            with patch.object(
                sys,
                "argv",
                ["ubeloer_compile.py", str(self.source), "-o", str(self.root / "out_noblock"),
                 "--diagnostics-format", "json"],
            ), contextlib.redirect_stdout(buf):
                rc = compiler.main()
            self.assertEqual(rc, 1)
            rep = json.loads(buf.getvalue())
            self.assertEqual(rep["status"], "error")
            self.assertEqual(rep["diagnostics"][0]["code"], "U1005")
            self.assertIn("O_NONBLOCK", rep["diagnostics"][0]["message"])

        # Also verify when attribute is absent on a minimal os facade
        class _OsWithoutNonblock:
            fspath = staticmethod(os.fspath)
            O_RDONLY = os.O_RDONLY
            O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

            @staticmethod
            def open(*_a, **_kw):
                raise AssertionError("os.open must not be called without O_NONBLOCK")

        with patch.object(compiler, "os", _OsWithoutNonblock):
            with self.assertRaisesRegex(OSError, "O_NONBLOCK"):
                compiler._read_regular_bytes(self.source)


if __name__ == "__main__":
    unittest.main()
