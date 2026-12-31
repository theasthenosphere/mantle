#!/usr/bin/env python3
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import ubeloer_build
from ubeloer_build import build, verify


class BuildContracts(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "main.ub").write_text("fn main() -> i64 { 42 }\n")
        self.manifest = self.root / "build.toml"
        self.manifest.write_text('schema_version = 1\nentry = "main.ub"\ninputs = ["main.ub"]\n')

    def test_repeatable_provenance(self):
        a = build(self.manifest, self.root / "a")
        b = build(self.manifest, self.root / "b")
        self.assertEqual((a / "build.json").read_bytes(), (b / "build.json").read_bytes())
        self.assertEqual((a / "program").read_bytes(), (b / "program").read_bytes())
        self.assertEqual(json.loads((a / "build.json").read_text())["target"], "linux-x86_64")

    def test_declared_input_changes_provenance(self):
        dependency = self.root / "data.txt"
        dependency.write_text("first")
        self.manifest.write_text('schema_version = 1\nentry = "main.ub"\ninputs = ["main.ub", "data.txt"]\n')
        a = build(self.manifest, self.root / "a")
        dependency.write_text("second")
        b = build(self.manifest, self.root / "b")
        first = json.loads((a / "build.json").read_text())
        second = json.loads((b / "build.json").read_text())
        self.assertNotEqual(first["inputs"]["data.txt"], second["inputs"]["data.txt"])
        self.assertEqual(first["artifact_sha256"], second["artifact_sha256"])

    def test_failed_compile_does_not_publish(self):
        (self.root / "main.ub").write_text("this is invalid source")
        with self.assertRaises(ValueError):
            build(self.manifest, self.root / "out")
        self.assertFalse((self.root / "out").exists())

    def test_existing_output_preserved(self):
        out = self.root / "out"
        out.mkdir()
        (out / "marker").write_text("keep")
        with self.assertRaises(ValueError):
            build(self.manifest, out)
        self.assertEqual((out / "marker").read_text(), "keep")

    def test_invalid_inputs_do_not_publish(self):
        self.manifest.write_text('schema_version = 1\nentry = "../main.ub"\ninputs = ["../main.ub"]\n')
        with self.assertRaises(ValueError):
            build(self.manifest, self.root / "out")
        self.assertFalse((self.root / "out").exists())

    def test_verify_accepts_valid_release_and_cli(self):
        out = build(self.manifest, self.root / "out")
        record = verify(out, project_root=self.root, check_compiler=True)
        self.assertEqual(record["entry"], "main.ub")
        cli = subprocess.run(
            [sys.executable, str(Path(ubeloer_build.__file__)),
             "--verify", str(out), "--project-root", str(self.root), "--check-compiler"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(cli.returncode, 0, cli.stderr)
        self.assertIn("verified", cli.stdout)

    def test_verify_rejects_tampered_artifact_and_non_elf(self):
        out = build(self.manifest, self.root / "out")
        artifact = out / "program"
        data = bytearray(artifact.read_bytes())
        data[-1] ^= 0xFF
        artifact.write_bytes(bytes(data))
        with self.assertRaisesRegex(ValueError, "Artifact SHA-256"):
            verify(out)
        # Even if build.json digest is updated, non-ELF payload must fail closed.
        artifact.write_bytes(b"not an elf binary")
        record = json.loads((out / "build.json").read_text())
        record["artifact_sha256"] = hashlib.sha256(b"not an elf binary").hexdigest()
        (out / "build.json").write_text(json.dumps(record))
        with self.assertRaisesRegex(ValueError, "ELF64"):
            verify(out)

    def test_verify_rejects_tampered_input_and_compiler_mismatch(self):
        out = build(self.manifest, self.root / "out")
        (self.root / "main.ub").write_text("fn main() -> i64 { 99 }\n")
        with self.assertRaisesRegex(ValueError, "Input SHA-256 mismatch"):
            verify(out, project_root=self.root)
        record = json.loads((out / "build.json").read_text())
        record["compiler_sha256"] = "0" * 64
        (out / "build.json").write_text(json.dumps(record))
        with self.assertRaisesRegex(ValueError, "compiler SHA-256"):
            verify(out, check_compiler=True)

    def test_verify_rejects_schema_traversal_and_bad_cli_flags(self):
        out = build(self.manifest, self.root / "out")
        base_record = json.loads((out / "build.json").read_text())
        for mutated, pattern in (
            ({**base_record, "extra": 1}, "exact provenance schema keys"),
            ({**base_record, "schema_version": True}, "schema_version"),
            ({**base_record, "target": "darwin-arm64"}, "target"),
            ({**base_record, "entry": "missing.ub"}, "entry must be present"),
            ({**base_record, "inputs": {"../escape.ub": "a" * 64}, "entry": "../escape.ub"}, "Invalid input path"),
        ):
            (out / "build.json").write_text(json.dumps(mutated))
            with self.assertRaisesRegex(ValueError, pattern):
                verify(out)
        (out / "build.json").write_text(json.dumps(base_record))
        # Symlink escaping release_dir must fail closed.
        outside = self.root / "outside.json"
        outside.write_text(json.dumps(base_record))
        (out / "build.json").unlink()
        (out / "build.json").symlink_to(outside)
        with self.assertRaisesRegex(ValueError, "build.json"):
            verify(out)
        # Conflicting CLI flags fail closed.
        bad_cli = subprocess.run(
            [sys.executable, str(Path(ubeloer_build.__file__)),
             str(self.manifest), "-o", str(self.root / "out2"), "--verify", str(out)],
            capture_output=True, text=True, timeout=30,
        )
        self.assertNotEqual(bad_cli.returncode, 0)
        self.assertIn("--verify cannot be combined", bad_cli.stderr)

    def test_verify_rejects_noncanonical_compiler_digest(self):
        out = build(self.manifest, self.root / "out_digest")
        record = json.loads((out / "build.json").read_text())
        record["compiler_sha256"] += "\n"
        (out / "build.json").write_text(json.dumps(record))
        with self.assertRaisesRegex(ValueError, "Invalid SHA-256"):
            verify(out)

    def test_verify_rejects_duplicate_provenance_keys(self):
        out = build(self.manifest, self.root / "out_duplicate")
        record_path = out / "build.json"
        record = record_path.read_text()
        record_path.write_text('{"target":"ignored",' + record.lstrip()[1:])
        with self.assertRaisesRegex(ValueError, "Duplicate.*target"):
            verify(out)

    def test_cache_dir_cold_warm_parity_and_skips_compiler_on_hit(self):
        cache_dir = self.root / "cache"
        cold = build(self.manifest, self.root / "cold", cache_dir=cache_dir)
        # Warm hit must not invoke subprocess.run (ubeloer_compile.py) at all.
        with mock.patch.object(
            ubeloer_build.subprocess,
            "run",
            side_effect=AssertionError("warm cache hit should not invoke compiler"),
        ):
            warm = build(self.manifest, self.root / "warm", cache_dir=cache_dir)
        self.assertEqual((cold / "program").read_bytes(), (warm / "program").read_bytes())
        self.assertEqual((cold / "build.json").read_bytes(), (warm / "build.json").read_bytes())
        verify(warm, project_root=self.root, check_compiler=True)
        # Verify CLI --cache-dir also hits cache cleanly.
        cli = subprocess.run(
            [sys.executable, str(Path(ubeloer_build.__file__)),
             str(self.manifest), "-o", str(self.root / "warm_cli"), "--cache-dir", str(cache_dir)],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(cli.returncode, 0, cli.stderr)
        self.assertEqual((cold / "program").read_bytes(), (self.root / "warm_cli" / "program").read_bytes())

    def test_cache_invalidation_on_input_change_and_corrupt_entry_recovery(self):
        cache_dir = self.root / "cache"
        first = build(self.manifest, self.root / "first", cache_dir=cache_dir)
        entries = [p for p in cache_dir.iterdir() if p.is_dir()]
        self.assertEqual(len(entries), 1)
        entry_dir = entries[0]

        # 1. Tamper cached artifact -> must NOT be copied; must rebuild cleanly and repair cache.
        cached_prog = entry_dir / "program"
        bad_bytes = bytearray(cached_prog.read_bytes())
        bad_bytes[-1] ^= 0xFF
        cached_prog.write_bytes(bytes(bad_bytes))
        rebuilt1 = build(self.manifest, self.root / "rebuilt1", cache_dir=cache_dir)
        self.assertEqual((rebuilt1 / "program").read_bytes(), (first / "program").read_bytes())
        verify(rebuilt1, project_root=self.root, check_compiler=True)
        # Repaired cache entry now passes verify().
        verify(entry_dir, project_root=self.root, check_compiler=True)

        # 2. Corrupt cached build.json metadata -> must rebuild cleanly without publishing bad data.
        (entry_dir / "build.json").write_text("{not valid json")
        rebuilt2 = build(self.manifest, self.root / "rebuilt2", cache_dir=cache_dir)
        self.assertEqual((rebuilt2 / "program").read_bytes(), (first / "program").read_bytes())
        verify(rebuilt2, project_root=self.root, check_compiler=True)

        # 3. Modify input -> cache miss, new artifact with distinct exit status & provenance.
        (self.root / "main.ub").write_text("fn main() -> i64 { 77 }\n")
        updated = build(self.manifest, self.root / "updated", cache_dir=cache_dir)
        self.assertNotEqual((updated / "build.json").read_bytes(), (first / "build.json").read_bytes())
        verify(updated, project_root=self.root, check_compiler=True)
        proc = subprocess.run([str(updated / "program")], capture_output=True, timeout=10)
        self.assertEqual(proc.returncode, 77)

    def test_cache_dir_rejects_invalid_paths_and_verify_conflict(self):
        not_a_dir = self.root / "cache_file"
        not_a_dir.write_text("i am a file")
        with self.assertRaisesRegex(ValueError, "not a directory"):
            build(self.manifest, self.root / "out_bad_cache", cache_dir=not_a_dir)
        self.assertFalse((self.root / "out_bad_cache").exists())

        out = build(self.manifest, self.root / "out_ok")
        bad_cli = subprocess.run(
            [sys.executable, str(Path(ubeloer_build.__file__)),
             "--verify", str(out), "--cache-dir", str(self.root / "cache")],
            capture_output=True, text=True, timeout=30,
        )
        self.assertNotEqual(bad_cli.returncode, 0)
        self.assertIn("--verify cannot be combined", bad_cli.stderr)

    def test_cache_key_binds_driver_and_builder_identity(self):
        cache_dir = self.root / "cache"
        first = build(self.manifest, self.root / "drv1", cache_dir=cache_dir)
        # Same driver identity still hits cache without invoking compiler.
        with mock.patch.object(
            ubeloer_build.subprocess,
            "run",
            side_effect=AssertionError("same-driver warm hit should not invoke compiler"),
        ):
            warm = build(self.manifest, self.root / "drv1_warm", cache_dir=cache_dir)
        self.assertEqual((first / "build.json").read_bytes(), (warm / "build.json").read_bytes())

        # Changing compiler driver digest must miss cache and create a distinct key.
        real_run = ubeloer_build.subprocess.run
        with mock.patch.object(ubeloer_build, "_driver_digest", return_value="1" * 64), \
             mock.patch.object(ubeloer_build.subprocess, "run", wraps=real_run) as spy_run:
            second = build(self.manifest, self.root / "drv2", cache_dir=cache_dir)
        self.assertEqual(spy_run.call_count, 1)
        self.assertEqual(len([p for p in cache_dir.iterdir() if p.is_dir()]), 2)
        self.assertEqual((first / "build.json").read_bytes(), (second / "build.json").read_bytes())

        # Changing builder digest must also miss cache and create a distinct key.
        with mock.patch.object(ubeloer_build, "_builder_digest", return_value="2" * 64), \
             mock.patch.object(ubeloer_build.subprocess, "run", wraps=real_run) as spy_run2:
            build(self.manifest, self.root / "drv3", cache_dir=cache_dir)
        self.assertEqual(spy_run2.call_count, 1)
        self.assertEqual(len([p for p in cache_dir.iterdir() if p.is_dir()]), 3)

    def test_cache_post_copy_staging_verification_blocks_race_corruption(self):
        cache_dir = self.root / "cache"
        build(self.manifest, self.root / "seed", cache_dir=cache_dir)
        real_copy2 = ubeloer_build.shutil.copy2

        def _corrupting_copy(src, dst, *args, **kwargs):
            res = real_copy2(src, dst, *args, **kwargs)
            if Path(dst).name == "program":
                # Simulate cache mutation/copy fault AFTER initial cache verification.
                buf = bytearray(Path(dst).read_bytes())
                buf[-1] ^= 0xFF
                Path(dst).write_bytes(bytes(buf))
            return res

        out_race = self.root / "race_out"
        with mock.patch.object(ubeloer_build.shutil, "copy2", side_effect=_corrupting_copy):
            with self.assertRaisesRegex(ValueError, "post-copy verification"):
                build(self.manifest, out_race, cache_dir=cache_dir)
        self.assertFalse(out_race.exists())
        # Corrupt cache entry was evicted so subsequent build recovers cleanly.
        recovered = build(self.manifest, self.root / "recovered", cache_dir=cache_dir)
        verify(recovered, project_root=self.root, check_compiler=True)

    def test_concurrent_cache_publication_preserves_valid_entry_and_readers(self):
        cache_dir = self.root / "cache"
        first = build(self.manifest, self.root / "first", cache_dir=cache_dir)
        entries = [p for p in cache_dir.iterdir() if p.is_dir()]
        self.assertEqual(len(entries), 1)
        entry_dir = entries[0]
        key = entry_dir.name
        dir_ino_before = entry_dir.stat().st_ino
        prog_ino_before = (entry_dir / "program").stat().st_ino
        record = json.loads((first / "build.json").read_text())

        # 1. Forced same-key writer collision must NOT delete or replace the valid entry.
        ubeloer_build._store_cached_release(
            cache_dir.resolve(),
            key,
            first / "program",
            first / "build.json",
            record["entry"],
            record["inputs"],
            record["compiler_sha256"],
        )
        self.assertEqual(entry_dir.stat().st_ino, dir_ino_before)
        self.assertEqual((entry_dir / "program").stat().st_ino, prog_ino_before)
        verify(entry_dir, project_root=self.root, check_compiler=True)

        # 2. Concurrent multi-threaded builds on a fresh cache_dir must all publish
        #    bit-exact verified releases without deleting a valid published entry.
        race_cache = self.root / "race_cache"
        with ThreadPoolExecutor(max_workers=6) as pool:
            futs = [
                pool.submit(build, self.manifest, self.root / f"conc_{i}", race_cache)
                for i in range(6)
            ]
            outs = [f.result() for f in futs]
        expected_prog = (first / "program").read_bytes()
        expected_json = (first / "build.json").read_bytes()
        for out in outs:
            self.assertEqual((out / "program").read_bytes(), expected_prog)
            self.assertEqual((out / "build.json").read_bytes(), expected_json)
            verify(out, project_root=self.root, check_compiler=True)
        race_entries = [p for p in race_cache.iterdir() if p.is_dir()]
        self.assertEqual(len(race_entries), 1)
        verify(race_entries[0], project_root=self.root, check_compiler=True)

    def test_quarantine_preserves_valid_replacement_installed_after_corrupt_check(self):
        # Build a golden valid release to use as the concurrent replacement payload.
        golden = build(self.manifest, self.root / "golden")
        cache_dir = self.root / "cache"
        build(self.manifest, self.root / "seed", cache_dir=cache_dir)
        entries = [p for p in cache_dir.iterdir() if p.is_dir()]
        self.assertEqual(len(entries), 1)
        entry_dir = entries[0]

        def _install_fresh_valid_replacement():
            fresh = self.root / f"fresh_{entry_dir.stat().st_ino if entry_dir.exists() else 0}"
            fresh.mkdir(exist_ok=True)
            (fresh / "program").write_bytes((golden / "program").read_bytes())
            (fresh / "program").chmod(0o755)
            (fresh / "build.json").write_bytes((golden / "build.json").read_bytes())
            old_trash = self.root / f"old_{entry_dir.stat().st_ino if entry_dir.exists() else 0}"
            if entry_dir.exists():
                entry_dir.rename(old_trash)
            fresh.rename(entry_dir)
            return entry_dir.stat().st_ino, (entry_dir / "program").stat().st_ino

        # 1. Corrupt entry -> _try_load_cached_release classifies corrupt -> swap valid replacement
        #    RIGHT BEFORE _quarantine_corrupt_entry runs -> replacement inode must be preserved.
        (entry_dir / "build.json").write_text("{corrupt")
        real_quarantine = ubeloer_build._quarantine_corrupt_entry
        swapped = {}

        def _swap_before_quarantine(*args, **kwargs):
            if not swapped:
                swapped["dir_ino"], swapped["prog_ino"] = _install_fresh_valid_replacement()
            return real_quarantine(*args, **kwargs)

        with mock.patch.object(ubeloer_build, "_quarantine_corrupt_entry", side_effect=_swap_before_quarantine):
            out = build(self.manifest, self.root / "after_swap", cache_dir=cache_dir)
        self.assertTrue(swapped, "forced swap hook should have executed")
        verify(out, project_root=self.root, check_compiler=True)
        self.assertEqual(entry_dir.stat().st_ino, swapped["dir_ino"])
        self.assertEqual((entry_dir / "program").stat().st_ino, swapped["prog_ino"])
        verify(entry_dir, project_root=self.root, check_compiler=True)

        # 2. Staged-copy failure -> valid replacement installed before cleanup -> no bad release
        #    published AND replacement inode/contents remain intact.
        real_copy2 = ubeloer_build.shutil.copy2
        staged_swapped = {}

        def _corrupt_copy_and_swap(src, dst, *args, **kwargs):
            res = real_copy2(src, dst, *args, **kwargs)
            if Path(dst).name == "program":
                buf = bytearray(Path(dst).read_bytes())
                buf[-1] ^= 0xFF
                Path(dst).write_bytes(bytes(buf))
                staged_swapped["dir_ino"], staged_swapped["prog_ino"] = _install_fresh_valid_replacement()
            return res

        bad_out = self.root / "bad_out"
        with mock.patch.object(ubeloer_build.shutil, "copy2", side_effect=_corrupt_copy_and_swap):
            with self.assertRaisesRegex(ValueError, "post-copy verification"):
                build(self.manifest, bad_out, cache_dir=cache_dir)
        self.assertFalse(bad_out.exists())
        self.assertTrue(staged_swapped)
        self.assertEqual(entry_dir.stat().st_ino, staged_swapped["dir_ino"])
        self.assertEqual((entry_dir / "program").stat().st_ino, staged_swapped["prog_ino"])
        verify(entry_dir, project_root=self.root, check_compiler=True)

    def test_cache_hit_enforces_compile_wrapper_guards(self):
        """Cache hits must enforce the same platform, source-size, and executable-compiler
        guards as ubeloer_compile.py enforces on cache misses."""
        cache_dir = self.root / "guard_cache"
        seed = build(self.manifest, self.root / "seed", cache_dir=cache_dir)
        verify(seed, project_root=self.root, check_compiler=True)

        # 1. Non-Linux OS fails closed even with a valid pre-populated cache
        bad_os = self.root / "bad_os"
        with mock.patch.object(ubeloer_build.platform, "system", return_value="Darwin"):
            with self.assertRaisesRegex(ValueError, "Linux x86-64"):
                build(self.manifest, bad_os, cache_dir=cache_dir)
        self.assertFalse(bad_os.exists())

        # 2. Non-x86_64 architecture fails closed even with a valid pre-populated cache
        bad_arch = self.root / "bad_arch"
        with mock.patch.object(ubeloer_build.platform, "machine", return_value="aarch64"):
            with self.assertRaisesRegex(ValueError, "Linux x86-64"):
                build(self.manifest, bad_arch, cache_dir=cache_dir)
        self.assertFalse(bad_arch.exists())

        # 3. Entry source exceeding MAX_SOURCE_BYTES fails closed on cache hit
        bad_size = self.root / "bad_size"
        with mock.patch.object(ubeloer_build.ubeloer_compile, "MAX_SOURCE_BYTES", 4):
            with self.assertRaisesRegex(ValueError, "Source exceeds the native limit"):
                build(self.manifest, bad_size, cache_dir=cache_dir)
        self.assertFalse(bad_size.exists())

        # 4. Non-executable compiler (same bytes/SHA as cached key) fails closed on cache hit
        nonexec_compiler = self.root / "nonexec_compiler"
        nonexec_compiler.write_bytes(ubeloer_build.default_compiler().read_bytes())
        nonexec_compiler.chmod(0o644)
        bad_comp = self.root / "bad_comp"
        with mock.patch.object(ubeloer_build, "default_compiler", return_value=nonexec_compiler):
            with self.assertRaisesRegex(ValueError, "Compiler is missing or not executable"):
                build(self.manifest, bad_comp, cache_dir=cache_dir)
        self.assertFalse(bad_comp.exists())

        # 5. Normal warm cache hit still succeeds without invoking subprocess.run
        warm = self.root / "warm"
        with mock.patch.object(
            ubeloer_build.subprocess, "run", side_effect=AssertionError("expected warm cache hit")
        ):
            build(self.manifest, warm, cache_dir=cache_dir)
        verify(warm, project_root=self.root, check_compiler=True)
        self.assertEqual((warm / "program").read_bytes(), (seed / "program").read_bytes())
        self.assertEqual((warm / "build.json").read_bytes(), (seed / "build.json").read_bytes())

    def test_cache_hit_hashes_default_seed_once_and_preserves_cache_key(self):
        cache_dir = self.root / "single_pass_build_cache"
        seed_out = build(self.manifest, self.root / "seed_out", cache_dir=cache_dir)
        seed_path, _ = ubeloer_build.ubeloer_compile._default_compiler_with_digest()

        digested_paths = []
        real_digest = ubeloer_build.digest

        def spy_digest(path):
            digested_paths.append(Path(path).resolve())
            return real_digest(path)

        warm_out = self.root / "warm_single_pass"
        with mock.patch.object(
            ubeloer_build.ubeloer_compile,
            "_default_compiler_with_digest",
            wraps=ubeloer_build.ubeloer_compile._default_compiler_with_digest,
        ) as spy_seed, mock.patch.object(
            ubeloer_build, "digest", side_effect=spy_digest
        ), mock.patch.object(
            ubeloer_build.subprocess, "run", side_effect=AssertionError("expected warm cache hit")
        ):
            build(self.manifest, warm_out, cache_dir=cache_dir)

        self.assertEqual(spy_seed.call_count, 1)
        self.assertNotIn(seed_path.resolve(), digested_paths)
        verify(warm_out, project_root=self.root, check_compiler=True)
        self.assertEqual((warm_out / "program").read_bytes(), (seed_out / "program").read_bytes())
        self.assertEqual((warm_out / "build.json").read_bytes(), (seed_out / "build.json").read_bytes())

    def test_descriptor_bound_reads_reject_fifo_swaps_for_manifest_input_and_build_json(self):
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
        hang_fifo = self.root / "build_blocking_proof.fifo"
        os.mkfifo(hang_fifo)
        t0 = time.monotonic()
        with self.assertRaises(TimeoutError):
            run_with_timeout(lambda: os.open(str(hang_fifo), os.O_RDONLY), timeout=0.2)
        self.assertLess(time.monotonic() - t0, 2.0)

        real_open = os.open

        # 1. Forced-swap to FIFO on manifest read in build()
        m_path = self.root / "swap_manifest.toml"
        m_path.write_text(self.manifest.read_text())

        def run_swap_manifest():
            swapped = False

            def swap_manifest_on_open(p, flags, *a, **kw):
                nonlocal swapped
                if Path(p) == m_path.resolve() and not swapped:
                    swapped = True
                    m_path.unlink()
                    os.mkfifo(m_path)
                return real_open(p, flags, *a, **kw)

            with mock.patch.object(ubeloer_build.ubeloer_compile.os, "open", side_effect=swap_manifest_on_open):
                build(m_path, self.root / "out_m_fifo")

        with self.assertRaisesRegex(ValueError, "not a regular file"):
            run_with_timeout(run_swap_manifest, timeout=5.0)
        self.assertTrue(os.path.exists(m_path) and not m_path.is_file())

        # 2. Forced-swap to FIFO on declared input digest() in build()
        inp_path = self.root / "main.ub"
        orig_inp = inp_path.read_bytes()

        def run_swap_input():
            swapped = False

            def swap_input_on_open(p, flags, *a, **kw):
                nonlocal swapped
                if Path(p) == inp_path.resolve() and not swapped:
                    swapped = True
                    inp_path.unlink()
                    os.mkfifo(inp_path)
                return real_open(p, flags, *a, **kw)

            with mock.patch.object(ubeloer_build.ubeloer_compile.os, "open", side_effect=swap_input_on_open):
                build(self.manifest, self.root / "out_i_fifo")

        try:
            with self.assertRaisesRegex(ValueError, "not a regular file"):
                run_with_timeout(run_swap_input, timeout=5.0)
            self.assertTrue(os.path.exists(inp_path) and not inp_path.is_file())
        finally:
            if inp_path.exists():
                inp_path.unlink()
            inp_path.write_bytes(orig_inp)

        # 3. Forced-swap to FIFO on build.json read in verify()
        rel_dir = build(self.manifest, self.root / "rel_for_fifo")
        bj_path = (rel_dir / "build.json").resolve()

        def run_swap_bj():
            swapped = False

            def swap_bj_on_open(p, flags, *a, **kw):
                nonlocal swapped
                if Path(p) == bj_path and not swapped:
                    swapped = True
                    bj_path.unlink()
                    os.mkfifo(bj_path)
                return real_open(p, flags, *a, **kw)

            with mock.patch.object(ubeloer_build.ubeloer_compile.os, "open", side_effect=swap_bj_on_open):
                verify(rel_dir)

        with self.assertRaisesRegex(ValueError, "not a regular file"):
            run_with_timeout(run_swap_bj, timeout=5.0)
        self.assertTrue(os.path.exists(bj_path) and not bj_path.is_file())

    def test_deep_json_build_json_rejected_by_cli_verify_and_quarantined_in_cache(self):
        import hashlib

        deep_json = "[" * 10000 + "]" * 10000

        # 1. Actual CLI --verify rejects deeply nested build.json cleanly with no traceback
        rel_dir = build(self.manifest, self.root / "rel_deep_cli")
        baseline_sha = hashlib.sha256((rel_dir / "program").read_bytes()).hexdigest()
        (rel_dir / "build.json").write_text(deep_json, encoding="utf-8")
        res = subprocess.run(
            [sys.executable, str(Path(ubeloer_build.__file__)), "--verify", str(rel_dir)],
            capture_output=True, text=True, timeout=30,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertNotIn("Traceback", res.stderr)
        self.assertIn("Invalid build.json", res.stderr)

        # 2. Poisoned warm build cache entry with deeply nested build.json quarantines and recovers cleanly
        cache_dir = self.root / "deep_build_cache"
        seed_out = build(self.manifest, self.root / "seed_deep", cache_dir=cache_dir)
        self.assertEqual(hashlib.sha256((seed_out / "program").read_bytes()).hexdigest(), baseline_sha)
        entry_dir = next(p for p in cache_dir.iterdir() if p.is_dir() and not p.name.startswith("."))
        (entry_dir / "build.json").write_text(deep_json, encoding="utf-8")

        rec_out = build(self.manifest, self.root / "rec_deep", cache_dir=cache_dir)
        verify(rec_out, project_root=self.root, check_compiler=True)
        self.assertEqual(hashlib.sha256((rec_out / "program").read_bytes()).hexdigest(), baseline_sha)
        self.assertEqual(subprocess.run([str(rec_out / "program")]).returncode, 42)

        # Subsequent run hits the rebuilt cache without invoking subprocess.run
        hit_out = self.root / "hit_deep"
        with mock.patch.object(
            ubeloer_build.subprocess, "run", side_effect=AssertionError("expected warm cache hit")
        ):
            build(self.manifest, hit_out, cache_dir=cache_dir)
        verify(hit_out, project_root=self.root, check_compiler=True)
        self.assertEqual(hashlib.sha256((hit_out / "program").read_bytes()).hexdigest(), baseline_sha)


if __name__ == "__main__":
    unittest.main()
