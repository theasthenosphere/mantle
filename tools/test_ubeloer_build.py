#!/usr/bin/env python3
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


if __name__ == "__main__":
    unittest.main()
