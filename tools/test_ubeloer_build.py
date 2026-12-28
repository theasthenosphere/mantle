#!/usr/bin/env python3
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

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


if __name__ == "__main__":
    unittest.main()
