#!/usr/bin/env python3
"""Independent package integrity, determinism and clean-extraction checks."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from package_test_release import git, package


class TestReleasePackage(unittest.TestCase):
    def test_reproducible_and_relocatable_smoke(self):
        commit = git("rev-parse", "HEAD").decode().strip()
        with tempfile.TemporaryDirectory(prefix="mantle-release-test-") as tmp:
            root = Path(tmp)
            first = package(commit, root / "one")
            second = package(commit, root / "two")
            digest = hashlib.sha256(first.read_bytes()).hexdigest()
            self.assertEqual(digest, hashlib.sha256(second.read_bytes()).hexdigest())
            self.assertEqual((first.parent / "SHA256SUMS").read_text(), (second.parent / "SHA256SUMS").read_text())
            self.assertEqual((first.parent / "SHA256SUMS").read_text(), f"{digest}  {first.name}\n")
            unpack = root / "path with spaces"
            unpack.mkdir()
            subprocess.run(["tar", "-xzf", str(first), "-C", str(unpack)], check=True)
            folder = unpack / first.name.removesuffix(".tar.gz")
            self.assertFalse((folder / "source/.git").exists())
            manifest = json.loads((folder / "RELEASE.json").read_text())
            self.assertEqual(manifest["source_commit"], commit)
            self.assertEqual(manifest["target"], "linux-x86_64")
            self.assertTrue((folder / "source/LICENSE").is_file())
            self.assertTrue((folder / "source/NOTICE").is_file())
            result = subprocess.run([sys.executable, str(folder / "smoke_test.py")], check=True, cwd=root, capture_output=True, text=True)
            self.assertIn("PASS: integrity, pinned seed, hello, module build/provenance, rejection", result.stdout)
            self.assertIn(commit, result.stdout)

    def test_existing_output_is_preserved(self):
        with tempfile.TemporaryDirectory(prefix="mantle-release-existing-") as tmp:
            root = Path(tmp)
            sentinel = root / "preserve.txt"
            sentinel.write_text("unchanged")
            commit = git("rev-parse", "HEAD").decode().strip()
            with self.assertRaises(FileExistsError):
                package(commit, root)
            self.assertEqual(sentinel.read_text(), "unchanged")

    def test_bad_commit_rejected(self):
        with tempfile.TemporaryDirectory(prefix="mantle-release-bad-") as tmp:
            out = Path(tmp) / "output"
            with self.assertRaises(ValueError):
                package("not-a-full-sha", out)
            self.assertFalse(out.exists())


if __name__ == "__main__":
    unittest.main()
