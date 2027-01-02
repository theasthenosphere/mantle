#!/usr/bin/env python3
"""Regression checks for preview bundle verification."""
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from verify_test_release import verify

SHA = "a" * 40
FOLDER = "mantle-test-" + SHA[:12] + "-linux-x86_64"


def fixture(root, extra=(), manifest_sha=SHA):
    archive = root / (FOLDER + ".tar.gz")
    with tarfile.open(archive, "w:gz") as tar:
        entries = [(FOLDER + "/RELEASE.json", json.dumps(dict(source_commit=manifest_sha,
                    target="linux-x86_64", status="experimental-test-preview")).encode()),
                   (FOLDER + "/smoke_test.py", b"print('smoke passed')\n"), *extra]
        for name, data in entries:
            member = tarfile.TarInfo(name)
            if isinstance(data, tuple):
                member.type, member.linkname = tarfile.SYMTYPE, data[0]
                tar.addfile(member)
            else:
                member.size = len(data)
                tar.addfile(member, io.BytesIO(data))
    (root / "SHA256SUMS").write_text(f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n")
    return archive


class VerifyTests(unittest.TestCase):
    def test_valid_and_contained_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture(root, [(FOLDER + "/file", b"x"), (FOLDER + "/link", ("file",))])
            result = verify(root, SHA)
            self.assertEqual(result["smoke"], "passed")
            self.assertEqual(result["source_commit"], SHA)

    def test_cli_receipt_is_create_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture(root)
            receipt = root / "VERIFY.json"
            command = [sys.executable, str(Path(__file__).with_name("verify_test_release.py")),
                       "--bundle-dir", str(root), "--commit", SHA, "--receipt", str(receipt)]
            first = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn("Verified", first.stdout)
            original = receipt.read_bytes()
            second = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(second.returncode, 1)
            self.assertIn("Verification failed", second.stderr)
            self.assertEqual(receipt.read_bytes(), original)

    def test_missing_regular_file_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture(root)
            with patch("tarfile.TarFile.extractfile", return_value=None):
                with self.assertRaisesRegex(ValueError, "Missing regular file content"):
                    verify(root, SHA)

    def test_smoke_timeout_and_encoding_options(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture(root)
            timeout = subprocess.TimeoutExpired("smoke_test.py", 120)
            with patch("verify_test_release.subprocess.run", side_effect=timeout) as run:
                with self.assertRaises(subprocess.TimeoutExpired):
                    verify(root, SHA)
                self.assertEqual(run.call_args.kwargs["timeout"], 120)
                self.assertEqual(run.call_args.kwargs["encoding"], "utf-8")
                self.assertEqual(run.call_args.kwargs["errors"], "replace")

    def test_bad_checksum_and_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = fixture(root)
            archive.write_bytes(archive.read_bytes() + b"x")
            with self.assertRaisesRegex(ValueError, "checksum"):
                verify(root, SHA)
            fixture(root, manifest_sha="b"*40)
            with self.assertRaisesRegex(ValueError, "manifest"):
                verify(root, SHA)

    def test_traversal_duplicate_and_escaping_links(self):
        cases = [(FOLDER + "/../escape", b"x"), (FOLDER + "/RELEASE.json", b"x"),
                 (FOLDER + "/link", ("../../outside",))]
        for entry in cases:
            with self.subTest(entry=entry), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                fixture(root, [entry])
                with self.assertRaises(ValueError):
                    verify(root, SHA)

    def test_no_files_beneath_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture(root, [(FOLDER + "/link", (".",)), (FOLDER + "/link/file", b"x")])
            with self.assertRaises(ValueError):
                verify(root, SHA)


if __name__ == "__main__":
    unittest.main()
