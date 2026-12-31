#!/usr/bin/env python3
"""Regression checks for preview bundle verification."""
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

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
