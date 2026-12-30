"""Tests for the guest gate's drop-in input path. No QEMU is required."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools import test_mantleos_binary_vertical as gate
from ubeloer_primitives.self_compiler.mom.pe_lifter import build_minimal_pe32plus


class DropinGuestTests(unittest.TestCase):
    def process_fixture(self, root):
        assembly = root / "start.S"
        binary = root / "input.elf"
        assembly.write_text(".global _start\n.type _start,@function\n_start:\n"
                            "mov $60,%eax\nxor %edi,%edi\nsyscall\n")
        subprocess.run(["clang", "-nostdlib", "-static", "-Wl,-e,_start",
                        str(assembly), "-o", str(binary)], check=True, timeout=30)
        return binary

    def test_oversized_input_rejected_before_snapshot(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = root / "large.bin"
            with source.open("wb") as f:
                f.truncate(64 * 1024 * 1024 + 1)
            out = root / "out"
            out.mkdir()
            with self.assertRaisesRegex(ValueError, "exceeds maximum size"):
                gate.materialize_guest_input(source, "main", [], None, out)
            self.assertEqual(list(out.iterdir()), [])

    def test_fifo_rejected_without_waiting_for_writer(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            os.mkfifo(root / "input")
            (root / "out").mkdir()
            # Run in a child so a regression cannot hang the test runner.
            code = """
from pathlib import Path
import sys
from tools.test_mantleos_binary_vertical import materialize_guest_input
root = Path(sys.argv[1])
try:
    materialize_guest_input(root / 'input', 'main', [], None, root / 'out')
except ValueError as exc:
    if 'regular file' not in str(exc):
        raise
else:
    raise SystemExit('FIFO accepted')
"""
            subprocess.run([sys.executable, "-c", code, td], cwd=gate.ROOT, check=True, timeout=5)
            self.assertEqual(list((root / "out").iterdir()), [])

    def test_pe_snapshot_and_artifact_provenance(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = root / "input.dll"
            data = build_minimal_pe32plus(bytes.fromhex("b8 2a 00 00 00 c3"),
                                          exports={"_entry": 0}, entry_offset=0)
            source.write_bytes(data)
            out = root / "out"
            out.mkdir()
            artifact, provenance = gate.materialize_guest_input(source, "_entry", [], None, out)
            self.assertIsNotNone(artifact, provenance)
            self.assertEqual(source.read_bytes(), data)
            self.assertEqual((out / "dropped-in.bin").read_bytes(), data)
            self.assertEqual(provenance["input_sha256"], hashlib.sha256(data).hexdigest())
            self.assertTrue(gate.validate_elf_admission(artifact.read_bytes())["note_ok"])

    def test_invalid_binary_fails_without_publishing_artifact(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = root / "bad.bin"
            source.write_bytes(b"not an executable")
            out = root / "out"
            out.mkdir()
            artifact, result = gate.materialize_guest_input(source, "main", [], None, out)
            self.assertIsNone(artifact)
            self.assertNotEqual(result["materialize_exit"], 0)
            self.assertFalse((out / "dropped-in.elf").exists())
            self.assertEqual(source.read_bytes(), b"not an executable")

    def test_existing_snapshot_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = root / "input.bin"
            source.write_bytes(b"input")
            out = root / "out"
            out.mkdir()
            snapshot = out / "dropped-in.bin"
            snapshot.write_bytes(b"sentinel")
            with self.assertRaises(FileExistsError):
                gate.materialize_guest_input(source, "main", [], None, out)
            self.assertEqual(snapshot.read_bytes(), b"sentinel")

    @unittest.skipUnless(shutil.which("clang"), "clang required for static ELF fixture")
    def test_execfn_forwarded_and_recorded(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = self.process_fixture(root)
            out = root / "out"
            out.mkdir()
            artifact, provenance = gate.materialize_guest_input(
                source, "_start", [], None, out, ["fixture"], None, True, False, "/bin/example")
            self.assertIsNotNone(artifact, provenance)
            self.assertEqual(provenance["process_execfn"], "/bin/example")
            materialized = json.loads((out / "dropin-materialize.log").read_text())
            self.assertEqual(materialized["process_execfn"], "/bin/example")

    @unittest.skipUnless(shutil.which("clang"), "clang required for static ELF fixture")
    def test_invalid_execfn_does_not_publish(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = self.process_fixture(root)
            out = root / "out"
            out.mkdir()
            artifact, result = gate.materialize_guest_input(
                source, "_start", [], None, out, ["fixture"], None, True, False, "x" * 65)
            self.assertIsNone(artifact)
            self.assertNotEqual(result["materialize_exit"], 0)
            self.assertFalse((out / "dropped-in.elf").exists())

    @unittest.skipUnless(shutil.which("clang"), "clang required for static ELF fixture")
    def test_random_forwarded_and_recorded(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            source = self.process_fixture(root)
            out = root / "out"
            out.mkdir()
            value = "00112233445566778899AABBCCDDEEFF"
            artifact, provenance = gate.materialize_guest_input(
                source, "_start", [], None, out, ["fixture"], None, True, False, None, value)
            self.assertIsNotNone(artifact, provenance)
            self.assertEqual(provenance["process_random_hex"], value.lower())
            materialized = json.loads((out / "dropin-materialize.log").read_text())
            self.assertEqual(materialized["process_random_hex"], value.lower())

    def test_random_hex_is_exact(self):
        for value in ("", "0" * 31, "0" * 33, "g" * 32, "00 " * 16):
            with self.subTest(value=value), self.assertRaises(ValueError):
                gate._parse_process_random_hex(value)
        self.assertEqual(gate._parse_process_random_hex("00" * 16), bytes(16))

    def test_cli_rejects_conflicting_inputs(self):
        proc = subprocess.run([sys.executable, str(gate.ROOT / "tools/test_mantleos_binary_vertical.py"),
                               "--artifact", "a", "--input-binary", "b", "--input-entry", "main"],
                              capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not allowed", proc.stderr)

    def test_process_start_options_require_binary_and_argv(self):
        gate_path = str(gate.ROOT / "tools/test_mantleos_binary_vertical.py")
        cases = [
            (["--artifact", "a", "--input-process-arg=app"], "require --input-binary"),
            (["--input-binary", "a", "--input-entry", "_start", "--input-process-env=K=V"],
             "requires --input-process-arg"),
            (["--input-binary", "a", "--input-entry", "_start", "--input-process-arg=app", "--input-arg=1"],
             "cannot be combined"),
            (["--artifact", "a", "--input-process-auxv"], "require --input-binary"),
            (["--artifact", "a", "--input-process-execfn=/bin/app"], "require --input-binary"),
            (["--artifact", "a", "--input-process-random-hex=" + "00" * 16], "require --input-binary"),
            (["--input-binary", "a", "--input-entry", "_start", "--input-process-arg=app",
              "--input-process-random-hex=" + "00" * 16], "requires --input-process-auxv"),
            (["--input-binary", "a", "--input-entry", "_start", "--input-process-arg=app",
              "--input-process-auxv", "--input-process-random-hex=xyz"], "exactly 32 hexadecimal digits"),
            (["--input-binary", "a", "--input-entry", "_start", "--input-process-arg=app",
              "--input-process-execfn=/bin/app"], "requires --input-process-auxv"),
            (["--input-binary", "a", "--input-entry", "_start", "--input-process-auxv"],
             "requires --input-process-arg"),
            (["--input-binary", "a", "--input-entry", "_start", "--input-process-arg=app",
              "--input-process-image-auxv"], "requires --input-process-auxv"),
        ]
        for args, message in cases:
            with self.subTest(args=args):
                proc = subprocess.run([sys.executable, gate_path, *args], capture_output=True,
                                      text=True, timeout=10)
                self.assertEqual(proc.returncode, 2)
                self.assertIn(message, proc.stderr)


if __name__ == "__main__":
    unittest.main()
