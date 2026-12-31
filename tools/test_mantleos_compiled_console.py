#!/usr/bin/env python3
"""Validate the compiled guest fixture without booting a kernel."""
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.probe_mantleos_compiled_console_guest import build_input, check_input
from tools.probe_mantleos_writev_guest import observed_chunks
from ubeloer_primitives.self_compiler.mom.elf_lifter import parse_elf64


class CompiledConsoleTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("clang") and shutil.which("ld"), "requires clang and ld")
    def test_layout_and_corrupted_seed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            commands = []
            elf = build_input(root, commands)
            self.assertEqual(len(commands), 2)
            check_input(elf)
            raw = bytearray(elf.read_bytes())
            image = parse_elf64(bytes(raw))
            data = image.sections_by_name[".data"]
            seed = next(s.st_value for s in image.symbols if s.name == "seed")
            raw[data.sh_offset + seed - data.sh_addr] ^= 1
            bad = root / "corrupt.elf"
            bad.write_bytes(raw)
            with self.assertRaisesRegex(ValueError, "layout"):
                check_input(bad)

    def test_serial_requires_all_three_chunks(self):
        prefix, suffix = b"\n> spawn\n!", b"SP E=04000000"
        self.assertTrue(observed_chunks(prefix + b"OS.32.!" + suffix, (b"OS", b"32", b"!")))
        for output in (b"OS.32.", b"OS.33.!", b"OSX32!", b"OS32!!"):
            self.assertFalse(observed_chunks(prefix + output + suffix, (b"OS", b"32", b"!")))


if __name__ == "__main__":
    unittest.main()
