import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import elf_strip as elf


class StripTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.work = Path(cls.tmp.name)
        cls.exe = cls.work / 'app'
        subprocess.run(['gcc', '-g', '-O2', '-fno-pie', '-no-pie', str(HERE / 'fixture.c'),
                        '-o', str(cls.exe)], check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_roundtrip_and_no_overwrite(self):
        out = self.work / 'stripped'
        original = self.exe.read_bytes()
        report = elf.optimize(self.exe, out)
        self.assertGreater(report['saved_bytes'], 0)
        self.assertEqual(original, self.exe.read_bytes())
        self.assertFalse(any(n.startswith('.debug') for n in elf.parse(out.read_bytes())['names']))
        elf.verify(original, out.read_bytes())
        self.assertEqual(os.stat(self.exe).st_mode & 0o777, os.stat(out).st_mode & 0o777)
        with self.assertRaises(ValueError):
            elf.optimize(self.exe, out)

    def test_reject_formats_and_truncation(self):
        original = self.exe.read_bytes()
        for data in (b'', b'not an ELF', original[:63], original[:100],
                     original[:4] + b'\x01' + original[5:]):
            with self.subTest(length=len(data)), self.assertRaises(ValueError):
                elf.parse(data)
        for offset, fmt, value in [(16, '<H', 3), (18, '<H', 183),
                                    (40, '<Q', 2**64 - 1), (60, '<H', 0)]:
            data = bytearray(original)
            struct.pack_into(fmt, data, offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                elf.parse(bytes(data))

    def test_reject_invalid_load_alignment(self):
        original = self.exe.read_bytes()
        phoff = struct.unpack_from('<Q', original, 32)[0]
        segments = elf.parse(original)['segments']
        index = next(i for i, p in enumerate(segments) if p[0] == 1)
        for alignment in (3, 1 << 63):
            changed = bytearray(original)
            struct.pack_into('<Q', changed, phoff + index * elf.PH.size + 48, alignment)
            with self.subTest(alignment=alignment), self.assertRaisesRegex(ValueError, 'alignment'):
                elf.parse(bytes(changed))

    def test_reject_entry_in_executable_bss(self):
        original = self.exe.read_bytes()
        phoff = struct.unpack_from('<Q', original, 32)[0]
        segments = elf.parse(original)['segments']
        index, segment = next((i, p) for i, p in enumerate(segments)
                              if p[0] == 1 and p[1] & 1)
        changed = bytearray(original)
        struct.pack_into('<Q', changed, 24, segment[3] + segment[5])
        struct.pack_into('<Q', changed, phoff + index * elf.PH.size + 40, segment[5] + 1)
        with self.assertRaisesRegex(ValueError, 'file-backed executable'):
            elf.parse(bytes(changed))

    def test_reject_changed_load_bytes(self):
        original = self.exe.read_bytes()
        parsed = elf.parse(original)
        segment = next(p for p in parsed['segments'] if p[0] == 1 and p[1] & 1 and p[5])
        changed = bytearray(original)
        changed[segment[2]] ^= 1
        with self.assertRaises(ValueError):
            elf.verify(original, bytes(changed))

    def test_reject_changed_program_header(self):
        original = self.exe.read_bytes()
        changed = bytearray(original)
        phoff = struct.unpack_from('<Q', original, 32)[0]
        changed[phoff + 4] ^= 1
        with self.assertRaises(ValueError):
            elf.verify(original, bytes(changed))

    def test_reject_pie_and_object(self):
        for name, flags in [('pie', ['-fPIE', '-pie']), ('obj', ['-c'])]:
            path = self.work / name
            subprocess.run(['gcc', *flags, str(HERE / 'fixture.c'), '-o', str(path)],
                           check=True, capture_output=True)
            with self.assertRaises(ValueError):
                elf.parse(path.read_bytes())

    def test_reject_setid_and_dangling_output(self):
        src = self.work / 'setid'
        src.write_bytes(self.exe.read_bytes())
        src.chmod(0o4755)
        with self.assertRaises(ValueError):
            elf.optimize(src, self.work / 'unused')
        link = self.work / 'dangling'
        link.symlink_to(self.work / 'missing')
        with self.assertRaises(ValueError):
            elf.optimize(self.exe, link)
        self.assertTrue(link.is_symlink())

    def test_missing_tool(self):
        with self.assertRaises(ValueError):
            elf.optimize(self.exe, self.work / 'unused', 'nonexistent-objcopy-tool')
        self.assertFalse((self.work / 'unused').exists())

    def test_strip_all_and_dynamic_lookup(self):
        source = self.work / 'lookup.c'
        source.write_text('#include <dlfcn.h>\n#include <stdio.h>\n'
                          'int exported(void) { return 42; }\n'
                          'int main(void) { int (*fn)(void) = dlsym(RTLD_DEFAULT, "exported"); '
                          'if (!fn) return 1; printf("%d\\n", fn()); return 0; }\n')
        original, debug, stripped = (self.work / n for n in ('lookup', 'lookup.debug', 'lookup.all'))
        subprocess.run(['gcc', '-g', '-O2', '-fno-pie', '-no-pie', '-rdynamic',
                        str(source), '-ldl', '-o', str(original)], check=True, capture_output=True)
        elf.optimize(original, debug)
        report = elf.optimize(original, stripped, mode='strip-all')
        self.assertLess(stripped.stat().st_size, debug.stat().st_size)
        self.assertEqual(report['mode'], 'strip-all')
        types = elf.parse(stripped.read_bytes())['section_types']
        self.assertNotIn(2, types)  # SHT_SYMTAB
        self.assertIn(11, types)  # SHT_DYNSYM
        for binary in (original, debug, stripped):
            p = subprocess.run([str(binary)], capture_output=True, check=True)
            self.assertEqual((p.stdout, p.stderr), (b'42\n', b''))

    def test_strip_all_rejects_debug_only_tool(self):
        real_run = subprocess.run
        def debug_only(argv, **kwargs):
            return real_run([argv[0], '--strip-debug', *argv[2:]], **kwargs)

        out = self.work / 'not-all'
        with patch.object(elf.subprocess, 'run', side_effect=debug_only):
            with self.assertRaisesRegex(ValueError, 'static symbol table remains'):
                elf.optimize(self.exe, out, mode='strip-all')
        self.assertFalse(out.exists())

    def test_reject_unknown_mode(self):
        with self.assertRaisesRegex(ValueError, 'unsupported strip mode'):
            elf.optimize(self.exe, self.work / 'unknown', mode='other')

    def test_noop_tool_cannot_claim_debug_stripping(self):
        def noop(argv, **kwargs):
            Path(argv[-1]).write_bytes(Path(argv[-2]).read_bytes())
            return subprocess.CompletedProcess(argv, 0, b'', b'')

        out = self.work / 'unchanged'
        with patch.object(elf.subprocess, 'run', side_effect=noop):
            with self.assertRaisesRegex(ValueError, 'debug sections remain'):
                elf.optimize(self.exe, out)
        self.assertFalse(out.exists())

    def test_bad_tool_output_is_not_published(self):
        def corrupt(argv, **kwargs):
            data = bytearray(Path(argv[-2]).read_bytes())
            data[0] = 0
            Path(argv[-1]).write_bytes(data)
            return subprocess.CompletedProcess(argv, 0, b'', b'')

        out = self.work / 'corrupt'
        with patch.object(elf.subprocess, 'run', side_effect=corrupt):
            with self.assertRaises(ValueError):
                elf.optimize(self.exe, out)
        self.assertFalse(out.exists())


if __name__ == '__main__':
    unittest.main()
