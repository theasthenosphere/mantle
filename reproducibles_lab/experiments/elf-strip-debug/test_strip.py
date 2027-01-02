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


def compile_fixture(command):
    result = subprocess.run(command, capture_output=True, text=True,
                            encoding='utf-8', errors='replace', timeout=60)
    if result.returncode:
        raise AssertionError(
            f"Fixture compilation failed (exit {result.returncode}): {command!r}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )


class StripTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.work = Path(cls.tmp.name)
        cls.exe = cls.work / 'app'
        compile_fixture(['gcc', '-g', '-O2', '-fno-pie', '-no-pie', str(HERE / 'fixture.c'),
                         '-o', str(cls.exe)])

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

    def test_sectionless_rejects_overlapping_program_header_table(self):
        # A malformed image with a program header inside the terminal
        # section table must not be truncated into a broken executable.
        data = bytearray(320)
        ident = b'\x7fELF\x02\x01\x01' + bytes(9)
        elf.EH.pack_into(data, 0, ident, 2, 62, 1, 0x400000, 192, 128,
                         0, 64, 56, 1, 64, 3, 2)
        data[96:99] = b'\0x\0'
        elf.SH.pack_into(data, 256, 0, 3, 0, 0, 96, 3, 0, 0, 1, 0)
        elf.PH.pack_into(data, 192, 1, 5, 0, 0x400000, 0, 64, 64, 1)
        self.assertEqual(len(elf.parse(bytes(data))['segments']), 1)
        with self.assertRaisesRegex(ValueError, 'program header table overlaps'):
            elf.remove_section_headers(bytes(data))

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
            compile_fixture(['gcc', *flags, str(HERE / 'fixture.c'), '-o', str(path)])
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

    def test_fixture_compiler_failure_reports_stderr(self):
        command = ['gcc']
        failure = subprocess.CompletedProcess(command, 1, 'compiler output', 'linker: missing library')
        with patch.object(subprocess, 'run', return_value=failure) as run:
            with self.assertRaises(AssertionError) as caught:
                compile_fixture(command)
        self.assertEqual(
            str(caught.exception),
            "Fixture compilation failed (exit 1): ['gcc']\n"
            "stdout:\ncompiler output\nstderr:\nlinker: missing library"
        )
        run.assert_called_once_with(command, capture_output=True, text=True,
                                    encoding='utf-8', errors='replace', timeout=60)

    def test_fixture_compiler_timeout_propagates(self):
        with patch.object(subprocess, 'run', side_effect=subprocess.TimeoutExpired(['gcc'], 60)):
            with self.assertRaises(subprocess.TimeoutExpired):
                compile_fixture(['gcc'])

    def test_fixture_setup_failure_cleans_temporary_directory(self):
        class FailingFixture(StripTests):
            pass

        with patch.dict(StripTests.setUpClass.__func__.__globals__,
                        compile_fixture=lambda command: self.fail('fixture build failed')):
            with self.assertRaisesRegex(AssertionError, 'fixture build failed'):
                FailingFixture.setUpClass()
        work = FailingFixture.work
        self.assertTrue(work.exists())
        FailingFixture.doClassCleanups()
        self.assertFalse(work.exists())

    def test_strip_all_and_dynamic_lookup(self):
        source = self.work / 'lookup.c'
        source.write_text('#define _GNU_SOURCE\n#include <dlfcn.h>\n#include <stdio.h>\n'
                          'int exported(void) { return 42; }\n'
                          'int main(void) { int (*fn)(void) = dlsym(RTLD_DEFAULT, "exported"); '
                          'if (!fn) return 1; printf("%d\\n", fn()); return 0; }\n')
        original, debug, stripped = (self.work / n for n in ('lookup', 'lookup.debug', 'lookup.all'))
        compile_fixture(['gcc', '-g', '-O2', '-fno-pie', '-no-pie', '-rdynamic',
                         str(source), '-ldl', '-o', str(original)])
        elf.optimize(original, debug)
        report = elf.optimize(original, stripped, mode='strip-all')
        self.assertLess(stripped.stat().st_size, debug.stat().st_size)
        self.assertEqual(report['mode'], 'strip-all')
        types = elf.parse(stripped.read_bytes())['section_types']
        self.assertNotIn(2, types)  # SHT_SYMTAB
        self.assertIn(11, types)  # SHT_DYNSYM
        sectionless = self.work / 'lookup.sectionless'
        elf.optimize(original, sectionless, mode='sectionless')
        for binary in (original, debug, stripped, sectionless):
            p = subprocess.run([str(binary)], capture_output=True, check=True)
            self.assertEqual((p.stdout, p.stderr), (b'42\n', b''))

    def test_sectionless_executes_and_preserves_segments(self):
        stripped, sectionless = (self.work / n for n in ('all-for-sectionless', 'sectionless'))
        elf.optimize(self.exe, stripped, mode='strip-all')
        report = elf.optimize(self.exe, sectionless, mode='sectionless')
        original = stripped.read_bytes()
        result = sectionless.read_bytes()
        self.assertEqual(result, elf.remove_section_headers(original))
        self.assertEqual(struct.unpack_from('<Q', result, 40)[0], 0)
        self.assertEqual(struct.unpack_from('<HHH', result, 58), (0, 0, 0))
        self.assertEqual(report['output_sections'], 0)
        self.assertLess(len(result), len(original))
        for binary in (self.exe, stripped, sectionless):
            p = subprocess.run([str(binary), 'hello'], input=b'alpha\n', capture_output=True)
            if binary == self.exe:
                expected = (p.returncode, p.stdout, p.stderr)
            else:
                self.assertEqual((p.returncode, p.stdout, p.stderr), expected)

    def test_compact_sectionless(self):
        plain, compact = (self.work / n for n in ('plain-sectionless', 'compact-sectionless'))
        elf.optimize(self.exe, plain, mode='sectionless')
        report = elf.optimize(self.exe, compact, mode='compact-sectionless')
        self.assertLess(report['output_bytes'], plain.stat().st_size)
        data = compact.read_bytes()
        self.assertEqual(struct.unpack_from('<Q', data, 40)[0], 0)
        self.assertEqual(struct.unpack_from('<HHH', data, 58), (0, 0, 0))
        for binary in (self.exe, plain, compact):
            p = subprocess.run([str(binary), 'hello'], input=b'alpha\\n', capture_output=True)
            observation = (p.returncode, p.stdout, p.stderr)
            if binary == self.exe:
                expected = observation
            else:
                self.assertEqual(observation, expected)

    def test_named_native_output_matches_compact_sectionless(self):
        compact, native = (self.work / n for n in ('compact-api', 'native-api'))
        direct = elf.optimize(self.exe, compact, mode='compact-sectionless')
        named = elf.optimize_native_output(self.exe, native)
        self.assertEqual(named['mode'], 'compact-sectionless')
        self.assertEqual(named['output_bytes'], direct['output_bytes'])
        self.assertEqual(native.read_bytes(), compact.read_bytes())
        self.assertEqual(named['output_sha256'], direct['output_sha256'])
        original = self.exe.read_bytes()
        parsed = elf.parse(original)
        for typ, _, off, _, _, size, _, _ in parsed['segments']:
            if typ and size:
                self.assertEqual(elf.image_bytes(original, off, size),
                                 elf.image_bytes(native.read_bytes(), off, size))

    def test_compaction_rejects_unclassified_tail(self):
        stripped = self.work / 'all-for-compact'
        elf.optimize(self.exe, stripped, mode='strip-all')
        with self.assertRaisesRegex(ValueError, 'additional section data'):
            elf.compact_sectionless(stripped.read_bytes())  # .comment remains
        raw = self.work / 'without-comment'
        subprocess.run(['objcopy', '--strip-all', '--remove-section=.comment',
                        str(self.exe), str(raw)], check=True)
        data = bytearray(raw.read_bytes())
        fields = elf.EH.unpack_from(data)
        section = elf.SH.unpack_from(data, fields[6] + fields[13] * elf.SH.size)
        end = section[4] + section[5]
        if end < fields[6]:
            data[end] = 1
            with self.assertRaisesRegex(ValueError, 'nonzero data'):
                elf.compact_sectionless(bytes(data))

    def test_section_removal_rejects_overlay_and_nonterminal_table(self):
        stripped = self.work / 'all-for-overlay'
        elf.optimize(self.exe, stripped, mode='strip-all')
        with self.assertRaisesRegex(ValueError, 'end of file'):
            elf.remove_section_headers(stripped.read_bytes() + b'overlay')
        with self.assertRaisesRegex(ValueError, 'static symbol table'):
            elf.remove_section_headers(self.exe.read_bytes())
        overlay = self.work / 'overlay'
        overlay.write_bytes(self.exe.read_bytes() + b'overlay')
        with self.assertRaisesRegex(ValueError, 'end of file'):
            elf.optimize(overlay, self.work / 'overlay-out', mode='sectionless')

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
