"""Linux CRC32 byte/dword/qword lift against a bitwise oracle and hardware."""
import ctypes
from pathlib import Path
import platform
import random
import shutil
import subprocess
import tempfile
import unittest

from ubeloer_primitives.self_compiler.mom.elf_lifter import (
    ElfLiftError, lift_elf64_to_mom, lift_function_bytes,
)
from ubeloer_primitives.self_compiler.mom.interpreter import MicroopInterpreter
from ubeloer_primitives.self_compiler.mom.microop import Target
from ubeloer_primitives.self_compiler.mom.tests.test_native_materialize import _run_materialized_native


def crc(seed, value, size):
    c = seed & 0xffffffff
    for byte in (value & ((1 << (size * 8)) - 1)).to_bytes(size, 'little'):
        c ^= byte
        for _ in range(8):
            c = (c >> 1) ^ (0x82f63b78 if c & 1 else 0)
    return c


class Crc32LiftTests(unittest.TestCase):
    def test_reject(self):
        for raw in ('f2 0f 38', 'f2 0f 38 f0', 'f2 f2 0f 38 f0 c1', 'f2 0f 38 f1',
                    '66 f2 0f 38 f1 c1', 'f3 0f 38 f1 c1',
                    'f0 f2 0f 38 f1 c1', '64 f2 0f 38 f1 c1'):
            with self.subTest(raw=raw), self.assertRaises(ElfLiftError):
                lift_function_bytes('crc', bytes.fromhex(raw), 0, {}, {}, {})
        with self.assertRaises(ElfLiftError):
            lift_function_bytes('crc', bytes.fromhex('f2 0f 38 f1 c1'),
                                0, {}, {}, {}, target=Target.X86_64Windows)

    @unittest.skipUnless(platform.machine() == 'x86_64' and shutil.which('gcc'), 'requires x86-64 gcc')
    def test_register_and_memory(self):
        bodies = {
            'byte': 'mov %edi,%eax; crc32 %sil,%eax; ret',
            'high': 'mov %rdi,%rax; crc32 %ah,%eax; ret',
            'byte_mem': 'push %rsi; mov %edi,%eax; crc32b (%rsp),%eax; lea 8(%rsp),%rsp; ret',
            'byte_rexw': 'mov %rdi,%rax; crc32 %sil,%rax; ret',
            'byte_extended': 'mov %rdi,%r8; crc32 %sil,%r8d; mov %r8,%rax; ret',
            'byte_alias': 'mov %rdi,%rax; crc32 %al,%eax; ret',
            'byte_flags': 'cmp %rsi,%rdi; crc32 %sil,%eax; setl %al; movzbl %al,%eax; ret',
            'reg32': 'mov %edi,%eax; crc32 %esi,%eax; ret',
            'reg64': 'mov %rdi,%rax; crc32 %rsi,%rax; ret',
            'mem32': 'push %rsi; mov %edi,%eax; crc32l (%rsp),%eax; lea 8(%rsp),%rsp; ret',
            'mem64': 'push %rsi; mov %rdi,%rax; crc32q (%rsp),%rax; lea 8(%rsp),%rsp; ret',
            'alias': 'mov %rdi,%rax; crc32 %rax,%rax; ret',
            'flags': 'cmp %rsi,%rdi; crc32 %rsi,%rdi; setl %al; movzbl %al,%eax; ret',
        }
        asm = '.text\n' + ''.join(
            f'.globl {name}\n.type {name},@function\n{name}:\n {body}\n.size {name},.-{name}\n'
            for name, body in bodies.items()) + '.section .note.GNU-stack,"",@progbits\n'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'f.S').write_text(asm)
            subprocess.run(['gcc', '-c', str(root/'f.S'), '-o', str(root/'f.o')], check=True)
            crate = lift_elf64_to_mom((root/'f.o').read_bytes(), module_name='crc')
            flags = Path('/proc/cpuinfo')
            lib = None
            if flags.exists() and 'sse4_2' in flags.read_text().split():
                subprocess.run(['gcc', '-shared', str(root/'f.S'), '-o', str(root/'f.so')], check=True)
                lib = ctypes.CDLL(str(root/'f.so'))
            for name in ('byte', 'byte_mem', 'byte_rexw', 'byte_extended', 'byte_alias', 'high'):
                seed, value = 0xfedcba9876543210, 0x0123456789abcdef
                source = seed >> 8 if name == 'high' else seed if name == 'byte_alias' else value
                expected = crc(seed, source, 1)
                self.assertEqual(_run_materialized_native(crate, name, [seed, value]), expected)
                if lib:
                    fn = getattr(lib, name)
                    fn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
                    fn.restype = ctypes.c_uint64
                    self.assertEqual(fn(seed, value), expected)
            for name in ('reg32', 'reg64', 'mem32', 'mem64', 'alias'):
                seed, value = 0xfedcba9876543210, 0x0123456789abcdef
                expected = crc(seed, seed if name == 'alias' else value,
                               4 if name.endswith('32') else 8)
                self.assertEqual(_run_materialized_native(crate, name, [seed, value]), expected)
            for a, b in ((0, 1), (1, 0), (0xffffffffffffffff, 0)):
                expected = int(ctypes.c_int64(a).value < ctypes.c_int64(b).value)
                self.assertEqual(_run_materialized_native(crate, 'flags', [a, b]), expected)
            rng = random.Random(314159)
            cases = [(0, 0), (0xffffffffffffffff, 0xffffffffffffffff),
                     (0x80000000, 0x8000000000000001)]
            cases += [(rng.getrandbits(64), rng.getrandbits(64)) for _ in range(25)]
            for seed, value in cases:
                for name, expected in (
                    ('byte', crc(seed, value, 1)), ('byte_mem', crc(seed, value, 1)),
                    ('byte_rexw', crc(seed, value, 1)), ('byte_extended', crc(seed, value, 1)),
                    ('high', crc(seed, seed >> 8, 1)), ('byte_alias', crc(seed, seed, 1)),
                    ('byte_flags', int(ctypes.c_int64(seed).value < ctypes.c_int64(value).value)),
                    ('reg32', crc(seed, value, 4)), ('reg64', crc(seed, value, 8)),
                    ('mem32', crc(seed, value, 4)), ('mem64', crc(seed, value, 8)),
                    ('alias', crc(seed, seed, 8)),
                ):
                    args = [seed, value]
                    with self.subTest(name=name, seed=seed, value=value):
                        self.assertEqual(MicroopInterpreter().run(crate, name, args), expected)
                        if lib:
                            fn = getattr(lib, name)
                            fn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
                            fn.restype = ctypes.c_uint64
                            self.assertEqual(fn(*args), expected)
                a, b = ctypes.c_int64(seed).value, ctypes.c_int64(value).value
                self.assertEqual(MicroopInterpreter().run(crate, 'flags', [seed, value]), int(a < b))
