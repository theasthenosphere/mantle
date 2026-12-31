"""POPCNT r16 differential tests against a Python bit-count oracle."""
import random
import unittest

from ubeloer_primitives.self_compiler.mom.elf_lifter import ElfLiftError, lift_function_bytes
from ubeloer_primitives.self_compiler.mom.interpreter import MicroopInterpreter
from ubeloer_primitives.self_compiler.mom.microop import Target, MicroopCrate, MicroopModule
from ubeloer_primitives.self_compiler.mom.tests.test_native_materialize import _run_materialized_native


class Popcnt16Tests(unittest.TestCase):
    def test_differential(self):
        # mov rdi,rax; popcnt si,ax (or from stack); ret
        forms = {
            'reg': '48 89 f8 66 f3 0f b8 c6 c3',
            'mem': '48 89 f8 56 66 f3 0f b8 04 24 48 8d 64 24 08 c3',
            'alias': '48 89 f8 66 f3 0f b8 c0 c3',
        }
        rng = random.Random(42)
        cases = [(0, 0), (2**64-1, 2**64-1), (0x123456789abc0000, 0xffff0000)]
        cases += [(rng.getrandbits(64), rng.getrandbits(64)) for _ in range(30)]
        for name, raw in forms.items():
            fn = lift_function_bytes(name, bytes.fromhex(raw), 0, {}, {}, {}, target=Target.X86_64Linux)
            crate = MicroopCrate(name='test', target=Target.X86_64Linux,
                                 modules=[MicroopModule(name='test', functions=[fn])])
            for a, b in cases:
                expected = (a & ~0xffff) | ((a if name == 'alias' else b) & 0xffff).bit_count()
                with self.subTest(name=name, a=a, b=b):
                    self.assertEqual(MicroopInterpreter().run(crate, name, [a, b]) & ((1 << 64)-1), expected)
            self.assertEqual(_run_materialized_native(crate, name, list(cases[1])) & ((1 << 64)-1),
                             (cases[1][0] & ~0xffff) | 16)

    def test_reject(self):
        for raw in ('66 f3 0f b8', '66 f3 48 0f b8 c0', '66 f2 0f b8 c0'):
            with self.subTest(raw=raw), self.assertRaises(ElfLiftError):
                lift_function_bytes('bad', bytes.fromhex(raw), 0, {}, {}, {})
        with self.assertRaises(ElfLiftError):
            lift_function_bytes('bad', bytes.fromhex('66 f3 0f b8 c0 c3'),
                                0, {}, {}, {}, target=Target.X86_64Windows)
