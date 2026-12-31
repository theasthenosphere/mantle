"""Defined flags after native x86 bit scans and count instructions."""
import random
import unittest

from ubeloer_primitives.self_compiler.mom.elf_lifter import lift_function_bytes
from ubeloer_primitives.self_compiler.mom.interpreter import MicroopInterpreter
from ubeloer_primitives.self_compiler.mom.microop import MicroopCrate, MicroopModule, Target
from ubeloer_primitives.self_compiler.mom.tests.test_native_materialize import _run_materialized_native


def make_crate(width, opcode, count, condition):
    # Scan EDI/RDI into EAX/RAX, then SETcc AL and MOVZX EAX, AL.
    raw = (b"\xf3" if count else b"") + (b"\x48" if width == 64 else b"")
    raw += bytes((0x0f, opcode, 0xc7, 0x0f, 0x90 + condition, 0xc0,
                  0x0f, 0xb6, 0xc0, 0xc3))
    fn = lift_function_bytes("subject", raw, 0, {}, {}, {}, target=Target.X86_64Linux)
    return MicroopCrate(name="test", target=Target.X86_64Linux,
                        modules=[MicroopModule(name="test", functions=[fn])])


class BitScanFlagTests(unittest.TestCase):
    def test_defined_flags(self):
        rng = random.Random(517)
        for width in (32, 64):
            mask = (1 << width) - 1
            values = [0, 1, 2, 3, mask, 1 << (width - 1), 1 << (width - 2),
                      0x1234567800000000]
            values += [rng.getrandbits(64) for _ in range(24)]
            for opcode in (0xbc, 0xbd):
                for count in (False, True):
                    for condition in ((2, 3, 4, 5) if count else (4, 5)):
                        crate = make_crate(width, opcode, count, condition)
                        for value in values:
                            x = value & mask
                            # For TZCNT, zero result means bit 0 is set.
                            # For LZCNT, zero result means the top bit is set.
                            zf = ((x & 1) != 0 if opcode == 0xbc else
                                  bool(x & (1 << (width - 1)))) if count else x == 0
                            cf = x == 0
                            expected = {2: cf, 3: not cf, 4: zf, 5: not zf}[condition]
                            with self.subTest(width=width, opcode=opcode, count=count,
                                              condition=condition, value=value):
                                self.assertEqual(MicroopInterpreter().run(crate, "subject", [value]), int(expected))
                                if value in values[:8]:
                                    self.assertEqual(_run_materialized_native(crate, "subject", [value]), int(expected))
