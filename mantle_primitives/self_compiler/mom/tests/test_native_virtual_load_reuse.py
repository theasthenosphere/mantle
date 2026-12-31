"""Adjacent virtual GPR loads must retain their values on every entry path."""
import platform
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from mantle_primitives.self_compiler.mom import native_materialize as native
from mantle_primitives.self_compiler.mom.microop import (
    CC_EQ, Microop, MicroopCrate, MicroopFn, MicroopKind as K, MicroopModule,
    Operand as O, PhysReg, RegClass, Target,
)


def g(i):
    return O.reg(PhysReg(RegClass.GPR, i))


def crate(ops):
    return MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
        MicroopModule(name="m", functions=[MicroopFn(name="f", microops=ops)])])


def execute(image):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "program"
        path.write_bytes(image)
        path.chmod(0o700)
        p = subprocess.run([str(path)], capture_output=True, timeout=5, check=True)
        return struct.unpack("<Q", p.stdout)[0]


def moves(src, first, second):
    return [Microop(K.MOV_R, [g(first), g(src)]),
            Microop(K.MOV_R, [g(second), g(src)])]


class VirtualLoadReuseTests(unittest.TestCase):
    def test_rejects_noninteger_register_indices_in_both_modes(self):
        for bad in (16.0, True, False):
            ops = [Microop(K.MOV_R, [g(0), g(16)]),
                   Microop(K.MOV_R, [g(9), g(bad)]), Microop(K.RET, [])]
            for reuse in (False, True):
                with self.subTest(bad=bad, reuse=reuse), self.assertRaises(native.MaterializeError):
                    native.materialize_crate_to_elf64(crate(ops), "f", reuse_virtual_loads=reuse)

    def test_encodings_and_validation(self):
        c = crate([*moves(16, 0, 9), Microop(K.RET, [])])
        fn = c.modules[0].functions[0]
        before, _ = native._encode_function(fn, {})
        after, _ = native._encode_function(fn, {}, reuse_virtual_loads=True)
        self.assertEqual(len(before) - len(after), 5)
        self.assertEqual(after[-4:], bytes.fromhex("4989c1c3"))
        self.assertEqual(native.materialize_crate_to_elf64(c, "f"),
                         native.materialize_crate_to_elf64(c, "f", reuse_virtual_loads=False))
        for value in (1, None, "yes"):
            with self.assertRaises(native.MaterializeError):
                native.materialize_crate_to_elf64(c, "f", reuse_virtual_loads=value)
        with self.assertRaises(native.MaterializeError):
            native.materialize_crate_to_elf64(c, "f", os_profile="mantleos", reuse_virtual_loads=True)

    def test_branch_entry_and_nonadjacent(self):
        for ops in (
            [Microop(K.BR, [O.label(2)]), *moves(16, 0, 9)],
            [moves(16, 0, 9)[0], Microop(K.NOP, []), moves(16, 0, 9)[1]],
            [moves(16, 0, 9)[0], moves(17, 0, 9)[1]],
        ):
            fn = crate([*ops, Microop(K.RET, [])]).modules[0].functions[0]
            self.assertEqual(native._encode_function(fn, {}),
                             native._encode_function(fn, {}, reuse_virtual_loads=True))

    @unittest.skipUnless(platform.system() == "Linux" and platform.machine() == "x86_64", "Linux x86-64")
    def test_native_values_and_branch_paths(self):
        for src in range(16, 21):
            for first, second in ((0, 9), (9, 0), (8, 8), (15, 1)):
                for value in (0, 0xFEDCBA9876543210):
                    ops = [Microop(K.LOAD_IMM, [g(src), O.imm(value)]),
                           *moves(src, first, second),
                           Microop(K.MOV_R, [g(0), g(second)]), Microop(K.RET, [])]
                    c = crate(ops)
                    for enabled in (False, True):
                        with self.subTest(src=src, first=first, second=second, value=value, enabled=enabled):
                            self.assertEqual(execute(native.materialize_crate_to_elf64(
                                c, "f", reuse_virtual_loads=enabled)), value)
        for arg in (0, 1):
            ops = [Microop(K.LOAD_IMM, [g(16), O.imm(42)]),
                   Microop(K.CMP_R, [g(7), O.imm(0)]),
                   Microop(K.BR_IF, [O.label(4), O.cond(CC_EQ)]),
                   *moves(16, 0, 9),
                   Microop(K.MOV_R, [g(0), g(9)]), Microop(K.RET, [])]
            c = crate(ops)
            for enabled in (False, True):
                self.assertEqual(execute(native.materialize_crate_to_elf64(
                    c, "f", [arg], reuse_virtual_loads=enabled)), 42)

    @unittest.skipUnless(platform.system() == "Linux" and platform.machine() == "x86_64", "Linux x86-64")
    def test_branch_bypassing_first_move_and_live_flags(self):
        ops = [Microop(K.LOAD_IMM, [g(16), O.imm(42)]),
               Microop(K.LOAD_IMM, [g(0), O.imm(7)]),
               Microop(K.CMP_R, [g(7), O.imm(0)]),
               Microop(K.BR_IF, [O.label(5), O.cond(CC_EQ)]),
               *moves(16, 0, 9),
               Microop(K.BR_IF, [O.label(8), O.cond(CC_EQ)]),
               Microop(K.LOAD_IMM, [g(9), O.imm(99)]),
               Microop(K.MOV_R, [g(0), g(9)]), Microop(K.RET, [])]
        c = crate(ops)
        for arg, expected in ((0, 42), (1, 99)):
            for enabled in (False, True):
                self.assertEqual(execute(native.materialize_crate_to_elf64(
                    c, "f", [arg], reuse_virtual_loads=enabled)), expected)
