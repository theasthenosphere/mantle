"""Checks for omission of unconditional jumps to the next micro-op."""
import platform
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from mantle_primitives.self_compiler.mom.microop import (
    CC_EQ, Microop, MicroopCrate, MicroopFn, MicroopKind as K,
    MicroopModule, Operand as O, PhysReg, RegClass, Target,
)
from mantle_primitives.self_compiler.mom.native_materialize import (
    _encode_function, MaterializeError, materialize_crate_to_elf64,
)


def program():
    g = lambda i: O.reg(PhysReg(RegClass.GPR, i))
    ops = [Microop(K.CMP_R, [g(7), O.imm(0)]),
           Microop(K.BR_IF, [O.label(4), O.cond(CC_EQ)]),
           Microop(K.BR, [O.label(3)]),
           Microop(K.LOAD_IMM, [g(0), O.imm(42)]),
           Microop(K.BR, [O.label(5)]),
           Microop(K.RET, [])]
    return MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
        MicroopModule(name="m", functions=[MicroopFn(name="f", microops=ops)])])


def run(image):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "program"
        p.write_bytes(image)
        p.chmod(0o700)
        r = subprocess.run([str(p)], capture_output=True, timeout=5, check=True)
        return struct.unpack("<q", r.stdout)[0]


class FallthroughTests(unittest.TestCase):
    def test_bytes_and_validation(self):
        c = program()
        f = c.modules[0].functions[0]
        before, _ = _encode_function(f, {})
        after, _ = _encode_function(f, {}, omit_fallthrough_jumps=True)
        print(f"function bytes: {len(before)} -> {len(after)}; saved {len(before)-len(after)}")
        print(f"before: {before.hex()}\nafter:  {after.hex()}")
        self.assertEqual(len(before) - len(after), 4)
        self.assertEqual(materialize_crate_to_elf64(c, "f"),
                         materialize_crate_to_elf64(c, "f", omit_fallthrough_jumps=False))
        with self.assertRaises(MaterializeError):
            materialize_crate_to_elf64(c, "f", omit_fallthrough_jumps=1)
        with self.assertRaises(MaterializeError):
            materialize_crate_to_elf64(c, "f", os_profile="mantleos", omit_fallthrough_jumps=True)

    @unittest.skipUnless(platform.system() == "Linux" and platform.machine() == "x86_64", "Linux x86-64")
    def test_native_paths(self):
        c = program()
        for arg in (0, 1, -1):
            images = [materialize_crate_to_elf64(c, "f", [arg], omit_fallthrough_jumps=v)
                      for v in (False, True)]
            results = [run(image) for image in images]
            print(f"arg={arg}: ELF bytes {len(images[0])} -> {len(images[1])}; results {results}")
            self.assertEqual(results[0], results[1])
            if arg:
                self.assertEqual(results[1], 42)
