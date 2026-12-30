"""Native scalar store compared with equivalent integer bitwise stores."""
import platform
import unittest

from ubeloer_primitives.self_compiler.mom.microop import (
    CC_EQ, DataSegment, Microop, MicroopCrate, MicroopFn, MicroopKind as K,
    MicroopModule, Operand as O, PhysReg, RegClass, Target,
)
from ubeloer_primitives.self_compiler.mom.native_materialize import (
    MaterializeError, _encode_function, _LINUX_LAYOUT, _MANTLEOS_LAYOUT,
)
from ubeloer_primitives.self_compiler.mom.tests.test_native_materialize import _run_materialized_native


def g(i):
    return O.reg(PhysReg(RegClass.GPR, i))


def x(i):
    return O.reg(PhysReg(RegClass.XMM, i))


def crate(ops):
    return MicroopCrate(name="store", target=Target.X86_64Linux, modules=[
        MicroopModule(name="m", functions=[MicroopFn(name="store", microops=ops)],
                      data_segment=DataSegment(data=b""))
    ])


@unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
class NativeFstoreTests(unittest.TestCase):
    def test_store_bits_flags_and_virtual_base(self):
        for idx in (0, 7, 8, 15):
            for base in (4, 16, 19):
                # Use the stack red zone. Keep the address in a virtual register
                # where applicable and retain the comparison across the store.
                setup = [Microop(K.MOV_R, [g(16), g(4)]),
                         Microop(K.MOV_R, [g(19), g(4)]),
                         Microop(K.MOVQ_TO_XMM, [x(idx), g(7)]),
                         Microop(K.CMP_R, [g(6), O.imm(0)])]
                mem = O.mem(PhysReg(RegClass.GPR, base), -24)
                def program(store):
                    return crate(setup + [store,
                        Microop(K.BR_IF, [O.label(8), O.cond(CC_EQ)]),
                        Microop(K.LOAD_R, [g(0), mem, O.imm(8)]),
                        Microop(K.RET, []),
                        Microop(K.LOAD_IMM, [g(0), O.imm(123)]),
                        Microop(K.RET, [])])
                actual = program(Microop(K.FSTORE, [mem, x(idx)]))
                reference = program(Microop(K.STORE_R, [mem, g(7), O.imm(8)]))
                for bits in (0, -(1 << 63), 0x3ff0000000000000,
                             0x7ff8000000001234, 0x7ff0000000000000):
                    for flag in (0, 1):
                        with self.subTest(idx=idx, base=base, bits=bits, flag=flag):
                            args = [bits, flag]
                            self.assertEqual(_run_materialized_native(actual, "store", args),
                                             _run_materialized_native(reference, "store", args))

    def test_invalid_operands(self):
        mem = O.mem(PhysReg(RegClass.GPR, 4), 0)
        invalid = ([], [mem], [g(0), x(0)], [mem, g(21)], [mem, O.imm(0)],
                   [mem, x(0), x(1)], [O.mem(PhysReg(RegClass.GPR, 20), 0), x(0)],
                   [O.mem(PhysReg(RegClass.GPR, 4), 1 << 31), x(0)])
        for layout in (_LINUX_LAYOUT, _MANTLEOS_LAYOUT):
            for ops in invalid:
                with self.subTest(layout=layout, ops=ops), self.assertRaises(MaterializeError):
                    _encode_function(MicroopFn(name="bad", microops=[Microop(K.FSTORE, ops)]), {}, layout)
            code, _ = _encode_function(MicroopFn(name="ok", microops=[
                Microop(K.FSTORE, [mem, x(15)]), Microop(K.RET, [])]), {}, layout)
            self.assertTrue(code.endswith(b"\xc3"))


if __name__ == "__main__":
    unittest.main()
