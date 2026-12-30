"""Check bounded same-module static symbols in native MOM executables."""
import platform
import unittest

from ubeloer_primitives.self_compiler.mom.interpreter import MicroopInterpreter, MicroopRuntimeError
from ubeloer_primitives.self_compiler.mom.microop import (
    DataSegment, Microop, MicroopCrate, MicroopFn, MicroopKind as K,
    MicroopModule, Operand as O, PhysReg, RegClass, Target,
)
from ubeloer_primitives.self_compiler.mom.native_materialize import (
    MaterializeError, materialize_crate_to_elf64,
)
from ubeloer_primitives.self_compiler.mom.tests.test_native_materialize import _run_materialized_native


def g(i):
    return O.reg(PhysReg(RegClass.GPR, i))


def crate(ops, symbols=("count", "other"), inits=(17,)):
    return MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
        MicroopModule(name="m", functions=[MicroopFn(name="f", microops=ops)],
                      data_segment=DataSegment(data=b"abc", data_base=0x04100000),
                      bss_symbols=list(symbols), bss_inits=list(inits))])


class NativeStaticTests(unittest.TestCase):
    def test_rejects_invalid_symbols_and_operands(self):
        ret = Microop(K.RET, [])
        cases = [
            crate([ret], symbols=("x", "x")),
            crate([ret], symbols=("x",), inits=(1, 2)),
            crate([ret], symbols=("x",), inits=(True,)),
            crate([Microop(K.LOAD_EXTERN, [g(0), O.sym_ref("missing")]), ret]),
            crate([Microop(K.STORE_EXTERN, [O.data_ref(0), g(0)]), ret]),
            crate([Microop(K.LOAD_EXTERN, [g(4), O.sym_ref("count")]), ret]),
            crate([Microop(K.STORE_EXTERN, [O.sym_ref("count"), g(4)]), ret]),
            crate([Microop(K.LEA_SYM, [g(0), O.sym_ref("missing")]), ret]),
            crate([Microop(K.LEA_SYM, [g(4), O.sym_ref("count")]), ret]),
            crate([Microop(K.LEA_SYM, [g(0), O.data_ref(0)]), ret]),
        ]
        for c in cases:
            for profile in ("linux", "mantleos"):
                with self.subTest(c=c, profile=profile), self.assertRaises(MaterializeError):
                    materialize_crate_to_elf64(c, "f", os_profile=profile)
            with self.assertRaises(MicroopRuntimeError):
                MicroopInterpreter().run(c, "f", [])

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_unaligned_access_spans_adjacent_statics(self):
        symbols = ("first", "second")
        initial = (0x0102030405060708, 0x1112131415161718)
        ptr = PhysReg(RegClass.GPR, 16)
        read = crate([
            Microop(K.LEA_SYM, [g(16), O.sym_ref("first")]),
            Microop(K.LOAD_R, [g(0), O.mem(ptr, 4)]), Microop(K.RET, []),
        ], symbols, initial)
        write = crate([
            Microop(K.LEA_SYM, [g(16), O.sym_ref("first")]),
            Microop(K.STORE_R, [O.mem(ptr, 4), g(7)]),
            Microop(K.LOAD_EXTERN, [g(0), O.sym_ref("second")]), Microop(K.RET, []),
        ], symbols, initial)
        for c, args, expected in ((read, [], 0x1516171801020304),
                                  (write, [0x1122334455667788], 0x1112131411223344)):
            with self.subTest(args=args):
                self.assertEqual(MicroopInterpreter().run(c, "f", args), expected)
                self.assertEqual(_run_materialized_native(c, "f", args), expected)

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_static_address_aliases_named_load_and_store(self):
        c = crate([
            Microop(K.LEA_SYM, [g(16), O.sym_ref("count")]),
            Microop(K.STORE_R, [O.mem(PhysReg(RegClass.GPR, 16), 0), g(7)]),
            Microop(K.LOAD_EXTERN, [g(19), O.sym_ref("count")]),
            Microop(K.STORE_EXTERN, [O.sym_ref("count"), g(6)]),
            Microop(K.LOAD_R, [g(0), O.mem(PhysReg(RegClass.GPR, 16), 0)]),
            Microop(K.ADD_R, [g(0), g(19)]), Microop(K.RET, []),
        ])
        for a, b in ((7, 11), (-1, 3), (1 << 40, -(1 << 39))):
            with self.subTest(a=a, b=b):
                self.assertEqual(MicroopInterpreter().run(c, "f", [a, b]), a + b)
                self.assertEqual(_run_materialized_native(c, "f", [a, b]), a + b)
        self.assertTrue(materialize_crate_to_elf64(c, "f", os_profile="mantleos"))

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_static_storage_shared_across_calls(self):
        c = crate([
            Microop(K.CALL_DIRECT, [O.fn_ref(1)]),
            Microop(K.LOAD_EXTERN, [g(0), O.sym_ref("count")]), Microop(K.RET, []),
        ])
        c.modules[0].functions.append(MicroopFn(name="set", microops=[
            Microop(K.STORE_EXTERN, [O.sym_ref("count"), g(7)]), Microop(K.RET, []),
        ]))
        for value in (-1, 0, 1 << 40):
            with self.subTest(value=value):
                self.assertEqual(MicroopInterpreter().run(c, "f", [value]), value)
                self.assertEqual(_run_materialized_native(c, "f", [value]), value)

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_initializers_stores_and_virtual_registers(self):
        ops = [
            Microop(K.LOAD_EXTERN, [g(16), O.sym_ref("count")]),
            Microop(K.LOAD_EXTERN, [g(19), O.sym_ref("other")]),
            Microop(K.STORE_EXTERN, [O.sym_ref("other"), g(7)]),
            Microop(K.LOAD_EXTERN, [g(18), O.sym_ref("other")]),
            Microop(K.MOV_R, [g(0), g(16)]), Microop(K.ADD_R, [g(0), g(19)]),
            Microop(K.ADD_R, [g(0), g(18)]), Microop(K.RET, []),
        ]
        c = crate(ops)
        for arg in (0, 42, -123456789):
            expected = 17 + arg
            with self.subTest(arg=arg):
                self.assertEqual(MicroopInterpreter().run(c, "f", [arg]), expected)
                self.assertEqual(_run_materialized_native(c, "f", [arg]), expected)
        # Check the MantleOS layout can emit the same in-window storage.
        self.assertTrue(materialize_crate_to_elf64(c, "f", os_profile="mantleos"))
