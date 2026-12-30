"""Native differential coverage for shifts with arbitrary count registers."""
import unittest

from ubeloer_primitives.self_compiler.mom.dropin_runner import run_dropin_crate
from ubeloer_primitives.self_compiler.mom.microop import (
    CC_EQ, CC_LT, CC_P, DataSegment, Microop, MicroopCrate, MicroopFn,
    MicroopKind, MicroopModule, Operand, PhysReg, RegClass, Target,
)
from ubeloer_primitives.self_compiler.mom.native_materialize import (
    MaterializeError, materialize_crate_to_elf64,
)
from ubeloer_primitives.self_compiler.mom.tests.test_native_materialize import (
    _run_materialized_native,
)


def reg(index):
    return Operand.reg(PhysReg(RegClass.GPR, index))


def crate(ops):
    return MicroopCrate(
        name="shift_counts", target=Target.X86_64Linux,
        modules=[MicroopModule(name="m", functions=[
            MicroopFn(name="shift_counts", microops=ops)
        ], data_segment=DataSegment(data=b""))],
    )


class RegisterShiftCountTests(unittest.TestCase):
    def test_values_aliases_and_preserved_registers(self):
        # Include RCX, the scratch candidates, and both virtual GPR banks.
        pairs = [(0, 6), (1, 11), (11, 1), (11, 11), (16, 20), (20, 16),
                 (1, 16), (16, 1), (0, 11), (11, 10)]
        for kind in (MicroopKind.SHL_R, MicroopKind.SHR_R, MicroopKind.SAR_R):
            for width in (None, 1, 2, 4, 8):
                for dst, src in pairs:
                    ops = [Microop(MicroopKind.MOV_R, [reg(dst), reg(7)])]
                    if src != dst:
                        ops.append(Microop(MicroopKind.MOV_R, [reg(src), reg(6)]))
                    operands = [reg(dst), reg(src)]
                    if width is not None:
                        operands.append(Operand.imm(width))
                    ops += [
                        Microop(kind, operands),
                        Microop(MicroopKind.MOV_R, [reg(0), reg(dst)]),
                    ]
                    if src != dst and src != 0:
                        ops.append(Microop(MicroopKind.XOR_R, [reg(0), reg(src)]))
                    if dst != 1 and src != 1:
                        ops.append(Microop(MicroopKind.XOR_R, [reg(0), reg(1)]))
                    ops.append(Microop(MicroopKind.RET, []))
                    program = crate(ops)
                    for count in (0, 1, 31, 32, 63, 64, 255):
                        args = [0xFEDCBA9876543201, count]
                        with self.subTest(kind=kind.name, width=width, dst=dst, src=src, count=count):
                            self.assertEqual(
                                _run_materialized_native(program, program.name, args),
                                run_dropin_crate(program, program.name, args),
                            )

    def test_live_flags_for_inert_and_explicit_shifts(self):
        for kind in (MicroopKind.SHL_R, MicroopKind.SHR_R, MicroopKind.SAR_R):
            for width in (None, 1, 2, 4, 8):
                for cc in (CC_EQ, CC_LT, CC_P):
                    operands = [reg(1), reg(11)]
                    if width is not None:
                        operands.append(Operand.imm(width))
                    program = crate([
                        Microop(MicroopKind.MOV_R, [reg(1), reg(7)]),
                        Microop(MicroopKind.MOV_R, [reg(11), reg(6)]),
                        Microop(MicroopKind.CMP_R, [reg(7), Operand.imm(0), Operand.imm(64)]),
                        Microop(kind, operands),
                        Microop(MicroopKind.BR_IF, [Operand.label(7), Operand.cond(cc)]),
                        Microop(MicroopKind.LOAD_IMM, [reg(0), Operand.imm(10)]),
                        Microop(MicroopKind.RET, []),
                        Microop(MicroopKind.LOAD_IMM, [reg(0), Operand.imm(20)]),
                        Microop(MicroopKind.RET, []),
                    ])
                    # Counts 0 and 1 have defined x86 condition flags.
                    for args in ([0, 0], [1, 0], [-1, 1], [1, 1]):
                        with self.subTest(kind=kind.name, width=width, cc=cc, args=args):
                            self.assertEqual(
                                _run_materialized_native(program, program.name, args),
                                run_dropin_crate(program, program.name, args),
                            )

    def test_rejects_invalid_count_and_width(self):
        for operands, message in (
            ([reg(0), Operand.label(0)], "unsupported shift operand"),
            ([reg(0), reg(21)], "GPR"),
            ([reg(0), reg(6), Operand.imm(3)], "unsupported SHR_R width"),
            ([reg(0), reg(6), reg(1)], "width operand must be imm"),
        ):
            program = crate([Microop(MicroopKind.SHR_R, operands), Microop(MicroopKind.RET, [])])
            with self.subTest(operands=operands):
                with self.assertRaisesRegex(MaterializeError, message):
                    materialize_crate_to_elf64(program, program.name)


if __name__ == "__main__":
    unittest.main()
