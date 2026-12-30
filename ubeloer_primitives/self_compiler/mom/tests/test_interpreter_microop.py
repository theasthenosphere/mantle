"""
UBELoER v4.0.0 Phase 2.5 -- Test: Microop Interpreter
========================================================
What: Verifies the microop interpreter correctly executes small programs
      (add ints, call fn, branch, loop).
Why:  The interpreter is the correctness oracle for the lowering pipeline.
"""

import pytest
import sys
import os

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
_MOM_DIR = os.path.dirname(_THIS_DIR)
_SELF_COMPILER_DIR = os.path.dirname(_MOM_DIR)
_PRIMITIVES_DIR = os.path.dirname(_SELF_COMPILER_DIR)
_DIRECTIVES_DIR = os.path.dirname(_PRIMITIVES_DIR)
if _DIRECTIVES_DIR not in sys.path:
    sys.path.insert(0, _DIRECTIVES_DIR)

from ubeloer_primitives.self_compiler.codegen.bytecode import (
    Opcode, Instruction, ConstEntry, ConstKind,
    BytecodeFn, BytecodeModule, BytecodeCrate,
)
from ubeloer_primitives.self_compiler.mom.adapter import (
    lower_bytecode_to_microops,
)
from ubeloer_primitives.self_compiler.mom.interpreter import (
    MicroopInterpreter, MicroopRuntimeError,
)
from ubeloer_primitives.self_compiler.mom.microop import (
    Microop, MicroopKind, MicroopFn, MicroopModule, MicroopCrate,
    Operand, Target, DataSegment,
    CC_P, CC_NP,
    RAX, RCX, RDX, RDI, RSI, RBP, RSP,
)


# =============================================================================
# SECTION 1 -- Direct Microop Execution Tests
# =============================================================================

class TestMicroopInterpreterDirect:
    """What: Test the interpreter on hand-crafted microop sequences."""

    def _make_simple_fn(self, microops, data=b""):
        """What: Helper to create a simple MicroopCrate for testing."""
        fn = MicroopFn(name="main", microops=microops)
        mod = MicroopModule(
            name="test",
            functions=[fn],
            data_segment=DataSegment(data=data),
        )
        return MicroopCrate(name="test", modules=[mod])

    def test_load_imm_and_ret(self):
        """What: Load immediate 42 into RAX and return."""
        crate = self._make_simple_fn([
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RAX), Operand.imm(42))),
            Microop(MicroopKind.RET, ()),
        ])
        interp = MicroopInterpreter()
        result = interp.run(crate, "main")
        assert result == 42

    def test_add_two_registers(self):
        """What: Add two registers and return result."""
        crate = self._make_simple_fn([
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RAX), Operand.imm(10))),
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RCX), Operand.imm(32))),
            Microop(MicroopKind.ADD_R,
                    (Operand.reg(RAX), Operand.reg(RCX))),
            Microop(MicroopKind.RET, ()),
        ])
        interp = MicroopInterpreter()
        result = interp.run(crate, "main")
        assert result == 42

    def test_sub(self):
        """What: Subtract and return result."""
        crate = self._make_simple_fn([
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RAX), Operand.imm(50))),
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RCX), Operand.imm(8))),
            Microop(MicroopKind.SUB_R,
                    (Operand.reg(RAX), Operand.reg(RCX))),
            Microop(MicroopKind.RET, ()),
        ])
        interp = MicroopInterpreter()
        assert interp.run(crate, "main") == 42

    def test_mul(self):
        """What: Multiply and return."""
        crate = self._make_simple_fn([
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RAX), Operand.imm(6))),
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RCX), Operand.imm(7))),
            Microop(MicroopKind.MUL_R,
                    (Operand.reg(RAX), Operand.reg(RCX))),
            Microop(MicroopKind.RET, ()),
        ])
        interp = MicroopInterpreter()
        assert interp.run(crate, "main") == 42

    def test_unconditional_branch(self):
        """What: Branch skips an instruction."""
        crate = self._make_simple_fn([
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RAX), Operand.imm(1))),
            Microop(MicroopKind.BR, (Operand.label(3),)),
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RAX), Operand.imm(99))),  # Skipped
            Microop(MicroopKind.RET, ()),
        ])
        interp = MicroopInterpreter()
        assert interp.run(crate, "main") == 1

    def test_conditional_branch_taken(self):
        """What: BR_IF taken when condition is true."""
        crate = self._make_simple_fn([
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RAX), Operand.imm(0))),
            # What: TEST RAX, RAX -> sets zero flag.
            Microop(MicroopKind.TEST_R,
                    (Operand.reg(RAX), Operand.reg(RAX))),
            # What: Branch if zero.
            Microop(MicroopKind.BR_IF,
                    (Operand.label(4), Operand.cond(6))),  # CC_Z=6
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RAX), Operand.imm(99))),
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RAX), Operand.imm(42))),
            Microop(MicroopKind.RET, ()),
        ])
        interp = MicroopInterpreter()
        assert interp.run(crate, "main") == 42

    def test_conditional_branch_not_taken(self):
        """What: BR_IF not taken when condition is false."""
        crate = self._make_simple_fn([
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RAX), Operand.imm(5))),
            Microop(MicroopKind.TEST_R,
                    (Operand.reg(RAX), Operand.reg(RAX))),
            # What: Branch if zero -- NOT taken (RAX=5).
            Microop(MicroopKind.BR_IF,
                    (Operand.label(4), Operand.cond(6))),
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RAX), Operand.imm(42))),
            Microop(MicroopKind.RET, ()),
        ])
        interp = MicroopInterpreter()
        assert interp.run(crate, "main") == 42

    def test_integer_parity_conditions_use_low_result_byte(self):
        """What: CC_P/CC_NP follow x86 even parity after integer flag setters."""
        def condition_result(producer, lhs, rhs, cc):
            crate = self._make_simple_fn([
                Microop(MicroopKind.LOAD_IMM, (Operand.reg(RAX), Operand.imm(lhs))),
                Microop(MicroopKind.LOAD_IMM, (Operand.reg(RCX), Operand.imm(rhs))),
                producer,
                Microop(MicroopKind.BR_IF, (Operand.label(6), Operand.cond(cc))),
                Microop(MicroopKind.LOAD_IMM, (Operand.reg(RAX), Operand.imm(0))),
                Microop(MicroopKind.RET, ()),
                Microop(MicroopKind.LOAD_IMM, (Operand.reg(RAX), Operand.imm(1))),
                Microop(MicroopKind.RET, ()),
            ])
            return MicroopInterpreter().run(crate, "main")

        cases = (
            (Microop(MicroopKind.CMP_R, (Operand.reg(RAX), Operand.reg(RCX), Operand.imm(64))), 0, 0, True),
            (Microop(MicroopKind.CMP_R, (Operand.reg(RAX), Operand.reg(RCX), Operand.imm(32))), 0x101, 0, False),
            (Microop(MicroopKind.TEST_R, (Operand.reg(RAX), Operand.reg(RCX), Operand.imm(64))), 0, 0, True),
            (Microop(MicroopKind.TEST_R, (Operand.reg(RAX), Operand.reg(RCX), Operand.imm(32))), 1, 1, False),
        )
        for producer, lhs, rhs, even_parity in cases:
            assert condition_result(producer, lhs, rhs, CC_P) == int(even_parity), producer
            assert condition_result(producer, lhs, rhs, CC_NP) == int(not even_parity), producer

    def test_atomic_parity_conditions_use_subtraction_result(self):
        """What: XADD/CMPXCHG update PF from their architectural result."""
        data_base = MicroopInterpreter.DATA_BASE

        def condition_result(kind, old, lhs, rhs, width=8):
            crate = self._make_simple_fn([
                Microop(MicroopKind.LOAD_IMM, (Operand.reg(RDI), Operand.imm(data_base))),
                Microop(MicroopKind.LOAD_IMM, (Operand.reg(RAX), Operand.imm(lhs))),
                Microop(MicroopKind.LOAD_IMM, (Operand.reg(RCX), Operand.imm(rhs))),
                Microop(kind, (Operand.mem(RDI, 0), Operand.reg(RCX), Operand.imm(width))),
                Microop(MicroopKind.BR_IF, (Operand.label(7), Operand.cond(CC_P))),
                Microop(MicroopKind.LOAD_IMM, (Operand.reg(RAX), Operand.imm(0))),
                Microop(MicroopKind.RET, ()),
                Microop(MicroopKind.LOAD_IMM, (Operand.reg(RAX), Operand.imm(1))),
                Microop(MicroopKind.RET, ()),
            ], data=old.to_bytes(8, "little"))
            return MicroopInterpreter().run(crate, "main")

        cases = (
            (MicroopKind.ATOMIC_FADD, 0, 0, 0, True),  # result 0, even parity
            (MicroopKind.ATOMIC_FADD, 0, 0, 1, False), # result 1, odd parity
            (MicroopKind.ATOMIC_CAS, 0, 0, 7, True),   # successful compare: 0 - 0
            (MicroopKind.ATOMIC_CAS, 0, 1, 7, False),  # failed compare: 1 - 0
            (MicroopKind.ATOMIC_CAS, 1, 4, 7, True),   # failed compare: 4 - 1 = 3 (even parity)
        )
        for kind, old, lhs, rhs, even_parity in cases:
            assert condition_result(kind, old, lhs, rhs) == int(even_parity), (kind, old, lhs, rhs)

    def test_integer_parity_conditions_match_native_cmp_and_test(self):
        """What: CC_P/CC_NP after CMP_R and TEST_R match native x86 PF."""
        import struct
        import subprocess
        import tempfile
        from pathlib import Path
        from ubeloer_primitives.self_compiler.mom.native_materialize import materialize_crate_to_elf64

        cases = (
            (MicroopKind.CMP_R, 64, 0, 0, True),
            (MicroopKind.CMP_R, 32, 0x101, 0, False),
            (MicroopKind.TEST_R, 64, 0, 0, True),
            (MicroopKind.TEST_R, 32, 1, 1, False),
        )
        for kind, width, lhs, rhs, even_parity in cases:
            for cc, expected in ((CC_P, even_parity), (CC_NP, not even_parity)):
                name = f"{kind.name.lower()}_{width}_{'p' if cc == CC_P else 'np'}"
                mops = [
                    Microop(MicroopKind.LOAD_IMM, (Operand.reg(RAX), Operand.imm(lhs))),
                    Microop(MicroopKind.LOAD_IMM, (Operand.reg(RCX), Operand.imm(rhs))),
                    Microop(kind, (Operand.reg(RAX), Operand.reg(RCX), Operand.imm(width))),
                    Microop(MicroopKind.BR_IF, (Operand.label(6), Operand.cond(cc))),
                    Microop(MicroopKind.LOAD_IMM, (Operand.reg(RAX), Operand.imm(0))),
                    Microop(MicroopKind.RET, ()),
                    Microop(MicroopKind.LOAD_IMM, (Operand.reg(RAX), Operand.imm(1))),
                    Microop(MicroopKind.RET, ()),
                ]
                crate = self._make_simple_fn(mops)
                interp_value = MicroopInterpreter().run(crate, "main")
                elf = materialize_crate_to_elf64(crate, "main", [])
                with tempfile.TemporaryDirectory(prefix="mom-parity-pf-") as td:
                    exe = Path(td) / name
                    exe.write_bytes(elf)
                    exe.chmod(0o755)
                    proc = subprocess.run([str(exe)], capture_output=True, timeout=10)
                assert proc.returncode == 0, (name, proc.stderr)
                native_value = struct.unpack("<q", proc.stdout)[0]
                assert interp_value == int(expected), (name, interp_value, expected)
                assert native_value == interp_value, (name, native_value, interp_value)

    def test_nop(self):
        """What: NOP does nothing."""
        crate = self._make_simple_fn([
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RAX), Operand.imm(42))),
            Microop(MicroopKind.NOP, ()),
            Microop(MicroopKind.NOP, ()),
            Microop(MicroopKind.RET, ()),
        ])
        interp = MicroopInterpreter()
        assert interp.run(crate, "main") == 42

    def test_push_pop(self):
        """What: Push and pop preserve a value."""
        crate = self._make_simple_fn([
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RCX), Operand.imm(42))),
            Microop(MicroopKind.PUSH_R, (Operand.reg(RCX),)),
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RCX), Operand.imm(0))),
            Microop(MicroopKind.POP_R, (Operand.reg(RAX),)),
            Microop(MicroopKind.RET, ()),
        ])
        interp = MicroopInterpreter()
        assert interp.run(crate, "main") == 42

    def test_trap_raises(self):
        """What: TRAP raises MicroopRuntimeError."""
        crate = self._make_simple_fn([
            Microop(MicroopKind.TRAP, ()),
        ])
        interp = MicroopInterpreter()
        with pytest.raises(MicroopRuntimeError, match="TRAP"):
            interp.run(crate, "main")

    def test_store_load_local(self):
        """What: STORE_LOCAL and LOAD_LOCAL round-trip a value."""
        crate = self._make_simple_fn([
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RCX), Operand.imm(42))),
            Microop(MicroopKind.STORE_LOCAL,
                    (Operand.imm(0), Operand.reg(RCX))),
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RCX), Operand.imm(0))),
            Microop(MicroopKind.LOAD_LOCAL,
                    (Operand.reg(RAX), Operand.imm(0))),
            Microop(MicroopKind.RET, ()),
        ])
        interp = MicroopInterpreter()
        assert interp.run(crate, "main") == 42

    def test_u64_wrap_and_logical_shift(self):
        """What: 64-bit GPR arithmetic wraps and SHR_R is a logical shift."""
        crate = self._make_simple_fn([
            Microop(MicroopKind.LOAD_IMM, (Operand.reg(RAX), Operand.imm(-1))),
            Microop(MicroopKind.LOAD_IMM, (Operand.reg(RCX), Operand.imm(1))),
            Microop(MicroopKind.SHR_R, (Operand.reg(RAX), Operand.reg(RCX))),
            Microop(MicroopKind.RET, ()),
        ])
        interp = MicroopInterpreter()
        assert interp.run(crate, "main") == 0x7FFFFFFFFFFFFFFF

        crate = self._make_simple_fn([
            Microop(MicroopKind.LOAD_IMM, (Operand.reg(RAX), Operand.imm(0x7FFFFFFFFFFFFFFF))),
            Microop(MicroopKind.LOAD_IMM, (Operand.reg(RCX), Operand.imm(1))),
            Microop(MicroopKind.ADD_R, (Operand.reg(RAX), Operand.reg(RCX))),
            Microop(MicroopKind.RET, ()),
        ])
        assert MicroopInterpreter().run(crate, "main") == -(1 << 63)

    def test_sysv_stack_arguments_entry(self):
        """What: 7th and 8th entry args are read via [RBP+16] and [RBP+24]."""
        crate = self._make_simple_fn([
            # What: Standard frame prologue: push rbp; mov rbp, rsp.
            Microop(MicroopKind.PUSH_R, (Operand.reg(RBP),)),
            Microop(MicroopKind.MOV_R, (Operand.reg(RBP), Operand.reg(RSP))),
            Microop(MicroopKind.LOAD_R,
                    (Operand.reg(RAX), Operand.mem(RBP, 16))),
            Microop(MicroopKind.LOAD_R,
                    (Operand.reg(RCX), Operand.mem(RBP, 24))),
            Microop(MicroopKind.ADD_R,
                    (Operand.reg(RAX), Operand.reg(RCX))),
            Microop(MicroopKind.RET, ()),
        ])
        args = [1, 2, 3, 4, 5, 6, 200, 11]
        assert MicroopInterpreter().run(crate, "main", args) == 211

    def test_cmp_and_branch(self):
        """What: CMP sets flags, BR_IF branches accordingly."""
        crate = self._make_simple_fn([
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RAX), Operand.imm(5))),
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RCX), Operand.imm(5))),
            Microop(MicroopKind.CMP_R,
                    (Operand.reg(RAX), Operand.reg(RCX))),
            # What: Branch if equal (cc=0).
            Microop(MicroopKind.BR_IF,
                    (Operand.label(5), Operand.cond(0))),
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RAX), Operand.imm(99))),
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RAX), Operand.imm(42))),
            Microop(MicroopKind.RET, ()),
        ])
        interp = MicroopInterpreter()
        assert interp.run(crate, "main") == 42


# =============================================================================
# SECTION 2 -- Function Call Tests
# =============================================================================

class TestMicroopInterpreterCalls:
    """What: Test function calls through the interpreter."""

    def test_direct_call(self):
        """What: Call a function and use its return value."""
        callee = MicroopFn(name="get42", microops=[
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RAX), Operand.imm(42))),
            Microop(MicroopKind.RET, ()),
        ])
        caller = MicroopFn(name="main", microops=[
            Microop(MicroopKind.CALL_DIRECT, (Operand.fn_ref(0),)),
            Microop(MicroopKind.RET, ()),
        ])
        mod = MicroopModule(
            name="test",
            functions=[callee, caller],
            data_segment=DataSegment(),
        )
        crate = MicroopCrate(name="test", modules=[mod])
        interp = MicroopInterpreter()
        assert interp.run(crate, "main") == 42

    def test_direct_call_stack_arguments(self):
        """What: CALL leaves a return slot so [RBP+16]/[RBP+24] are arg7/arg8."""
        callee = MicroopFn(name="sum_stack_args", microops=[
            Microop(MicroopKind.PUSH_R, (Operand.reg(RBP),)),
            Microop(MicroopKind.MOV_R, (Operand.reg(RBP), Operand.reg(RSP))),
            Microop(MicroopKind.LOAD_R,
                    (Operand.reg(RAX), Operand.mem(RBP, 16))),
            Microop(MicroopKind.LOAD_R,
                    (Operand.reg(RCX), Operand.mem(RBP, 24))),
            Microop(MicroopKind.ADD_R,
                    (Operand.reg(RAX), Operand.reg(RCX))),
            Microop(MicroopKind.MOV_R, (Operand.reg(RSP), Operand.reg(RBP))),
            Microop(MicroopKind.POP_R, (Operand.reg(RBP),)),
            Microop(MicroopKind.RET, ()),
        ])
        caller = MicroopFn(name="main", microops=[
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RCX), Operand.imm(11))),   # arg8
            Microop(MicroopKind.PUSH_R, (Operand.reg(RCX),)),
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RDX), Operand.imm(200))),  # arg7
            Microop(MicroopKind.PUSH_R, (Operand.reg(RDX),)),
            Microop(MicroopKind.CALL_DIRECT, (Operand.fn_ref(0),)),
            Microop(MicroopKind.RET, ()),
        ])
        mod = MicroopModule(
            name="test",
            functions=[callee, caller],
            data_segment=DataSegment(),
        )
        crate = MicroopCrate(name="test", modules=[mod])
        interp = MicroopInterpreter()
        assert interp.run(crate, "main") == 211


# =============================================================================
# SECTION 3 -- Syscall Simulation Tests
# =============================================================================

class TestMicroopSyscallSimulation:
    """What: Test simulated syscalls."""

    def _make_fn(self, microops):
        fn = MicroopFn(name="main", microops=microops)
        mod = MicroopModule(name="test", functions=[fn],
                            data_segment=DataSegment())
        return MicroopCrate(name="test", modules=[mod])

    def test_exit_syscall(self):
        """What: exit_group(231) with code 42 returns 42."""
        crate = self._make_fn([
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RDI), Operand.imm(42))),
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RAX), Operand.imm(231))),
            Microop(MicroopKind.SYSCALL, ()),
        ])
        interp = MicroopInterpreter()
        assert interp.run(crate, "main") == 42

    def test_mmap_returns_nonzero(self):
        """What: mmap syscall returns a non-zero address."""
        crate = self._make_fn([
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RAX), Operand.imm(9))),
            Microop(MicroopKind.LOAD_IMM,
                    (Operand.reg(RSI), Operand.imm(4096))),
            Microop(MicroopKind.SYSCALL, ()),
            Microop(MicroopKind.RET, ()),
        ])
        interp = MicroopInterpreter()
        result = interp.run(crate, "main")
        assert result > 0  # What: Should be a valid heap address.


class TestMicroopInterpreterFloatF64:
    """What: Direct interpreter regression tests for IEEE-754 FDIV and FCVT_I2F/FCVT_F2I."""

    def _make_fn(self, microops):
        fn = MicroopFn(name="main", microops=microops)
        mod = MicroopModule(name="test", functions=[fn], data_segment=DataSegment())
        return MicroopCrate(name="test", modules=[mod])

    def test_fcvt_i2f_and_f2i_truncation_and_boundaries(self):
        import math
        from ubeloer_primitives.self_compiler.mom.microop import PhysReg, RegClass

        xmm0 = Operand.reg(PhysReg(RegClass.XMM, 0))
        xmm1 = Operand.reg(PhysReg(RegClass.XMM, 1))
        xmm15 = Operand.reg(PhysReg(RegClass.XMM, 15))
        rax = Operand.reg(RAX)
        rdi = Operand.reg(RDI)
        rsi = Operand.reg(RSI)

        # Signed i64 -> f64 -> fdiv -> trunc toward zero -> i64
        crate = self._make_fn([
            Microop(MicroopKind.FCVT_I2F, (xmm0, rdi)),
            Microop(MicroopKind.FCVT_I2F, (xmm15, rsi)),
            Microop(MicroopKind.FDIV, (xmm0, xmm15)),
            Microop(MicroopKind.FCVT_F2I, (rax, xmm0)),
            Microop(MicroopKind.RET, ()),
        ])
        interp = MicroopInterpreter()
        assert interp.run(crate, "main", [7, 2]) == 3
        assert interp.run(crate, "main", [-7, 2]) == -3
        assert interp.run(crate, "main", [0, -1]) == 0
        assert interp.run(crate, "main", [-(1 << 63), 1]) == -(1 << 63)
        assert interp.run(crate, "main", [(1 << 63) - 1024, 1]) == (1 << 63) - 1024

        # Out-of-range (+2^63, -2^63*2, +inf, -inf, NaN) -> x86 CVTTSD2SI indefinite (-2^63)
        indef = -(1 << 63)
        for num, den in ((1, 0), (-1, 0), (0, 0)):
            assert interp.run(crate, "main", [num, den]) == indef

        # +2^63 via (2^62) + (2^62) -> exactly +9223372036854775808.0 -> indefinite
        overflow_crate = self._make_fn([
            Microop(MicroopKind.FCVT_I2F, (xmm0, rdi)),
            Microop(MicroopKind.FMOV, (xmm1, xmm0)),
            Microop(MicroopKind.FADD, (xmm0, xmm1)),
            Microop(MicroopKind.FCVT_F2I, (rax, xmm0)),
            Microop(MicroopKind.RET, ()),
        ])
        assert interp.run(overflow_crate, "main", [1 << 62]) == indef
        assert interp.run(overflow_crate, "main", [-(1 << 63)]) == indef  # -2^64 -> indefinite

    def test_fdiv_ieee754_signed_zero_infinities_and_nan(self):
        import math
        from ubeloer_primitives.self_compiler.mom.microop import PhysReg, RegClass

        xmm0 = Operand.reg(PhysReg(RegClass.XMM, 0))
        xmm1 = Operand.reg(PhysReg(RegClass.XMM, 1))
        xmm2 = Operand.reg(PhysReg(RegClass.XMM, 2))
        rdi = Operand.reg(RDI)
        rsi = Operand.reg(RSI)
        rdx = Operand.reg(RDX)

        # Build signed zero via 0.0 / (-1.0) = -0.0, then divide rdi by it.
        crate = self._make_fn([
            Microop(MicroopKind.FCVT_I2F, (xmm0, rdi)),   # numerator
            Microop(MicroopKind.FCVT_I2F, (xmm1, rsi)),   # 0
            Microop(MicroopKind.FCVT_I2F, (xmm2, rdx)),   # +1 or -1 -> gives +0.0 or -0.0
            Microop(MicroopKind.FDIV, (xmm1, xmm2)),      # xmm1 = +/-0.0
            Microop(MicroopKind.FDIV, (xmm0, xmm1)),      # xmm0 = num / (+/-0.0)
            Microop(MicroopKind.RET, ()),
        ])
        interp = MicroopInterpreter()
        interp.run(crate, "main", [1, 0, 1])
        assert math.isinf(interp._xmms[0]) and interp._xmms[0] > 0.0
        interp.run(crate, "main", [1, 0, -1])
        assert math.isinf(interp._xmms[0]) and interp._xmms[0] < 0.0
        interp.run(crate, "main", [-1, 0, 1])
        assert math.isinf(interp._xmms[0]) and interp._xmms[0] < 0.0
        interp.run(crate, "main", [-1, 0, -1])
        assert math.isinf(interp._xmms[0]) and interp._xmms[0] > 0.0
        interp.run(crate, "main", [0, 0, 1])
        assert math.isnan(interp._xmms[0])
        interp.run(crate, "main", [0, 0, -1])
        assert math.isnan(interp._xmms[0])

    def test_fcvt_fail_closed_malformed_operands(self):
        import pytest
        from ubeloer_primitives.self_compiler.mom.microop import PhysReg, RegClass
        from ubeloer_primitives.self_compiler.mom.interpreter import MicroopRuntimeError

        xmm0 = Operand.reg(PhysReg(RegClass.XMM, 0))
        xmm16 = Operand.reg(PhysReg(RegClass.XMM, 16))
        gpr_neg = Operand.reg(PhysReg(RegClass.GPR, -1))
        gpr21 = Operand.reg(PhysReg(RegClass.GPR, 21))
        rax = Operand.reg(RAX)
        bad_ops = [
            Microop(MicroopKind.FCVT_I2F, (xmm0,)),
            Microop(MicroopKind.FCVT_I2F, (rax, xmm0)),
            Microop(MicroopKind.FCVT_I2F, (xmm0, xmm0)),
            Microop(MicroopKind.FCVT_I2F, (xmm16, rax)),
            Microop(MicroopKind.FCVT_I2F, (xmm0, gpr_neg)),
            Microop(MicroopKind.FCVT_I2F, (xmm0, gpr21)),
            Microop(MicroopKind.FCVT_I2F, (xmm0, Operand.imm(1))),
            Microop(MicroopKind.FCVT_F2I, (rax,)),
            Microop(MicroopKind.FCVT_F2I, (xmm0, xmm0)),
            Microop(MicroopKind.FCVT_F2I, (rax, Operand.imm(1))),
            Microop(MicroopKind.FCVT_F2I, (rax, xmm16)),
            Microop(MicroopKind.FCVT_F2I, (gpr_neg, xmm0)),
            Microop(MicroopKind.FCVT_F2I, (gpr21, xmm0)),
            Microop(MicroopKind.FCVT_F2I, (rax, Operand.imm(1))),
        ]
        for mop in bad_ops:
            crate = self._make_fn([mop, Microop(MicroopKind.RET, ())])
            with pytest.raises(MicroopRuntimeError):
                MicroopInterpreter().run(crate, "main")

    def test_movq_xmm_gpr_bit_preserving_and_flag_inert(self):
        import struct
        from ubeloer_primitives.self_compiler.mom.microop import PhysReg, RegClass, RDI, RSI, R12, CC_EQ

        xmm0 = Operand.reg(PhysReg(RegClass.XMM, 0))
        xmm15 = Operand.reg(PhysReg(RegClass.XMM, 15))
        rax = Operand.reg(RAX)
        rdi = Operand.reg(RDI)
        rsi = Operand.reg(RSI)
        r12 = Operand.reg(R12)
        g16 = Operand.reg(PhysReg(RegClass.GPR, 16))
        g19 = Operand.reg(PhysReg(RegClass.GPR, 19))

        patterns = [
            0x0000000000000000,  # +0.0
            0x8000000000000000,  # -0.0
            0x7FF0000000000000,  # +inf
            0xFFF0000000000000,  # -inf
            0x7FF8000000000001,  # +qNaN payload
            0xFFF8000012345678,  # -qNaN payload
            0x7FF0000000000001,  # sNaN payload
            0x0000000000000001,  # +min subnormal
            0x8000000000000001,  # -min subnormal
            0x3FF8000000000000,  # 1.5
        ]
        # Round-trip through virtual GPR16 -> XMM15 -> R12 -> XMM0 -> virtual GPR19 -> RAX
        rt_crate = self._make_fn([
            Microop(MicroopKind.MOV_R, (g16, rdi)),
            Microop(MicroopKind.MOVQ_TO_XMM, (xmm15, g16)),
            Microop(MicroopKind.MOVQ_FROM_XMM, (r12, xmm15)),
            Microop(MicroopKind.MOVQ_TO_XMM, (xmm0, r12)),
            Microop(MicroopKind.MOVQ_FROM_XMM, (g19, xmm0)),
            Microop(MicroopKind.MOV_R, (rax, g19)),
            Microop(MicroopKind.RET, ()),
        ])
        for bits in patterns:
            signed_in = struct.unpack("<q", struct.pack("<Q", bits))[0]
            got = MicroopInterpreter().run(rt_crate, "main", [signed_in])
            assert (got & 0xFFFFFFFFFFFFFFFF) == bits

        # Arithmetic interop: 1.5 + 2.5 = 4.0 (0x4010000000000000)
        add_crate = self._make_fn([
            Microop(MicroopKind.MOVQ_TO_XMM, (xmm0, rdi)),
            Microop(MicroopKind.MOVQ_TO_XMM, (xmm15, rsi)),
            Microop(MicroopKind.FADD, (xmm0, xmm15)),
            Microop(MicroopKind.MOVQ_FROM_XMM, (rax, xmm0)),
            Microop(MicroopKind.RET, ()),
        ])
        b15 = struct.unpack("<q", struct.pack("<d", 1.5))[0]
        b25 = struct.unpack("<q", struct.pack("<d", 2.5))[0]
        b40 = struct.unpack("<q", struct.pack("<d", 4.0))[0]
        assert MicroopInterpreter().run(add_crate, "main", [b15, b25]) == b40

        # Flag preservation across MOVQ_TO_XMM and MOVQ_FROM_XMM
        flag_crate = self._make_fn([
            Microop(MicroopKind.CMP_R, (rdi, Operand.imm(7), Operand.imm(64))),
            Microop(MicroopKind.MOVQ_TO_XMM, (xmm0, rdi)),
            Microop(MicroopKind.MOVQ_FROM_XMM, (r12, xmm0)),
            Microop(MicroopKind.BR_IF, (Operand.label(6), Operand.cond(CC_EQ))),
            Microop(MicroopKind.LOAD_IMM, (rax, Operand.imm(11))),
            Microop(MicroopKind.RET, ()),
            Microop(MicroopKind.LOAD_IMM, (rax, Operand.imm(22))),
            Microop(MicroopKind.RET, ()),
        ])
        assert MicroopInterpreter().run(flag_crate, "main", [7]) == 22
        assert MicroopInterpreter().run(flag_crate, "main", [8]) == 11

    def test_movq_xmm_gpr_fail_closed_malformed_operands(self):
        import pytest
        from ubeloer_primitives.self_compiler.mom.microop import PhysReg, RegClass
        from ubeloer_primitives.self_compiler.mom.interpreter import MicroopRuntimeError

        xmm0 = Operand.reg(PhysReg(RegClass.XMM, 0))
        xmm_neg = Operand.reg(PhysReg(RegClass.XMM, -1))
        xmm16 = Operand.reg(PhysReg(RegClass.XMM, 16))
        gpr_neg = Operand.reg(PhysReg(RegClass.GPR, -1))
        gpr21 = Operand.reg(PhysReg(RegClass.GPR, 21))
        stk0 = Operand.reg(PhysReg(RegClass.STACK, 0))
        rax = Operand.reg(RAX)
        bad_ops = [
            Microop(MicroopKind.MOVQ_TO_XMM, (xmm0,)),
            Microop(MicroopKind.MOVQ_TO_XMM, (xmm0, rax, rax)),
            Microop(MicroopKind.MOVQ_TO_XMM, (rax, rax)),
            Microop(MicroopKind.MOVQ_TO_XMM, (xmm0, xmm0)),
            Microop(MicroopKind.MOVQ_TO_XMM, (xmm0, stk0)),
            Microop(MicroopKind.MOVQ_TO_XMM, (xmm_neg, rax)),
            Microop(MicroopKind.MOVQ_TO_XMM, (xmm16, rax)),
            Microop(MicroopKind.MOVQ_TO_XMM, (xmm0, gpr_neg)),
            Microop(MicroopKind.MOVQ_TO_XMM, (xmm0, gpr21)),
            Microop(MicroopKind.MOVQ_TO_XMM, (xmm0, Operand.imm(1))),
            Microop(MicroopKind.MOVQ_TO_XMM, (xmm0, Operand.mem(RAX, 0))),
            Microop(MicroopKind.MOVQ_FROM_XMM, (rax,)),
            Microop(MicroopKind.MOVQ_FROM_XMM, (rax, xmm0, xmm0)),
            Microop(MicroopKind.MOVQ_FROM_XMM, (xmm0, xmm0)),
            Microop(MicroopKind.MOVQ_FROM_XMM, (rax, rax)),
            Microop(MicroopKind.MOVQ_FROM_XMM, (stk0, xmm0)),
            Microop(MicroopKind.MOVQ_FROM_XMM, (gpr_neg, xmm0)),
            Microop(MicroopKind.MOVQ_FROM_XMM, (gpr21, xmm0)),
            Microop(MicroopKind.MOVQ_FROM_XMM, (rax, xmm_neg)),
            Microop(MicroopKind.MOVQ_FROM_XMM, (rax, xmm16)),
            Microop(MicroopKind.MOVQ_FROM_XMM, (rax, Operand.imm(1))),
            Microop(MicroopKind.MOVQ_FROM_XMM, (Operand.mem(RAX, 0), xmm0)),
        ]
        for mop in bad_ops:
            crate = self._make_fn([mop, Microop(MicroopKind.RET, ())])
            with pytest.raises(MicroopRuntimeError):
                MicroopInterpreter().run(crate, "main")

    def test_fsqrt_ieee754_semantics_and_rflags_inert(self):
        import math
        import struct
        from ubeloer_primitives.self_compiler.mom.microop import PhysReg, RegClass, RDI, CC_EQ

        xmm0 = Operand.reg(PhysReg(RegClass.XMM, 0))
        xmm8 = Operand.reg(PhysReg(RegClass.XMM, 8))
        xmm15 = Operand.reg(PhysReg(RegClass.XMM, 15))
        rax = Operand.reg(RAX)
        rdi = Operand.reg(RDI)

        # dst == src (XMM0) and dst != src (XMM15, XMM8)
        same_crate = self._make_fn([
            Microop(MicroopKind.MOVQ_TO_XMM, (xmm0, rdi)),
            Microop(MicroopKind.FSQRT, (xmm0, xmm0)),
            Microop(MicroopKind.MOVQ_FROM_XMM, (rax, xmm0)),
            Microop(MicroopKind.RET, ()),
        ])
        diff_crate = self._make_fn([
            Microop(MicroopKind.MOVQ_TO_XMM, (xmm8, rdi)),
            Microop(MicroopKind.FSQRT, (xmm15, xmm8)),
            Microop(MicroopKind.MOVQ_FROM_XMM, (rax, xmm15)),
            Microop(MicroopKind.RET, ()),
        ])

        def _f64_bits(v: float) -> int:
            return struct.unpack("<Q", struct.pack("<d", v))[0]

        exact_cases = [
            (_f64_bits(0.25), _f64_bits(0.5)),
            (_f64_bits(2.0), _f64_bits(math.sqrt(2.0))),
            (_f64_bits(9.0), _f64_bits(3.0)),
            (_f64_bits(169.0), _f64_bits(13.0)),
            (0x0000000000000001, _f64_bits(math.sqrt(struct.unpack("<d", struct.pack("<Q", 1))[0]))),
            (0x0000000000000000, 0x0000000000000000),  # +0.0 -> +0.0
            (0x8000000000000000, 0x8000000000000000),  # -0.0 -> -0.0
            (0x7FF0000000000000, 0x7FF0000000000000),  # +inf -> +inf
            (0x7FF0000000000001, 0x7FF8000000000001),  # +sNaN -> +qNaN (quiet bit set, payload preserved)
            (0xFFF0000012345678, 0xFFF8000012345678),  # -sNaN -> -qNaN (quiet bit set, sign+payload preserved)
            (0x7FF8000000000001, 0x7FF8000000000001),  # +qNaN preserved
        ]
        for in_bits, exp_bits in exact_cases:
            s_in = struct.unpack("<q", struct.pack("<Q", in_bits))[0]
            assert (MicroopInterpreter().run(same_crate, "main", [s_in]) & 0xFFFFFFFFFFFFFFFF) == exp_bits
            interp = MicroopInterpreter()
            assert (interp.run(diff_crate, "main", [s_in]) & 0xFFFFFFFFFFFFFFFF) == exp_bits
            # Verify src XMM8 was not clobbered when dst != src
            assert _f64_bits(interp._xmms[8]) == in_bits

        nan_inputs = [
            _f64_bits(-1.0),
            _f64_bits(-0.25),
            0xFFF0000000000000,  # -inf
            0x7FF8000000000001,  # qNaN
            0x7FF0000000000001,  # sNaN
        ]
        for in_bits in nan_inputs:
            s_in = struct.unpack("<q", struct.pack("<Q", in_bits))[0]
            for cr in (same_crate, diff_crate):
                got_bits = MicroopInterpreter().run(cr, "main", [s_in]) & 0xFFFFFFFFFFFFFFFF
                got_f = struct.unpack("<d", struct.pack("<Q", got_bits))[0]
                assert math.isnan(got_f)

        # RFLAGS-inert across FSQRT (MXCSR exception state not modeled)
        flag_crate = self._make_fn([
            Microop(MicroopKind.MOVQ_TO_XMM, (xmm8, Operand.reg(RDI))),
            Microop(MicroopKind.CMP_R, (rdi, Operand.imm(9), Operand.imm(64))),
            Microop(MicroopKind.FSQRT, (xmm15, xmm8)),
            Microop(MicroopKind.BR_IF, (Operand.label(6), Operand.cond(CC_EQ))),
            Microop(MicroopKind.LOAD_IMM, (rax, Operand.imm(11))),
            Microop(MicroopKind.RET, ()),
            Microop(MicroopKind.LOAD_IMM, (rax, Operand.imm(22))),
            Microop(MicroopKind.RET, ()),
        ])
        assert MicroopInterpreter().run(flag_crate, "main", [9]) == 22
        assert MicroopInterpreter().run(flag_crate, "main", [10]) == 11

    def test_fsqrt_fail_closed_malformed_operands(self):
        import pytest
        from ubeloer_primitives.self_compiler.mom.microop import PhysReg, RegClass
        from ubeloer_primitives.self_compiler.mom.interpreter import MicroopRuntimeError

        xmm0 = Operand.reg(PhysReg(RegClass.XMM, 0))
        xmm_neg = Operand.reg(PhysReg(RegClass.XMM, -1))
        xmm16 = Operand.reg(PhysReg(RegClass.XMM, 16))
        stk0 = Operand.reg(PhysReg(RegClass.STACK, 0))
        rax = Operand.reg(RAX)
        bad_ops = [
            Microop(MicroopKind.FSQRT, ()),
            Microop(MicroopKind.FSQRT, (xmm0,)),
            Microop(MicroopKind.FSQRT, (xmm0, xmm0, xmm0)),
            Microop(MicroopKind.FSQRT, (rax, xmm0)),
            Microop(MicroopKind.FSQRT, (xmm0, rax)),
            Microop(MicroopKind.FSQRT, (stk0, xmm0)),
            Microop(MicroopKind.FSQRT, (xmm0, stk0)),
            Microop(MicroopKind.FSQRT, (xmm_neg, xmm0)),
            Microop(MicroopKind.FSQRT, (xmm16, xmm0)),
            Microop(MicroopKind.FSQRT, (xmm0, xmm_neg)),
            Microop(MicroopKind.FSQRT, (xmm0, xmm16)),
            Microop(MicroopKind.FSQRT, (xmm0, Operand.imm(4))),
            Microop(MicroopKind.FSQRT, (xmm0, Operand.mem(RAX, 0))),
        ]
        for mop in bad_ops:
            crate = self._make_fn([mop, Microop(MicroopKind.RET, ())])
            with pytest.raises(MicroopRuntimeError):
                MicroopInterpreter().run(crate, "main")

    def test_fmax_fmin_semantics_ties_nans_and_flags(self):
        """A5a: FMAX (0x2E) / FMIN (0x2F) exact SSE2 MAXSD/MINSD selection,
        signed-zero ties, qNaN/sNaN bit preservation, and RFLAGS-inertness."""
        import struct
        from ubeloer_primitives.self_compiler.mom.microop import PhysReg, RegClass, RDI, RSI, CC_EQ

        assert MicroopKind.FMAX == 0x2E
        assert MicroopKind.FMIN == 0x2F

        def _f64_bits(v: float) -> int:
            return struct.unpack("<Q", struct.pack("<d", v))[0]

        def _s64(u: int) -> int:
            return struct.unpack("<q", struct.pack("<Q", u))[0]

        xmm8 = Operand.reg(PhysReg(RegClass.XMM, 8))
        xmm15 = Operand.reg(PhysReg(RegClass.XMM, 15))
        rax = Operand.reg(RAX)
        rdi = Operand.reg(RDI)
        rsi = Operand.reg(RSI)

        pos_zero = 0x0000000000000000
        neg_zero = 0x8000000000000000
        pos_inf = 0x7FF0000000000000
        neg_inf = 0xFFF0000000000000
        min_sub = 0x0000000000000001
        neg_sub = 0x8000000000000001
        qnan1 = 0x7FF8000000000123
        qnan2 = 0xFFF8000000000456
        snan1 = 0x7FF0000000000001
        snan2 = 0xFFF0000012345678

        # (a_bits, b_bits, expected_fmax_bits, expected_fmin_bits)
        cases = [
            (_f64_bits(3.5), _f64_bits(1.25), _f64_bits(3.5), _f64_bits(1.25)),
            (_f64_bits(1.25), _f64_bits(3.5), _f64_bits(3.5), _f64_bits(1.25)),
            (_f64_bits(-2.0), _f64_bits(-5.0), _f64_bits(-2.0), _f64_bits(-5.0)),
            (_f64_bits(-5.0), _f64_bits(-2.0), _f64_bits(-2.0), _f64_bits(-5.0)),
            (_f64_bits(4.0), _f64_bits(4.0), _f64_bits(4.0), _f64_bits(4.0)),
            # +0.0 / -0.0 ties always select src2 verbatim
            (pos_zero, neg_zero, neg_zero, neg_zero),
            (neg_zero, pos_zero, pos_zero, pos_zero),
            # infinities & subnormals
            (pos_inf, _f64_bits(1e300), pos_inf, _f64_bits(1e300)),
            (neg_inf, _f64_bits(-1e300), _f64_bits(-1e300), neg_inf),
            (min_sub, neg_sub, min_sub, neg_sub),
            (neg_sub, min_sub, min_sub, neg_sub),
            # NaNs in either or both operands select src2 verbatim (no canonicalization/quieting)
            (qnan1, _f64_bits(2.0), _f64_bits(2.0), _f64_bits(2.0)),
            (_f64_bits(2.0), qnan1, qnan1, qnan1),
            (snan1, _f64_bits(-3.0), _f64_bits(-3.0), _f64_bits(-3.0)),
            (_f64_bits(-3.0), snan1, snan1, snan1),
            (snan1, neg_zero, neg_zero, neg_zero),
            (neg_zero, snan2, snan2, snan2),
            (qnan1, qnan2, qnan2, qnan2),
            (snan1, snan2, snan2, snan2),
        ]

        for kind, exp_idx in ((MicroopKind.FMAX, 2), (MicroopKind.FMIN, 3)):
            crate = self._make_fn([
                Microop(MicroopKind.MOVQ_TO_XMM, (xmm8, rdi)),
                Microop(MicroopKind.MOVQ_TO_XMM, (xmm15, rsi)),
                Microop(kind, (xmm8, xmm15)),
                Microop(MicroopKind.MOVQ_FROM_XMM, (rax, xmm8)),
                Microop(MicroopKind.RET, ()),
            ])
            for row in cases:
                a_bits, b_bits = row[0], row[1]
                exp_bits = row[exp_idx]
                interp = MicroopInterpreter()
                got = interp.run(crate, "main", [_s64(a_bits), _s64(b_bits)]) & 0xFFFFFFFFFFFFFFFF
                assert got == exp_bits, f"{kind.name}({hex(a_bits)}, {hex(b_bits)}): got {hex(got)} != {hex(exp_bits)}"
                # Verify src2 (XMM15) is not clobbered
                assert _f64_bits(interp._xmms[15]) == b_bits

            # RFLAGS-inert across FMAX/FMIN (MXCSR exception state not modeled)
            flag_crate = self._make_fn([
                Microop(MicroopKind.MOVQ_TO_XMM, (xmm8, rsi)),
                Microop(MicroopKind.MOVQ_TO_XMM, (xmm15, rdi)),
                Microop(MicroopKind.CMP_R, (rdi, Operand.imm(9), Operand.imm(64))),
                Microop(kind, (xmm8, xmm15)),
                Microop(MicroopKind.BR_IF, (Operand.label(7), Operand.cond(CC_EQ))),
                Microop(MicroopKind.LOAD_IMM, (rax, Operand.imm(11))),
                Microop(MicroopKind.RET, ()),
                Microop(MicroopKind.LOAD_IMM, (rax, Operand.imm(22))),
                Microop(MicroopKind.RET, ()),
            ])
            assert MicroopInterpreter().run(flag_crate, "main", [9, _s64(snan1)]) == 22
            assert MicroopInterpreter().run(flag_crate, "main", [10, _s64(snan1)]) == 11

    def test_fmax_fmin_fail_closed_malformed_operands(self):
        import pytest
        from ubeloer_primitives.self_compiler.mom.microop import PhysReg, RegClass
        from ubeloer_primitives.self_compiler.mom.interpreter import MicroopRuntimeError

        xmm0 = Operand.reg(PhysReg(RegClass.XMM, 0))
        xmm_neg = Operand.reg(PhysReg(RegClass.XMM, -1))
        xmm16 = Operand.reg(PhysReg(RegClass.XMM, 16))
        stk0 = Operand.reg(PhysReg(RegClass.STACK, 0))
        rax = Operand.reg(RAX)
        for kind in (MicroopKind.FMAX, MicroopKind.FMIN):
            bad_ops = [
                Microop(kind, ()),
                Microop(kind, (xmm0,)),
                Microop(kind, (xmm0, xmm0, xmm0)),
                Microop(kind, (rax, xmm0)),
                Microop(kind, (xmm0, rax)),
                Microop(kind, (stk0, xmm0)),
                Microop(kind, (xmm0, stk0)),
                Microop(kind, (xmm_neg, xmm0)),
                Microop(kind, (xmm16, xmm0)),
                Microop(kind, (xmm0, xmm_neg)),
                Microop(kind, (xmm0, xmm16)),
                Microop(kind, (xmm0, Operand.imm(4))),
                Microop(kind, (xmm0, Operand.mem(RAX, 0))),
            ]
            for mop in bad_ops:
                crate = self._make_fn([mop, Microop(MicroopKind.RET, ())])
                with pytest.raises(MicroopRuntimeError):
                    MicroopInterpreter().run(crate, "main")

    def test_gpr20_fp_spill_roundtrip_noninterference_fcmp_flags_and_mem_base_reject(self):
        """A6b-core: dedicated virtual GPR20 supports MOVQ round-trip, preserves live
        GPR16..19 intermediates and FCMP flags across restore, and rejects GPR20 as a mem base."""
        import pytest
        import struct
        from ubeloer_primitives.self_compiler.mom.microop import PhysReg, RegClass, RDI, RSI, CC_EQ, CC_ULT
        from ubeloer_primitives.self_compiler.mom.interpreter import MicroopRuntimeError

        rax = Operand.reg(RAX)
        rdi = Operand.reg(RDI)
        rsi = Operand.reg(RSI)
        g16 = Operand.reg(PhysReg(RegClass.GPR, 16))
        g17 = Operand.reg(PhysReg(RegClass.GPR, 17))
        g18 = Operand.reg(PhysReg(RegClass.GPR, 18))
        g19 = Operand.reg(PhysReg(RegClass.GPR, 19))
        g20 = Operand.reg(PhysReg(RegClass.GPR, 20))
        xmm0 = Operand.reg(PhysReg(RegClass.XMM, 0))
        xmm1 = Operand.reg(PhysReg(RegClass.XMM, 1))

        # 1. Bit-exact MOVQ round-trip via GPR20 + live GPR16..19 non-interference
        crate_rt = self._make_fn([
            Microop(MicroopKind.LOAD_IMM, (g16, Operand.imm(0x1111))),
            Microop(MicroopKind.LOAD_IMM, (g17, Operand.imm(0x2222))),
            Microop(MicroopKind.LOAD_IMM, (g18, Operand.imm(0x4444))),
            Microop(MicroopKind.LOAD_IMM, (g19, Operand.imm(0x8888))),
            Microop(MicroopKind.MOVQ_TO_XMM, (xmm0, rdi)),
            Microop(MicroopKind.MOVQ_FROM_XMM, (g20, xmm0)),
            Microop(MicroopKind.MOVQ_TO_XMM, (xmm0, rsi)),
            Microop(MicroopKind.MOVQ_TO_XMM, (xmm0, g20)),
            Microop(MicroopKind.MOVQ_FROM_XMM, (rax, xmm0)),
            Microop(MicroopKind.XOR_R, (rax, g16)),
            Microop(MicroopKind.XOR_R, (rax, g17)),
            Microop(MicroopKind.XOR_R, (rax, g18)),
            Microop(MicroopKind.XOR_R, (rax, g19)),
            Microop(MicroopKind.RET, ()),
        ])
        mask = 0x1111 ^ 0x2222 ^ 0x4444 ^ 0x8888
        for bits in (0x8000000000000000, 0x7FF8000000000123, 0x7FF0000000000001, 0x4045000000000000):
            s_in = struct.unpack("<q", struct.pack("<Q", bits))[0]
            got = MicroopInterpreter().run(crate_rt, "main", [s_in, 0]) & 0xFFFFFFFFFFFFFFFF
            assert got == (bits ^ mask)

        # 2. FCMP flags survive MOVQ_TO_XMM restore from GPR20 before BR_IF
        crate_fcmp = self._make_fn([
            Microop(MicroopKind.MOVQ_TO_XMM, (xmm0, rdi)),
            Microop(MicroopKind.MOVQ_TO_XMM, (xmm1, rsi)),
            Microop(MicroopKind.MOVQ_FROM_XMM, (g20, xmm0)),
            Microop(MicroopKind.FCMP, (xmm1, xmm0)),
            Microop(MicroopKind.MOVQ_TO_XMM, (xmm0, g20)),
            Microop(MicroopKind.BR_IF, (Operand.label(8), Operand.cond(CC_ULT))),
            Microop(MicroopKind.LOAD_IMM, (rax, Operand.imm(10))),
            Microop(MicroopKind.RET, ()),
            Microop(MicroopKind.LOAD_IMM, (rax, Operand.imm(20))),
            Microop(MicroopKind.RET, ()),
        ])
        two = struct.unpack("<q", struct.pack("<d", 2.0))[0]
        five = struct.unpack("<q", struct.pack("<d", 5.0))[0]
        assert MicroopInterpreter().run(crate_fcmp, "main", [five, two]) == 20   # 2.0 < 5.0 -> CF=1
        assert MicroopInterpreter().run(crate_fcmp, "main", [two, five]) == 10   # 5.0 > 2.0 -> CF=0

        # 3. Fail-closed: GPR20 rejected as a memory base across memory-operand microops
        gpr20_phys = PhysReg(RegClass.GPR, 20)
        bad_mem_mops = [
            Microop(MicroopKind.LOAD_R, (rax, Operand.mem(gpr20_phys, 0), Operand.imm(8))),
            Microop(MicroopKind.LOAD_BYTE_R, (rax, Operand.mem(gpr20_phys, 0))),
            Microop(MicroopKind.STORE_R, (Operand.mem(gpr20_phys, 0), rax, Operand.imm(8))),
            Microop(MicroopKind.STORE_BYTE_R, (Operand.mem(gpr20_phys, 0), rax)),
            Microop(MicroopKind.LEA, (rax, Operand.mem(gpr20_phys, 8))),
            Microop(MicroopKind.ATOMIC_STORE, (Operand.mem(gpr20_phys, 0), rax, Operand.imm(8))),
        ]
        for mop in bad_mem_mops:
            crate_bad = self._make_fn([mop, Microop(MicroopKind.RET, ())])
            with pytest.raises(MicroopRuntimeError, match="GPR20"):
                MicroopInterpreter().run(crate_bad, "main")


# =============================================================================
# FOOTER
# =============================================================================
# file: ubeloer_primitives/self_compiler/mom/tests/test_interpreter_microop.py
# proposal: FEAT-2026-05-15-Asthenosphere-ubeloer-self-hosted-completion-v01
# phase: 2.5 (MOM integration)
# version: 0.1.0
