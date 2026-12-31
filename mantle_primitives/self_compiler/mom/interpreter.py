"""
UBELoER v4.0.0 Phase 2.5 -- Microop Interpreter (Correctness Oracle)
=======================================================================
What: Interprets microop instruction streams at the register-machine level.
      Used as a correctness oracle: compile UBELoER programs -> bytecode ->
      microops, run through this interpreter, verify same output as the
      bytecode interpreter.
Why:  This proves the bytecode -> microop lowering preserves semantics.
      Production execution goes through GEODE's own microop materializer;
      this is a testing tool only.

Execution model:
    - Physical register array (16 GPR + 4 lifter scratch + 16 XMM + flags)
    - Stack (byte array with RSP tracking)
    - Data segment (read-only memory for constants)
    - Call stack for function invocations
    - No real syscalls: syscall is simulated (write/exit/mmap stubbed)

Owns: MicroopRuntimeError, InterpreterFrame, MicroopInterpreter
Depends on: __future__, dataclasses, typing, struct, sys, os, ubeloer_primitives
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
import math
import struct

import sys
import os

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
_SELF_COMPILER_DIR = os.path.dirname(_THIS_DIR)
_PRIMITIVES_DIR = os.path.dirname(_SELF_COMPILER_DIR)
_DIRECTIVES_DIR = os.path.dirname(_PRIMITIVES_DIR)
if _DIRECTIVES_DIR not in sys.path:
    sys.path.insert(0, _DIRECTIVES_DIR)

from mantle_primitives.self_compiler.mom.alloca_contract import allocation_contract
from mantle_primitives.self_compiler.mom.indirect_targets import address_taken_functions
from mantle_primitives.self_compiler.mom.static_symbols import static_initializers
from mantle_primitives.self_compiler.mom.microop import (
    FS_TLS_BASE, GS_TLS_BASE, TLS_REGION_SIZE,
    Microop, MicroopKind, Operand,
    MicroopFn, MicroopModule, MicroopCrate,
    PhysReg, RegClass,
    CC_EQ, CC_NE, CC_LT, CC_GT, CC_LE, CC_GE, CC_Z, CC_NZ,
    RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI,
)

_MASK64 = 0xFFFFFFFFFFFFFFFF


def _to_i64(value: int) -> int:
    """What: Normalize a 64-bit GPR value to signed two's complement."""
    value &= _MASK64
    return value - (1 << 64) if value >= (1 << 63) else value


def _gpr_float_result(kind: MicroopKind, lhs: int, rhs: int) -> int:
    """Compute scalar SSE2 binary64 results from GPR bit patterns.

    Select and quiet NaNs explicitly because Python arithmetic can choose a
    different operand's payload, especially for commutative operations.
    """
    lhs &= _MASK64
    rhs &= _MASK64
    magnitude = (1 << 63) - 1
    infinity = 0x7FF0000000000000
    quiet = 0x0008000000000000
    for bits in (lhs, rhs):
        if (bits & magnitude) > infinity:
            return bits | quiet
    a_mag, b_mag = lhs & magnitude, rhs & magnitude
    different_signs = bool((lhs ^ rhs) >> 63)
    invalid = (
        (kind is MicroopKind.FADD and a_mag == b_mag == infinity and different_signs)
        or (kind is MicroopKind.FSUB and a_mag == b_mag == infinity and not different_signs)
        or (kind is MicroopKind.FMUL and
            ((a_mag == infinity and b_mag == 0) or (b_mag == infinity and a_mag == 0)))
        or (kind is MicroopKind.FDIV and
            ((a_mag == b_mag == 0) or (a_mag == b_mag == infinity)))
    )
    if invalid:
        return 0xFFF8000000000000  # SSE2 indefinite quiet NaN
    if kind is MicroopKind.FDIV and b_mag == 0:
        return ((lhs ^ rhs) & (1 << 63)) | infinity
    a = struct.unpack("<d", struct.pack("<Q", lhs))[0]
    b = struct.unpack("<d", struct.pack("<Q", rhs))[0]
    if kind is MicroopKind.FADD:
        result = a + b
    elif kind is MicroopKind.FSUB:
        result = a - b
    elif kind is MicroopKind.FMUL:
        result = a * b
    else:
        result = a / b
    return struct.unpack("<Q", struct.pack("<d", result))[0]


# =============================================================================
# SECTION 1 -- Interpreter State
# =============================================================================

class MicroopRuntimeError(Exception):
    """What: Error during microop interpretation."""
    pass


@dataclass
class InterpreterFrame:
    """
    What: A call frame on the microop interpreter's call stack.
    Why:  Tracks the function being executed and the return address.
    """
    fn_name: str
    return_mop_idx: int  # What: Microop index to resume in the caller.
    saved_rbp: int = 0   # What: Saved frame pointer value.


class MicroopInterpreter:
    """
    What: Interprets MicroopCrate instruction streams.
    Why:  Correctness oracle for the bytecode -> microop lowering.

    Usage:
        interp = MicroopInterpreter()
        result = interp.run(microop_crate, "main", [42])
    """

    MAX_STEPS = 500_000  # What: Safety limit.
    STACK_SIZE = 65536   # What: 64KB stack.
    DATA_BASE = 0x20000000   # What: Synthetic mapped base for lifted ELF data/rodata/bss.
    DATA_STRIDE = 0x01000000

    def __init__(self) -> None:
        # What: 16 architectural GPRs (0..15) + 4 lifter scratch GPRs (16..19) + 1 FP-spill GPR (20) + 16 XMM registers.
        self._gprs: List[int] = [0] * 21
        self._xmms: List[float] = [0.0] * 16
        # What: Condition flags: (zero, sign, overflow, carry).
        self._flags_zero: bool = False
        self._flags_sign: bool = False
        self._flags_less: bool = False   # What: Signed less-than (SF != OF).
        self._flags_below: bool = False  # What: Unsigned below / carry (CF).
        # What: x86 parity flag (PF). Integer flag setters derive it from even
        #       parity of the low result byte; UCOMISD sets it for unordered NaN.
        #       This is needed by CC_P/CC_NP and PF-aware float lowering.
        self._flags_unord: bool = False
        # What: Stack memory.
        self._stack: bytearray = bytearray(self.STACK_SIZE)
        # What: Data segments indexed by module name.
        self._data_segments: Dict[str, bytes] = {}
        self._externs: Dict[str, int] = {}
        # What: Function table: name -> (MicroopFn, module_name).
        self._fn_table: Dict[str, Tuple[MicroopFn, str]] = {}
        self._fn_addrs: Dict[str, int] = {}
        self._fn_by_addr: Dict[int, Tuple[MicroopFn, str]] = {}
        self._indirect_addrs: set[int] = set()
        # What: Function table by index within module.
        self._fn_by_idx: Dict[int, Tuple[MicroopFn, str]] = {}
        # What: Call stack.
        self._call_stack: List[InterpreterFrame] = []
        # What: Local storage (for STORE_LOCAL/LOAD_LOCAL).
        self._locals: Dict[int, int] = {}
        # What: Step counter.
        self._steps: int = 0
        # What: Heap allocator position.
        self._heap: Dict[int, bytearray] = {}
        self._next_heap_addr: int = 0x10000

    def run(
        self, crate: MicroopCrate, entry: str, args: List[int] = None,
    ) -> int:
        """
        What: Execute a MicroopCrate starting from the named entry function.
        Why:  Top-level API matching the bytecode interpreter's interface.

        Returns the value left in RAX when the entry function returns.
        """
        if args is None:
            args = []

        self._reset()
        self._load_crate(crate)

        # What: Find entry function.
        if entry not in self._fn_table:
            raise MicroopRuntimeError(f"Entry function '{entry}' not found")

        fn, mod_name = self._fn_table[entry]

        # What: Load arguments per System V calling convention.
        # Why:  First six integer args go in GPRs; the rest live on the stack
        #       above the (emulated) return address slot at [RSP].
        arg_regs = [RDI.idx, RSI.idx, RDX.idx, RCX.idx, 8, 9]  # R8=8, R9=9
        stack_args = args[6:] if len(args) > 6 else []
        caller_rsp = self.STACK_SIZE - 8 - 8 * len(stack_args)
        # What: Keep entry RSP 8 mod 16 like a real post-CALL stack pointer.
        misalign = (caller_rsp - 8) % 16
        if misalign:
            caller_rsp -= misalign
        self._gprs[RSP.idx] = caller_rsp
        self._gprs[RBP.idx] = caller_rsp
        for i, arg in enumerate(args):
            if i < 6:
                self._gprs[arg_regs[i]] = _to_i64(arg)
            else:
                self._write_stack(caller_rsp + 8 + 8 * (i - 6), _to_i64(arg))

        # What: Execute the entry function.
        return self._execute_fn(fn, mod_name)

    def _reset(self) -> None:
        """What: Reset interpreter state."""
        self._gprs = [0] * 21
        self._xmms = [0.0] * 16
        self._flags_zero = False
        self._flags_sign = False
        self._flags_less = False
        self._flags_below = False
        self._flags_unord = False
        self._stack = bytearray(self.STACK_SIZE)
        self._data_segments.clear()
        self._externs.clear()
        self._fn_table.clear()
        self._fn_addrs.clear()
        self._fn_by_addr.clear()
        self._indirect_addrs.clear()
        self._fn_by_idx.clear()
        self._call_stack.clear()
        self._locals.clear()
        self._steps = 0
        self._heap.clear()
        # Synthetic TLS pages for lifted FS:/GS: segment overrides.
        self._heap[FS_TLS_BASE] = bytearray(TLS_REGION_SIZE)
        self._heap[GS_TLS_BASE] = bytearray(TLS_REGION_SIZE)
        self._next_heap_addr = 0x10000

    def _load_crate(self, crate: MicroopCrate) -> None:
        """What: Load all modules and functions into the function table."""
        for mod_idx, mod in enumerate(crate.modules):
            try:
                statics = static_initializers(mod.bss_symbols, mod.bss_inits)
            except ValueError as exc:
                raise MicroopRuntimeError(str(exc)) from exc
            for symbol in statics:
                if symbol in self._externs:
                    raise MicroopRuntimeError(f"Duplicate static symbol '{symbol}'")
                self._externs[symbol] = 0  # Reserve the name before allocating storage.
            self._data_segments[mod.name] = mod.data_segment.data
            data = mod.data_segment.data
            if data:
                base = getattr(mod.data_segment, "data_base", None)
                if base is None:
                    base = self.DATA_BASE + mod_idx * self.DATA_STRIDE
                self._heap[base] = bytearray(data)
            for fn_idx, fn in enumerate(mod.functions):
                self._fn_table[fn.name] = (fn, mod.name)
                self._fn_by_idx[fn_idx] = (fn, mod.name)
        # Allocate after loading all data segments so static addresses cannot
        # overlap them. The ordinary memory operations and symbol operations
        # then observe the same bytes.
        for mod in crate.modules:
            statics = static_initializers(mod.bss_symbols, mod.bss_inits)
            if not statics:
                continue
            size = len(statics) * 8
            addr = (self._next_heap_addr + 7) & ~7
            for base, data in sorted(self._heap.items()):
                if addr < base + len(data) and base < addr + size:
                    addr = (base + len(data) + 7) & ~7
            # Match the native data segment, where adjacent statics occupy
            # contiguous bytes even for unaligned accesses spanning slots.
            data = bytearray()
            for symbol, value in statics.items():
                self._externs[symbol] = addr + len(data)
                data.extend(struct.pack("<Q", value & 0xFFFFFFFFFFFFFFFF))
            self._heap[addr] = data
            self._next_heap_addr = addr + size
        # Function addresses are opaque, distinct values in the oracle.
        for i, (name, target) in enumerate(self._fn_table.items()):
            addr = 0x700000000000 + i * 16
            self._fn_addrs[name] = addr
            self._fn_by_addr[addr] = target
        functions = [fn for mod in crate.modules for fn in mod.functions]
        self._indirect_addrs = {
            self._fn_addrs[name] for name in address_taken_functions(functions, self._externs)
        }

    def _execute_fn(self, fn: MicroopFn, mod_name: str) -> int:
        """Execute with bounded, frame-scoped allocations."""
        try:
            allocations, pointer_regs = allocation_contract(fn.microops)
        except ValueError as exc:
            raise MicroopRuntimeError(f"{fn.name}: {exc}") from exc
        if not allocations:
            return self._execute_fn_body(fn, mod_name)
        existing = set(self._heap)
        try:
            return self._execute_fn_body(fn, mod_name)
        finally:
            for addr in set(self._heap) - existing:
                del self._heap[addr]
            for reg in pointer_regs:
                self._gprs[reg] = 0

    def _execute_fn_body(self, fn: MicroopFn, mod_name: str) -> int:
        """What: Execute a function's microop stream to completion."""
        pc = 0
        data = self._data_segments.get(mod_name, b"")

        while pc < len(fn.microops):
            self._steps += 1
            if self._steps > self.MAX_STEPS:
                raise MicroopRuntimeError(
                    f"Execution exceeded {self.MAX_STEPS} steps")

            mop = fn.microops[pc]
            result = self._dispatch(mop, pc, fn, mod_name, data)

            if result is not None:
                if isinstance(result, tuple) and result[0] == "jump":
                    pc = result[1]
                    continue
                elif isinstance(result, tuple) and result[0] == "call":
                    callee_fn, callee_mod = result[1], result[2]
                    self._call_stack.append(InterpreterFrame(
                        fn_name=fn.name,
                        return_mop_idx=pc + 1,
                        saved_rbp=self._gprs[RBP.idx],
                    ))
                    # What: Emulate CALL pushing a return address so callees see
                    #       stack arguments at [rbp+16], [rbp+24], ...
                    ret_rsp = self._gprs[RSP.idx] - 8
                    self._gprs[RSP.idx] = ret_rsp
                    self._write_stack(ret_rsp, 0)
                    caller_locals = self._locals
                    self._locals = {}
                    try:
                        ret_val = self._execute_fn(callee_fn, callee_mod)
                    finally:
                        self._locals = caller_locals
                    self._gprs[RSP.idx] += 8
                    self._gprs[RAX.idx] = ret_val
                    frame = self._call_stack.pop()
                    pc = pc + 1
                    continue
                elif isinstance(result, tuple) and result[0] == "ret":
                    return self._gprs[RAX.idx]
                elif isinstance(result, tuple) and result[0] == "exit":
                    return result[1]

            pc += 1

        return self._gprs[RAX.idx]

    def _dispatch(
        self, mop: Microop, pc: int,
        fn: MicroopFn, mod_name: str, data: bytes,
    ) -> Optional[Any]:
        """What: Dispatch a single microop instruction."""
        k = mop.kind
        ops = mop.operands

        # What: No-op.
        if k == MicroopKind.NOP:
            return None

        # Reject reserved FP-spill virtual GPR20 as a memory base across all memory-operand microops.
        for op in ops:
            if op.tag == "mem" and isinstance(op.value, tuple) and len(op.value) >= 1:
                mem_base = op.value[0]
                if isinstance(mem_base, PhysReg) and mem_base.cls == RegClass.GPR and mem_base.idx == 20:
                    raise MicroopRuntimeError(
                        "GPR20 is reserved for FP spill scratch and cannot be used as a memory base"
                    )

        # What: Register-to-register move.
        if k == MicroopKind.MOV_R:
            dst = self._resolve_reg(ops[0])
            if len(ops) > 1 and ops[1].tag == "imm":
                self._write_gpr(dst, ops[1].value)
            elif len(ops) > 1 and ops[1].tag == "reg":
                src = self._resolve_reg(ops[1])
                self._write_gpr(dst, self._read_gpr(src))
            return None

        # What: Load immediate.
        if k == MicroopKind.LOAD_IMM:
            dst = self._resolve_reg(ops[0])
            val = ops[1].value if len(ops) > 1 else 0
            self._write_gpr(dst, val)
            return None

        if k in (MicroopKind.LOAD_EXTERN, MicroopKind.STORE_EXTERN):
            load = k is MicroopKind.LOAD_EXTERN
            if len(ops) != 2:
                raise MicroopRuntimeError(f"{k.name} requires a symbol and GPR")
            sym, reg_op = (ops[1], ops[0]) if load else (ops[0], ops[1])
            if (sym.tag != "sym" or type(sym.value) is not str or sym.value not in self._externs
                    or reg_op.tag != "reg" or not isinstance(reg_op.value, PhysReg)
                    or reg_op.value.cls is not RegClass.GPR or type(reg_op.value.idx) is not int
                    or not 0 <= reg_op.value.idx <= 20 or reg_op.value.idx == 4):
                raise MicroopRuntimeError(f"Invalid or unresolved {k.name}")
            if load:
                self._write_gpr(reg_op.value, self._read_mem(self._externs[sym.value]))
            else:
                self._write_mem(self._externs[sym.value], self._read_gpr(reg_op.value))
            return None

        # What: Load from data segment (constant reference).
        if k == MicroopKind.LOAD_CONST_REF:
            if (len(ops) != 2 or ops[0].tag != "reg" or ops[1].tag != "data" or
                    type(ops[1].value) is not int or not 0 <= ops[1].value <= len(data) - 8):
                raise MicroopRuntimeError("LOAD_CONST_REF requires a register and an in-bounds data reference")
            dst = self._resolve_reg(ops[0])
            if dst.cls != RegClass.GPR or not 0 <= dst.idx < len(self._gprs):
                raise MicroopRuntimeError("LOAD_CONST_REF requires a valid GPR destination")
            offset = ops[1].value
            val = self._read_data(data, offset)
            self._write_gpr(dst, val)
            return None

        # What: Load from memory.
        if k == MicroopKind.LOAD_R:
            dst = self._resolve_reg(ops[0])
            if len(ops) > 1 and ops[1].tag == "mem":
                base_reg, offset = ops[1].value
                addr = self._read_gpr(base_reg) + offset
                width_bytes = ops[2].value if len(ops) >= 3 and ops[2].tag == "imm" else 8
                if width_bytes == 1:
                    val = self._read_mem_byte(addr)
                elif width_bytes == 2:
                    val = self._read_mem16(addr)
                elif width_bytes == 4:
                    val = self._read_mem32(addr)
                else:
                    val = self._read_mem(addr)
                self._write_gpr(dst, val)
            return None

        # What: Load a single byte, zero-extended into a GPR.
        if k == MicroopKind.LOAD_BYTE_R:
            dst = self._resolve_reg(ops[0])
            if len(ops) > 1 and ops[1].tag == "mem":
                base_reg, offset = ops[1].value
                addr = self._read_gpr(base_reg) + offset
                self._write_gpr(dst, self._read_mem_byte(addr))
            return None

        # What: Store to memory.
        if k == MicroopKind.STORE_R:
            if len(ops) >= 2 and ops[0].tag == "mem":
                base_reg, offset = ops[0].value
                addr = self._read_gpr(base_reg) + offset
                src = self._resolve_reg(ops[1])
                width_bytes = ops[2].value if len(ops) >= 3 and ops[2].tag == "imm" else 8
                if width_bytes == 1:
                    self._write_mem_byte(addr, self._read_gpr(src))
                elif width_bytes == 2:
                    self._write_mem16(addr, self._read_gpr(src))
                elif width_bytes == 4:
                    self._write_mem32(addr, self._read_gpr(src))
                else:
                    self._write_mem(addr, self._read_gpr(src))
            return None

        # What: Store the low byte of a GPR to memory (upper bytes untouched).
        if k == MicroopKind.STORE_BYTE_R:
            if len(ops) >= 2 and ops[0].tag == "mem":
                base_reg, offset = ops[0].value
                addr = self._read_gpr(base_reg) + offset
                src = self._resolve_reg(ops[1])
                self._write_mem_byte(addr, self._read_gpr(src))
            return None

        # What: Atomic exchange/store (`xchg [mem], src`): writes src, old memory -> src.
        if k == MicroopKind.ATOMIC_STORE:
            if len(ops) >= 2 and ops[0].tag == "mem":
                base_reg, offset = ops[0].value
                addr = self._read_gpr(base_reg) + offset
                src = self._resolve_reg(ops[1])
                width_bytes = ops[2].value if len(ops) >= 3 and ops[2].tag == "imm" else 8
                src_val = self._read_gpr(src)
                old = self._read_mem_width(addr, width_bytes)
                self._write_mem_width(addr, width_bytes, src_val)
                if width_bytes in (1, 2):
                    mask = (1 << (width_bytes * 8)) - 1
                    self._write_gpr(src, (src_val & ~mask) | old)
                else:
                    self._write_gpr(src, old)
            return None

        # What: Atomic fetch-add (`xadd [mem], src`): mem += src, old memory -> src.
        if k == MicroopKind.ATOMIC_FADD:
            if len(ops) >= 2 and ops[0].tag == "mem":
                base_reg, offset = ops[0].value
                addr = self._read_gpr(base_reg) + offset
                src = self._resolve_reg(ops[1])
                width_bytes = ops[2].value if len(ops) >= 3 and ops[2].tag == "imm" else 8
                bits = width_bytes * 8
                mask = (1 << bits) - 1
                sign_bit = 1 << (bits - 1)
                src_val = self._read_gpr(src)
                old = self._read_mem_width(addr, width_bytes) & mask
                addend = src_val & mask
                full = old + addend
                result = full & mask
                self._write_mem_width(addr, width_bytes, result)
                if width_bytes in (1, 2):
                    self._write_gpr(src, (src_val & ~mask) | old)
                else:
                    self._write_gpr(src, old)
                # XADD sets the same arithmetic flags as ADD at the operand width.
                sign = (result & sign_bit) != 0
                overflow = ((~(old ^ addend) & (old ^ result) & sign_bit) != 0)
                self._flags_zero = result == 0
                self._flags_sign = sign
                self._flags_less = sign != overflow
                self._flags_below = full > mask
                self._set_parity_flag(result)
            return None

        # What: Atomic compare-exchange (`cmpxchg [mem], src`), expected value in RAX.
        if k == MicroopKind.ATOMIC_CAS:
            if len(ops) >= 2 and ops[0].tag == "mem":
                base_reg, offset = ops[0].value
                addr = self._read_gpr(base_reg) + offset
                src = self._resolve_reg(ops[1])
                width = ops[2].value if len(ops) >= 3 and ops[2].tag == "imm" else 8
                bits = width * 8
                mask = (1 << bits) - 1
                sign_bit = 1 << (bits - 1)
                expected = self._read_gpr(RAX) & mask
                old = self._read_mem_width(addr, width) & mask
                if expected == old:
                    self._write_mem_width(addr, width, self._read_gpr(src))
                    self._flags_zero = True
                    self._flags_sign = False
                    self._flags_less = False
                    self._flags_below = False
                else:
                    # Failure loads memory into RAX (zero-extended for 32-bit) and
                    # sets flags from the expected - memory subtraction.
                    if width in (1, 2):
                        self._write_gpr(RAX, (self._read_gpr(RAX) & ~mask) | old)
                    else:
                        self._write_gpr(RAX, old)
                    ea = expected - (1 << bits) if expected >= sign_bit else expected
                    eb = old - (1 << bits) if old >= sign_bit else old
                    self._flags_zero = False
                    self._flags_sign = (((expected - old) & mask) & sign_bit) != 0
                    self._flags_less = (ea < eb)
                    self._flags_below = (expected < old)
                self._set_parity_flag((expected - old) & mask)
            return None

        # What: LEA (load effective address).
        if k == MicroopKind.LEA:
            dst = self._resolve_reg(ops[0])
            if len(ops) > 1 and ops[1].tag == "mem":
                base_reg, offset = ops[1].value
                self._write_gpr(dst, self._read_gpr(base_reg) + offset)
            return None

        # What: LEA_SYM (address of a symbol -- a fn name) -- Closure Stage 0.
        # Why:  A named-fn-as-value reifies to its real .text code address on the
        #       native ELF path (encoder emits lea+PC32 against the fn symbol). The
        #       abstract oracle has no real text layout, so we resolve the symbol to a
        #       representative NONZERO address: a fn-value never reads back as 0 (the
        #       placeholder bug this fixes), and `(g as i64) > 1000` agrees with the
        #       native binary. The actual indirect CALL is validated on the ELF path
        #       (CALL_INDIRECT is a no-op in the oracle).
        if k == MicroopKind.LEA_SYM:
            if (len(ops) != 2 or ops[0].tag != "reg" or not isinstance(ops[0].value, PhysReg)
                    or ops[0].value.cls is not RegClass.GPR or type(ops[0].value.idx) is not int
                    or not 0 <= ops[0].value.idx <= 20 or ops[0].value.idx == 4
                    or ops[1].tag != "sym" or type(ops[1].value) is not str):
                raise MicroopRuntimeError("LEA_SYM requires a GPR and symbol")
            dst = self._resolve_reg(ops[0])
            symbol = ops[1].value
            if symbol in self._externs:
                self._write_gpr(dst, self._externs[symbol])
            elif symbol in self._fn_addrs:
                self._write_gpr(dst, self._fn_addrs[symbol])
            else:
                raise MicroopRuntimeError(f"Unresolved LEA_SYM '{symbol}'")
            return None

        # What: Store local.
        if k == MicroopKind.STORE_LOCAL:
            if (len(ops) != 2 or ops[0].tag != "imm" or type(ops[0].value) is not int or
                    ops[0].value < 0 or ops[1].tag != "reg"):
                raise MicroopRuntimeError("STORE_LOCAL requires a nonnegative slot and GPR")
            slot = ops[0].value
            src = self._resolve_reg(ops[1])
            if src.cls != RegClass.GPR or not 0 <= src.idx < len(self._gprs):
                raise MicroopRuntimeError("STORE_LOCAL requires a valid GPR")
            self._locals[slot] = self._read_gpr(src)
            return None

        # What: Load local.
        if k == MicroopKind.LOAD_LOCAL:
            if (len(ops) != 2 or ops[0].tag != "reg" or ops[1].tag != "imm" or
                    type(ops[1].value) is not int or ops[1].value < 0):
                raise MicroopRuntimeError("LOAD_LOCAL requires a GPR and nonnegative slot")
            dst = self._resolve_reg(ops[0])
            if dst.cls != RegClass.GPR or not 0 <= dst.idx < len(self._gprs):
                raise MicroopRuntimeError("LOAD_LOCAL requires a valid GPR")
            slot = ops[1].value
            self._write_gpr(dst, self._locals.get(slot, 0))
            return None

        # What: Integer arithmetic.
        if k == MicroopKind.ADD_R:
            if len(ops) == 3:
                if ops[2].tag != "imm" or ops[2].value != 8:
                    raise MicroopRuntimeError("flag-setting ADD_R requires width 8")
                dst = self._resolve_reg(ops[0])
                a = self._read_gpr(dst) & _MASK64
                b = (int(ops[1].value) if ops[1].tag == "imm"
                     else self._read_gpr(self._resolve_reg(ops[1]))) & _MASK64
                full = a + b
                result = full & _MASK64
                sign = bool(result & (1 << 63))
                overflow = bool(~(a ^ b) & (a ^ result) & (1 << 63))
                self._write_gpr(dst, result)
                self._flags_zero = result == 0
                self._flags_sign = sign
                self._flags_less = sign != overflow
                self._flags_below = full > _MASK64
                self._set_parity_flag(result)
                return None
            return self._binary_gpr(ops, lambda a, b: a + b)
        if k == MicroopKind.SUB_R:
            return self._binary_gpr(ops, lambda a, b: a - b)
        if k == MicroopKind.MUL_R:
            return self._binary_gpr(ops, lambda a, b: a * b)
        if k in (MicroopKind.MUL_WIDE, MicroopKind.IMUL_WIDE):
            src = self._resolve_reg(ops[0])
            width = ops[1].value if len(ops) >= 2 and ops[1].tag == "imm" else 8
            bits = width * 8
            mask = (1 << bits) - 1
            sign_bit = 1 << (bits - 1)
            a = self._read_gpr(RAX) & mask
            b = self._read_gpr(src) & mask
            if k == MicroopKind.MUL_WIDE:
                prod = a * b
                carry = prod > mask
            else:
                sa = a - (1 << bits) if a >= sign_bit else a
                sb = b - (1 << bits) if b >= sign_bit else b
                prod = sa * sb
                carry = prod < -sign_bit or prod > sign_bit - 1
            lo = prod & mask
            hi = (prod >> bits) & mask
            self._write_gpr(RAX, lo)
            self._write_gpr(RDX, hi)
            self._flags_below = bool(carry)
            return None
        if k == MicroopKind.DIV_R:
            dst = self._resolve_reg(ops[0])
            divisor_reg = self._resolve_reg(ops[1])
            if len(ops) >= 3:
                # Hardware x86-64 IDIV: two-limb signed dividend (RDX:RAX or EDX:EAX).
                hi_reg = self._resolve_reg(ops[2])
                width = ops[3].value if len(ops) >= 4 and ops[3].tag == "imm" else 64
                mask = (1 << width) - 1
                sign_bit = 1 << (width - 1)
                lo = self._read_gpr(dst) & mask
                hi_u = self._read_gpr(hi_reg) & mask
                hi_s = hi_u - (1 << width) if hi_u >= sign_bit else hi_u
                dividend = (hi_s << width) | lo
                div_u = self._read_gpr(divisor_reg) & mask
                divisor = div_u - (1 << width) if div_u >= sign_bit else div_u
                if divisor == 0:
                    raise MicroopRuntimeError("Division by zero")
                sign = -1 if ((dividend < 0) ^ (divisor < 0)) else 1
                quot = (abs(dividend) // abs(divisor)) * sign
                rem = dividend - quot * divisor
                if quot < -sign_bit or quot > sign_bit - 1:
                    raise MicroopRuntimeError(f"Signed {width * 2}-bit division quotient overflow (#DE)")
                if width == 32:
                    self._write_gpr(PhysReg(RegClass.GPR, 0), quot & 0xFFFFFFFF)  # EAX zero-extended
                    self._write_gpr(PhysReg(RegClass.GPR, 2), rem & 0xFFFFFFFF)   # EDX zero-extended
                else:
                    self._write_gpr(PhysReg(RegClass.GPR, 0), quot)  # RAX = quotient
                    self._write_gpr(PhysReg(RegClass.GPR, 2), rem)   # RDX = remainder
                return None
            dividend = self._read_gpr(dst)
            divisor = self._read_gpr(divisor_reg)
            if divisor == 0:
                raise MicroopRuntimeError("Division by zero")
            # x86-64 IDIV truncates toward zero (unlike Python's floor //).
            sign = -1 if ((dividend < 0) ^ (divisor < 0)) else 1
            quot = (abs(dividend) // abs(divisor)) * sign
            rem = dividend - quot * divisor
            self._write_gpr(PhysReg(RegClass.GPR, 0), quot)  # RAX = quotient
            self._write_gpr(PhysReg(RegClass.GPR, 2), rem)   # RDX = remainder
            return None
        # UMOD_R uses the same hardware division result registers as UDIV_R.
        # The lowering reads RDX for the remainder.
        if k == MicroopKind.UMOD_R:
            if len(ops) != 2 or any(
                op.tag != "reg" or not isinstance(op.value, PhysReg)
                or op.value.cls is not RegClass.GPR or not 0 <= op.value.idx < len(self._gprs)
                for op in ops
            ):
                raise MicroopRuntimeError("UMOD_R requires two GPR operands")
        if k in (MicroopKind.UDIV_R, MicroopKind.UMOD_R):
            dst = self._resolve_reg(ops[0])
            divisor_reg = self._resolve_reg(ops[1])
            if len(ops) >= 3:
                # Hardware x86-64 DIV: two-limb unsigned dividend (RDX:RAX or EDX:EAX).
                hi_reg = self._resolve_reg(ops[2])
                width = ops[3].value if len(ops) >= 4 and ops[3].tag == "imm" else 64
                mask = (1 << width) - 1
                lo = self._read_gpr(dst) & mask
                hi = self._read_gpr(hi_reg) & mask
                dividend = (hi << width) | lo
                divisor = self._read_gpr(divisor_reg) & mask
                if divisor == 0:
                    raise MicroopRuntimeError("Division by zero")
                quot = dividend // divisor
                rem = dividend % divisor
                if quot > mask:
                    raise MicroopRuntimeError(f"Unsigned {width * 2}-bit division quotient overflow (#DE)")
                self._write_gpr(PhysReg(RegClass.GPR, 0), quot)  # RAX = quotient
                self._write_gpr(PhysReg(RegClass.GPR, 2), rem)   # RDX = remainder
                return None
            dividend = self._read_gpr(dst) & 0xFFFFFFFFFFFFFFFF
            divisor = self._read_gpr(divisor_reg) & 0xFFFFFFFFFFFFFFFF
            if divisor == 0:
                raise MicroopRuntimeError("Division by zero")
            self._write_gpr(PhysReg(RegClass.GPR, 0), dividend // divisor)  # RAX = quotient
            self._write_gpr(PhysReg(RegClass.GPR, 2), dividend % divisor)   # RDX = remainder
            return None
        if k == MicroopKind.MOD_R:
            if (len(ops) != 2 or any(op.tag != "reg" or not isinstance(op.value, PhysReg)
                    or op.value.cls is not RegClass.GPR or type(op.value.idx) is not int
                    or not 0 <= op.value.idx < len(self._gprs) or op.value.idx == 4 for op in ops)):
                raise MicroopRuntimeError("MOD_R requires two non-RSP GPRs")
            return self._binary_gpr(ops, lambda a, b: a % b if b != 0 else 0)
        if k == MicroopKind.NEG_R:
            dst = self._resolve_reg(ops[0])
            self._write_gpr(dst, -self._read_gpr(dst))
            return None
        if k == MicroopKind.INC_R:
            dst = self._resolve_reg(ops[0])
            self._write_gpr(dst, self._read_gpr(dst) + 1)
            return None
        if k == MicroopKind.DEC_R:
            dst = self._resolve_reg(ops[0])
            self._write_gpr(dst, self._read_gpr(dst) - 1)
            return None

        # What: Float arithmetic.
        if k == MicroopKind.FADD:
            return self._binary_float(ops, k, lambda a, b: a + b)
        if k == MicroopKind.FSUB:
            return self._binary_float(ops, k, lambda a, b: a - b)
        if k == MicroopKind.FMUL:
            return self._binary_float(ops, k, lambda a, b: a * b)
        if k == MicroopKind.FDIV:
            def _ieee_fdiv(a: float, b: float) -> float:
                if b == 0.0:
                    if math.isnan(a) or a == 0.0:
                        return float("nan")
                    sign = math.copysign(1.0, a) * math.copysign(1.0, b)
                    return math.copysign(math.inf, sign)
                return a / b
            return self._binary_float(ops, k, _ieee_fdiv)
        if k == MicroopKind.FCVT_I2F:
            if len(ops) != 2:
                raise MicroopRuntimeError(f"FCVT_I2F expects 2 operands, got {len(ops)}")
            if ops[0].tag != "reg" or ops[1].tag != "reg":
                raise MicroopRuntimeError(f"FCVT_I2F requires register operands, got {ops!r}")
            dst = self._resolve_reg(ops[0])
            src = self._resolve_reg(ops[1])
            if dst.cls == RegClass.GPR:
                self._check_float_gprs(ops, dst, src)
                bits = struct.unpack("<q", struct.pack("<d", float(self._read_gpr(src))))[0]
                self._write_gpr(dst, bits)
                return None
            if dst.cls != RegClass.XMM or not (0 <= dst.idx < len(self._xmms)):
                raise MicroopRuntimeError(f"FCVT_I2F destination must be XMM0..XMM15, got {dst!r}")
            if src.cls not in (RegClass.GPR, RegClass.STACK):
                raise MicroopRuntimeError(f"FCVT_I2F source must be GPR/STACK, got {src!r}")
            if src.cls == RegClass.GPR and not (0 <= src.idx < len(self._gprs)):
                raise MicroopRuntimeError(f"FCVT_I2F source GPR index out of range: {src.idx}")
            self._xmms[dst.idx] = float(self._read_gpr(src))
            return None
        if k == MicroopKind.FCVT_F2I:
            if len(ops) != 2:
                raise MicroopRuntimeError(f"FCVT_F2I expects 2 operands, got {len(ops)}")
            if ops[0].tag != "reg" or ops[1].tag != "reg":
                raise MicroopRuntimeError(f"FCVT_F2I requires register operands, got {ops!r}")
            dst = self._resolve_reg(ops[0])
            src = self._resolve_reg(ops[1])
            if dst.cls not in (RegClass.GPR, RegClass.STACK):
                raise MicroopRuntimeError(f"FCVT_F2I destination must be GPR/STACK, got {dst!r}")
            if dst.cls == RegClass.GPR and not (0 <= dst.idx < len(self._gprs)):
                raise MicroopRuntimeError(f"FCVT_F2I destination GPR index out of range: {dst.idx}")
            if src.cls == RegClass.GPR:
                self._check_float_gprs(ops, dst, src)
                val = struct.unpack("<d", struct.pack("<Q", self._read_gpr(src) & _MASK64))[0]
            elif src.cls == RegClass.XMM and 0 <= src.idx < len(self._xmms):
                val = self._xmms[src.idx]
            else:
                raise MicroopRuntimeError(f"FCVT_F2I source must be GPR or XMM0..XMM15, got {src!r}")
            if (
                math.isnan(val)
                or math.isinf(val)
                or val < -9223372036854775808.0
                or val >= 9223372036854775808.0
            ):
                # x86-64 CVTTSD2SI r64, xmm indefinite integer value (0x8000000000000000)
                self._write_gpr(dst, -0x8000000000000000)
            else:
                self._write_gpr(dst, int(val))
            return None
        if k == MicroopKind.MOVQ_TO_XMM:
            if len(ops) != 2:
                raise MicroopRuntimeError(f"MOVQ_TO_XMM expects 2 operands, got {len(ops)}")
            if (
                ops[0].tag != "reg"
                or ops[1].tag != "reg"
                or not isinstance(ops[0].value, PhysReg)
                or not isinstance(ops[1].value, PhysReg)
            ):
                raise MicroopRuntimeError(f"MOVQ_TO_XMM requires register operands, got {ops!r}")
            dst = self._resolve_reg(ops[0])
            src = self._resolve_reg(ops[1])
            if dst.cls != RegClass.XMM or not (0 <= dst.idx < len(self._xmms)):
                raise MicroopRuntimeError(f"MOVQ_TO_XMM destination must be XMM0..XMM15, got {dst!r}")
            if src.cls != RegClass.GPR or not (0 <= src.idx < len(self._gprs)):
                raise MicroopRuntimeError(f"MOVQ_TO_XMM source must be GPR0..GPR20, got {src!r}")
            bits = self._read_gpr(src) & _MASK64
            self._xmms[dst.idx] = struct.unpack("<d", struct.pack("<Q", bits))[0]
            return None
        if k == MicroopKind.MOVQ_FROM_XMM:
            if len(ops) != 2:
                raise MicroopRuntimeError(f"MOVQ_FROM_XMM expects 2 operands, got {len(ops)}")
            if (
                ops[0].tag != "reg"
                or ops[1].tag != "reg"
                or not isinstance(ops[0].value, PhysReg)
                or not isinstance(ops[1].value, PhysReg)
            ):
                raise MicroopRuntimeError(f"MOVQ_FROM_XMM requires register operands, got {ops!r}")
            dst = self._resolve_reg(ops[0])
            src = self._resolve_reg(ops[1])
            if dst.cls != RegClass.GPR or not (0 <= dst.idx < len(self._gprs)):
                raise MicroopRuntimeError(f"MOVQ_FROM_XMM destination must be GPR0..GPR20, got {dst!r}")
            if src.cls != RegClass.XMM or not (0 <= src.idx < len(self._xmms)):
                raise MicroopRuntimeError(f"MOVQ_FROM_XMM source must be XMM0..XMM15, got {src!r}")
            val = struct.unpack("<q", struct.pack("<d", self._xmms[src.idx]))[0]
            self._write_gpr(dst, val)
            return None
        if k == MicroopKind.FSQRT:
            if len(ops) != 2:
                raise MicroopRuntimeError(f"FSQRT expects 2 operands, got {len(ops)}")
            if (
                ops[0].tag != "reg"
                or ops[1].tag != "reg"
                or not isinstance(ops[0].value, PhysReg)
                or not isinstance(ops[1].value, PhysReg)
            ):
                raise MicroopRuntimeError(f"FSQRT requires register operands, got {ops!r}")
            dst = self._resolve_reg(ops[0])
            src = self._resolve_reg(ops[1])
            if dst.cls == RegClass.GPR or src.cls == RegClass.GPR:
                self._check_float_gprs(ops, dst, src)
                bits = self._read_gpr(src) & _MASK64
                magnitude = bits & ((1 << 63) - 1)
                infinity = 0x7FF0000000000000
                if magnitude > infinity:
                    result = bits | 0x0008000000000000
                elif bits >> 63 and magnitude != 0:
                    result = 0xFFF8000000000000
                else:
                    val = struct.unpack("<d", struct.pack("<Q", bits))[0]
                    result = struct.unpack("<Q", struct.pack("<d", math.sqrt(val)))[0]
                self._write_gpr(dst, result)
                return None
            if dst.cls != RegClass.XMM or not (0 <= dst.idx < len(self._xmms)):
                raise MicroopRuntimeError(f"FSQRT destination must be XMM0..XMM15, got {dst!r}")
            if src.cls != RegClass.XMM or not (0 <= src.idx < len(self._xmms)):
                raise MicroopRuntimeError(f"FSQRT source must be XMM0..XMM15, got {src!r}")
            val = self._xmms[src.idx]
            if math.isnan(val):
                # Quiet signaling NaNs by setting IEEE-754 quiet bit (bit 51), preserving sign/payload
                bits = struct.unpack("<Q", struct.pack("<d", val))[0]
                self._xmms[dst.idx] = struct.unpack("<d", struct.pack("<Q", bits | 0x0008000000000000))[0]
            elif val < 0.0:
                self._xmms[dst.idx] = math.nan
            elif val == 0.0 or math.isinf(val):
                # Preserves +0.0, -0.0, and +inf bitwise.
                self._xmms[dst.idx] = val
            else:
                self._xmms[dst.idx] = math.sqrt(val)
            return None
        if k in (MicroopKind.FMAX, MicroopKind.FMIN):
            if len(ops) != 2:
                raise MicroopRuntimeError(f"{k.name} expects 2 operands, got {len(ops)}")
            if (
                ops[0].tag != "reg"
                or ops[1].tag != "reg"
                or not isinstance(ops[0].value, PhysReg)
                or not isinstance(ops[1].value, PhysReg)
            ):
                raise MicroopRuntimeError(f"{k.name} requires register operands, got {ops!r}")
            dst = self._resolve_reg(ops[0])
            src = self._resolve_reg(ops[1])
            if dst.cls == RegClass.GPR or src.cls == RegClass.GPR:
                self._check_float_gprs(ops, dst, src)
                a_bits = self._read_gpr(dst) & _MASK64
                b_bits = self._read_gpr(src) & _MASK64
                a = struct.unpack("<d", struct.pack("<Q", a_bits))[0]
                b = struct.unpack("<d", struct.pack("<Q", b_bits))[0]
                # SSE chooses the second operand on equality or unordered.
                first = (a > b) if k == MicroopKind.FMAX else (a < b)
                self._write_gpr(dst, a_bits if first else b_bits)
                return None
            if dst.cls != RegClass.XMM or not (0 <= dst.idx < len(self._xmms)):
                raise MicroopRuntimeError(f"{k.name} destination must be XMM0..XMM15, got {dst!r}")
            if src.cls != RegClass.XMM or not (0 <= src.idx < len(self._xmms)):
                raise MicroopRuntimeError(f"{k.name} source must be XMM0..XMM15, got {src!r}")
            # Exact SSE2 MAXSD/MINSD selection (MXCSR exception status is not modeled):
            # FMAX selects source1 (dst) iff source1 > source2; FMIN iff source1 < source2.
            # Otherwise selects source2 verbatim (including equality, +0.0/-0.0 ties, and
            # unordered NaNs in either operand), preserving exact 64-bit patterns.
            a = self._xmms[dst.idx]
            b = self._xmms[src.idx]
            if k == MicroopKind.FMAX:
                self._xmms[dst.idx] = a if (a > b) else b
            else:
                self._xmms[dst.idx] = a if (a < b) else b
            return None
        if k == MicroopKind.FNEG:
            dst = self._resolve_reg(ops[0])
            if dst.cls == RegClass.XMM:
                self._xmms[dst.idx] = -self._xmms[dst.idx]
            elif dst.cls == RegClass.GPR:
                if len(ops) != 1 or ops[0].tag != "reg" or not 0 <= dst.idx < len(self._gprs):
                    raise MicroopRuntimeError("FNEG requires one valid GPR operand")
                # Flip only the sign bit, including for signaling NaNs and zero.
                self._write_gpr(dst, self._read_gpr(dst) ^ (1 << 63))
            return None
        if k == MicroopKind.FMOV:
            dst = self._resolve_reg(ops[0])
            src = self._resolve_reg(ops[1])
            if dst.cls == RegClass.XMM and src.cls == RegClass.XMM:
                self._xmms[dst.idx] = self._xmms[src.idx]
            elif dst.cls == RegClass.GPR or src.cls == RegClass.GPR:
                self._check_float_gprs(ops, dst, src)
                self._write_gpr(dst, self._read_gpr(src))
            return None
        if k == MicroopKind.FLOAD:
            if (len(ops) != 2 or ops[0].tag != "reg" or ops[1].tag != "data" or
                    type(ops[1].value) is not int or not 0 <= ops[1].value <= len(data) - 8):
                raise MicroopRuntimeError("FLOAD requires a register and an in-bounds data reference")
            dst = self._resolve_reg(ops[0])
            offset = ops[1].value
            val = self._read_data_float(data, offset)
            if dst.cls == RegClass.XMM and 0 <= dst.idx < len(self._xmms):
                self._xmms[dst.idx] = val
            elif dst.cls == RegClass.GPR and 0 <= dst.idx < len(self._gprs):
                self._write_gpr(dst, struct.unpack("<q", data[offset:offset + 8])[0])
            else:
                raise MicroopRuntimeError("FLOAD requires a valid GPR or XMM destination")
            return None
        if k == MicroopKind.FSTORE:
            if (len(ops) != 2 or ops[0].tag != "mem" or ops[1].tag != "reg" or
                    not isinstance(ops[1].value, PhysReg)):
                raise MicroopRuntimeError("FSTORE requires memory and register operands")
            base, offset = ops[0].value
            src = ops[1].value
            if (not isinstance(base, PhysReg) or base.cls != RegClass.GPR or
                    not 0 <= base.idx <= 19 or not isinstance(offset, int) or
                    not -(1 << 31) <= offset < (1 << 31)):
                raise MicroopRuntimeError("FSTORE requires a valid GPR base and signed 32-bit displacement")
            if src.cls == RegClass.GPR and 0 <= src.idx < len(self._gprs):
                bits = self._read_gpr(src)
            elif src.cls == RegClass.XMM and 0 <= src.idx < len(self._xmms):
                bits = struct.unpack("<Q", struct.pack("<d", self._xmms[src.idx]))[0]
            else:
                raise MicroopRuntimeError("FSTORE source must be a valid GPR or XMM register")
            addr = (self._read_gpr(base) + offset) & _MASK64
            # The general memory helper ignores unmapped and partial writes.
            # FSTORE must write all eight bytes or fail without changing memory.
            mapped = (addr + 8 <= len(self._stack) or
                      any(start <= addr and addr + 8 <= start + len(buf)
                          for start, buf in self._heap.items()))
            if not mapped:
                raise MicroopRuntimeError("FSTORE address is outside mapped memory")
            self._write_mem(addr, bits)
            return None
        if k == MicroopKind.FCMP:
            if len(ops) != 2 or any(op.tag != "reg" for op in ops):
                raise MicroopRuntimeError("FCMP requires two register operands")
            l = self._resolve_reg(ops[0])
            r = self._resolve_reg(ops[1])
            if l.cls == RegClass.XMM and r.cls == RegClass.XMM:
                if not (0 <= l.idx < len(self._xmms) and 0 <= r.idx < len(self._xmms)):
                    raise MicroopRuntimeError("FCMP requires valid XMM operands")
                a, b = self._xmms[l.idx], self._xmms[r.idx]
            else:
                self._check_float_gprs(ops, l, r)
                # Lowered scalar floats are binary64 bit patterns in GPRs.
                a = struct.unpack("<d", struct.pack("<Q", self._read_gpr(l) & _MASK64))[0]
                b = struct.unpack("<d", struct.pack("<Q", self._read_gpr(r) & _MASK64))[0]
            # What: Model UCOMISD precisely (NaN bug). If EITHER operand is NaN
            #       the result is UNORDERED: x86 sets ZF=CF=PF=1. The PF-aware
            #       lowering's CC_NP guard corrects the boolean. NaN detected via
            #       the IEEE self-inequality `x != x`.
            unordered = a != a or b != b
            self._flags_unord = unordered
            self._flags_zero = unordered or a == b
            self._flags_below = unordered or a < b
            # UCOMISD clears SF and OF for every outcome. Signed conditions
            # therefore observe SF != OF as false, including for unordered.
            self._flags_less = False
            self._flags_sign = False
            return None

        # What: Bitwise.
        if k == MicroopKind.AND_R:
            return self._binary_gpr(ops, lambda a, b: a & b)
        if k == MicroopKind.OR_R:
            return self._binary_gpr(ops, lambda a, b: a | b)
        if k == MicroopKind.XOR_R:
            return self._binary_gpr(ops, lambda a, b: a ^ b)
        if k == MicroopKind.NOT_R:
            dst = self._resolve_reg(ops[0])
            self._write_gpr(dst, ~self._read_gpr(dst))
            return None
        if k in (MicroopKind.SHL_R, MicroopKind.SHR_R, MicroopKind.SAR_R):
            if len(ops) == 2:
                if k == MicroopKind.SHL_R:
                    return self._binary_gpr(ops, lambda a, b: a << (b & 63))
                if k == MicroopKind.SHR_R:
                    return self._binary_gpr(ops, lambda a, b: (a & _MASK64) >> (b & 63))
                return self._binary_gpr(ops, lambda a, b: a >> (b & 63))
            if len(ops) != 3:
                raise MicroopRuntimeError(
                    f"{k.name} expects 2 or 3 operands, got {len(ops)}"
                )
            if ops[2].tag != "imm":
                raise MicroopRuntimeError(
                    f"{k.name} width operand must be imm, got {ops[2]!r}"
                )
            width = int(ops[2].value)
            if width not in (1, 2, 4, 8):
                raise MicroopRuntimeError(f"unsupported {k.name} width {width}")
            dst = self._resolve_reg(ops[0])
            if ops[1].tag == "imm":
                raw_count = int(ops[1].value) & 0xFF
            else:
                raw_count = self._read_gpr(self._resolve_reg(ops[1])) & 0xFF
            bits = width * 8
            mask = (1 << bits) - 1
            sign_bit = 1 << (bits - 1)
            eff_cnt = raw_count & (0x3F if width == 8 else 0x1F)
            full_orig = self._read_gpr(dst) & _MASK64
            orig = full_orig & mask
            if eff_cnt == 0:
                if width == 4:
                    # Hardware 32-bit shift with effective count 0 zero-extends dst
                    # while preserving all EFLAGS.
                    self._write_gpr(dst, orig)
                return None
            if k == MicroopKind.SHL_R:
                result = (orig << eff_cnt) & mask
                carry = ((orig >> (bits - eff_cnt)) & 1) if eff_cnt <= bits else 0
            elif k == MicroopKind.SHR_R:
                result = orig >> eff_cnt
                carry = ((orig >> (eff_cnt - 1)) & 1) if eff_cnt <= bits else 0
            else:
                signed_orig = orig - (1 << bits) if (orig & sign_bit) else orig
                result = (signed_orig >> eff_cnt) & mask
                carry = (
                    ((orig >> (eff_cnt - 1)) & 1)
                    if eff_cnt < bits
                    else ((orig >> (bits - 1)) & 1)
                )
            if width in (1, 2):
                self._write_gpr(dst, (full_orig & ~mask) | result)
            else:
                self._write_gpr(dst, result)
            zero = result == 0
            sign = (result & sign_bit) != 0
            if eff_cnt == 1:
                if k == MicroopKind.SHL_R:
                    overflow = sign != bool(carry)
                elif k == MicroopKind.SHR_R:
                    overflow = (orig & sign_bit) != 0
                else:
                    overflow = False
            else:
                # x86 defines OF only for count == 1; model deterministically as False
                # for count > 1 (matching SHLD_R/SHRD_R).
                overflow = False
            self._flags_zero = zero
            self._flags_sign = sign
            self._flags_below = bool(carry)
            self._flags_less = sign != overflow
            self._flags_unord = ((result & 0xFF).bit_count() & 1) == 0
            return None

        # What: Double-precision shifts (`shld`/`shrd`): shift dst while pulling
        #       bits from src. Operands: [dst, src, count (imm8 or RCX), width].
        if k in (MicroopKind.SHLD_R, MicroopKind.SHRD_R):
            if len(ops) < 2:
                return None
            dst = self._resolve_reg(ops[0])
            src = self._resolve_reg(ops[1])
            if len(ops) >= 3 and ops[2].tag == "imm":
                raw_count = ops[2].value & 0xFF
            elif len(ops) >= 3:
                raw_count = self._read_gpr(self._resolve_reg(ops[2])) & 0xFF
            else:
                raw_count = 0
            width = ops[3].value if len(ops) >= 4 and ops[3].tag == "imm" else 8
            bits = width * 8
            mask = (1 << bits) - 1
            count = raw_count & (0x3F if bits == 64 else 0x1F)
            if count == 0:
                return None
            d = self._read_gpr(dst) & mask
            s = self._read_gpr(src) & mask
            if k == MicroopKind.SHLD_R:
                result = ((d << count) | (s >> (bits - count))) & mask
                carry = (d >> (bits - count)) & 1
            else:
                result = ((d >> count) | (s << (bits - count))) & mask
                carry = (d >> (count - 1)) & 1
            self._write_gpr(dst, result)
            zero = result == 0
            sign = ((result >> (bits - 1)) & 1) != 0
            # x86 defines OF only for count == 1. For count > 1 this interpreter
            # deterministically models it as clear; callers must not rely on OF.
            overflow = (((d >> (bits - 1)) ^ (result >> (bits - 1))) & 1) != 0 if count == 1 else False
            self._flags_zero = zero
            self._flags_sign = sign
            self._flags_below = bool(carry)
            self._flags_less = sign != overflow
            self._flags_unord = ((result & 0xFF).bit_count() & 1) == 0
            return None

        # What: Rotates (`rol`/`ror`): operands [dst, count (imm8/CL), width].
        if k in (MicroopKind.ROL_R, MicroopKind.ROR_R):
            dst = self._resolve_reg(ops[0])
            if len(ops) >= 2 and ops[1].tag == "imm":
                raw_count = ops[1].value & 0xFF
            elif len(ops) >= 2:
                raw_count = self._read_gpr(self._resolve_reg(ops[1])) & 0xFF
            else:
                raw_count = 0
            width = ops[2].value if len(ops) >= 3 and ops[2].tag == "imm" else 8
            bits = width * 8
            mask = (1 << bits) - 1
            count = raw_count & (0x3F if bits == 64 else 0x1F)
            rot = count % bits
            low = self._read_gpr(dst) & mask
            if rot:
                if k == MicroopKind.ROL_R:
                    result = ((low << rot) | (low >> (bits - rot))) & mask
                else:
                    result = ((low >> rot) | (low << (bits - rot))) & mask
            else:
                result = low
            if width in (1, 2):
                cur = self._read_gpr(dst) & _MASK64
                self._write_gpr(dst, (cur & ~mask) | result)
            else:
                self._write_gpr(dst, result)
            return None

        # What: Bit test/modify (`bt`/`bts`/`btr`/`btc` register/imm forms).
        if k in (MicroopKind.BT_R, MicroopKind.BTS_R, MicroopKind.BTR_R, MicroopKind.BTC_R):
            dst = self._resolve_reg(ops[0])
            if len(ops) >= 2 and ops[1].tag == "imm":
                raw_bit = ops[1].value
            elif len(ops) >= 2:
                raw_bit = self._read_gpr(self._resolve_reg(ops[1]))
            else:
                raw_bit = 0
            width = ops[2].value if len(ops) >= 3 and ops[2].tag == "imm" else 8
            bits = width * 8
            mask = (1 << bits) - 1
            bit = raw_bit & (bits - 1)
            cur = self._read_gpr(dst) & mask
            cf = bool((cur >> bit) & 1)
            if k != MicroopKind.BT_R:
                if k == MicroopKind.BTS_R:
                    new = cur | (1 << bit)
                elif k == MicroopKind.BTR_R:
                    new = cur & (~(1 << bit) & mask)
                else:
                    new = cur ^ (1 << bit)
                if width in (1, 2):
                    full = self._read_gpr(dst) & _MASK64
                    self._write_gpr(dst, (full & ~mask) | (new & mask))
                else:
                    self._write_gpr(dst, new & mask)
            self._flags_below = cf
            return None

        # What: Population count (`popcnt`): operands [dst, src, width_bytes].
        if k == MicroopKind.POPCNT_R:
            if len(ops) < 2:
                raise MicroopRuntimeError("POPCNT_R requires dst and src operands")
            dst = self._resolve_reg(ops[0])
            src = self._resolve_reg(ops[1])
            width = ops[2].value if len(ops) >= 3 and ops[2].tag == "imm" else 8
            if width not in (4, 8):
                raise MicroopRuntimeError(f"unsupported POPCNT_R width {width}")
            mask = (1 << (width * 8)) - 1
            count = (self._read_gpr(src) & mask).bit_count()
            self._write_gpr(dst, count)
            self._flags_zero = (count == 0)
            self._flags_sign = False
            self._flags_less = False
            self._flags_below = False
            self._flags_unord = False
            return None

        # What: String operations (MOVS/STOS/CMPS/SCAS/LODS). DF=0. Operands:
        #       [width_bytes, mode] where mode 0=non-REP, 1=REP/REPE, 2=REPNE.
        if k in (
            MicroopKind.STRING_MOVS, MicroopKind.STRING_STOS,
            MicroopKind.STRING_CMPS, MicroopKind.STRING_SCAS,
            MicroopKind.STRING_LODS,
        ):
            width = ops[0].value if len(ops) > 0 and ops[0].tag == "imm" else 1
            mode = ops[1].value if len(ops) > 1 and ops[1].tag == "imm" else 0
            if width not in (1, 2, 4, 8):
                raise MicroopRuntimeError(f"unsupported string-op width {width}")
            rsi = self._read_gpr(RSI) & _MASK64
            rdi = self._read_gpr(RDI) & _MASK64

            if k == MicroopKind.STRING_MOVS:
                count = (self._read_gpr(RCX) & _MASK64) if mode == 1 else 1
                if count > self.MAX_STEPS:
                    raise MicroopRuntimeError(f"REP count {count} exceeds interpreter step limit")
                for _ in range(count):
                    self._write_mem_width(rdi, width, self._read_mem_width(rsi, width))
                    rsi = (rsi + width) & _MASK64
                    rdi = (rdi + width) & _MASK64
                self._write_gpr(RSI, rsi)
                self._write_gpr(RDI, rdi)
                if mode == 1:
                    self._write_gpr(RCX, 0)
                return None

            if k == MicroopKind.STRING_STOS:
                count = (self._read_gpr(RCX) & _MASK64) if mode == 1 else 1
                if count > self.MAX_STEPS:
                    raise MicroopRuntimeError(f"REP count {count} exceeds interpreter step limit")
                val = self._read_gpr(RAX) & ((1 << (8 * width)) - 1)
                for _ in range(count):
                    self._write_mem_width(rdi, width, val)
                    rdi = (rdi + width) & _MASK64
                self._write_gpr(RDI, rdi)
                if mode == 1:
                    self._write_gpr(RCX, 0)
                return None

            if k == MicroopKind.STRING_LODS:
                count = (self._read_gpr(RCX) & _MASK64) if mode == 1 else 1
                if count > self.MAX_STEPS:
                    raise MicroopRuntimeError(f"REP count {count} exceeds interpreter step limit")
                for _ in range(count):
                    val = self._read_mem_width(rsi, width)
                    if width in (4, 8):
                        self._write_gpr(RAX, val)  # 32-bit write zero-extends RAX
                    elif width == 2:
                        cur = self._read_gpr(RAX) & _MASK64
                        self._write_gpr(RAX, (cur & ~0xFFFF) | (val & 0xFFFF))
                    else:
                        cur = self._read_gpr(RAX) & _MASK64
                        self._write_gpr(RAX, (cur & ~0xFF) | (val & 0xFF))
                    rsi = (rsi + width) & _MASK64
                self._write_gpr(RSI, rsi)
                if mode == 1:
                    self._write_gpr(RCX, 0)
                return None

            if k == MicroopKind.STRING_CMPS:
                count = (self._read_gpr(RCX) & _MASK64) if mode in (1, 2) else 1
                if count > self.MAX_STEPS:
                    raise MicroopRuntimeError(f"REP count {count} exceeds interpreter step limit")
                done = 0
                while done < count:
                    a = self._read_mem_width(rsi, width)
                    b = self._read_mem_width(rdi, width)
                    self._set_cmp_flags_width(a, b, width)
                    rsi = (rsi + width) & _MASK64
                    rdi = (rdi + width) & _MASK64
                    done += 1
                    if mode == 1 and not self._flags_zero:
                        break
                    if mode == 2 and self._flags_zero:
                        break
                self._write_gpr(RSI, rsi)
                self._write_gpr(RDI, rdi)
                if mode in (1, 2):
                    self._write_gpr(RCX, count - done)
                return None

            # STRING_SCAS: compare accumulator (AL/AX/EAX/RAX) with [RDI].
            count = (self._read_gpr(RCX) & _MASK64) if mode in (1, 2) else 1
            if count > self.MAX_STEPS:
                raise MicroopRuntimeError(f"REP count {count} exceeds interpreter step limit")
            acc = self._read_gpr(RAX) & ((1 << (8 * width)) - 1)
            done = 0
            while done < count:
                b = self._read_mem_width(rdi, width)
                self._set_cmp_flags_width(acc, b, width)
                rdi = (rdi + width) & _MASK64
                done += 1
                if mode == 1 and not self._flags_zero:
                    break
                if mode == 2 and self._flags_zero:
                    break
            self._write_gpr(RDI, rdi)
            if mode in (1, 2):
                self._write_gpr(RCX, count - done)
            return None

        # What: Compare.
        if k == MicroopKind.CMP_R:
            l = self._resolve_reg(ops[0])
            if len(ops) > 1 and ops[1].tag == "imm":
                a = self._read_gpr(l)
                b = ops[1].value
            elif len(ops) > 1:
                r = self._resolve_reg(ops[1])
                a = self._read_gpr(l)
                b = self._read_gpr(r)
            else:
                return None
            if len(ops) >= 3 and ops[2].tag == "imm":
                width = ops[2].value
                mask = (1 << width) - 1
                sign_bit = 1 << (width - 1)
                ua = a & mask
                ub = b & mask
                sa = ua - (1 << width) if ua >= sign_bit else ua
                sb = ub - (1 << width) if ub >= sign_bit else ub
                self._flags_zero = (ua == ub)
                self._flags_sign = (((ua - ub) & sign_bit) != 0)
                self._flags_less = (sa < sb)
                self._flags_below = (ua < ub)
                self._set_parity_flag((ua - ub) & mask)
                return None
            diff = a - b
            self._flags_zero = (diff == 0)
            self._flags_sign = (diff < 0)
            self._flags_less = (a < b)
            self._flags_below = ((a & 0xFFFFFFFFFFFFFFFF) < (b & 0xFFFFFFFFFFFFFFFF))
            self._set_parity_flag(diff)
            return None

        # What: Test (bitwise AND, set flags).
        if k == MicroopKind.TEST_R:
            l = self._resolve_reg(ops[0])
            a = self._read_gpr(l)
            if len(ops) > 1 and ops[1].tag == "imm":
                b = ops[1].value
            else:
                r = self._resolve_reg(ops[1])
                b = self._read_gpr(r)
            if len(ops) >= 3 and ops[2].tag == "imm":
                width = ops[2].value
                mask = (1 << width) - 1
                sign_bit = 1 << (width - 1)
                result = (a & b) & mask
                self._flags_zero = (result == 0)
                self._flags_sign = ((result & sign_bit) != 0)
                self._flags_less = self._flags_sign
                self._flags_below = False
                self._set_parity_flag(result)
                return None
            result = a & b
            self._flags_zero = (result == 0)
            self._flags_sign = (result < 0)
            self._flags_less = (result < 0)
            self._flags_below = False
            self._set_parity_flag(result)
            return None

        # What: Unconditional branch.
        if k == MicroopKind.BR:
            target = ops[0].value if ops[0].tag == "label" else ops[0].value
            return ("jump", target)

        # What: Conditional branch.
        if k == MicroopKind.BR_IF:
            target = ops[0].value if ops[0].tag == "label" else ops[0].value
            cc = ops[1].value if len(ops) > 1 else 0
            if self._check_condition(cc):
                return ("jump", target)
            return None

        # What: Call direct.
        if k == MicroopKind.CALL_DIRECT:
            if len(ops) > 0 and ops[0].tag == "sym":
                return self._dispatch_runtime_shim(ops[0].value)
            fn_id = ops[0].value if ops[0].tag == "fn" else ops[0].value
            # What: Look up by index first, then by name.
            if fn_id in self._fn_by_idx:
                callee_fn, callee_mod = self._fn_by_idx[fn_id]
                return ("call", callee_fn, callee_mod)
            return None

        # What: Call indirect (via function pointer -- simplified).
        if k == MicroopKind.CALL_INDIRECT:
            if (len(ops) != 1 or ops[0].tag != "reg" or not isinstance(ops[0].value, PhysReg)
                    or ops[0].value.cls is not RegClass.GPR or type(ops[0].value.idx) is not int
                    or not 0 <= ops[0].value.idx <= 20 or ops[0].value.idx == 4):
                raise MicroopRuntimeError("CALL_INDIRECT requires a non-RSP GPR")
            address = self._read_gpr(ops[0].value)
            if len(self._indirect_addrs) > 128 or sum(
                    m.kind is MicroopKind.CALL_INDIRECT for m in fn.microops) > 64:
                raise MicroopRuntimeError("indirect dispatch exceeds bounded function/site limit")
            if address not in self._indirect_addrs:
                raise MicroopRuntimeError("CALL_INDIRECT target is not an address-taken function")
            target = self._fn_by_addr.get(address)
            if target is None:
                raise MicroopRuntimeError("CALL_INDIRECT target is not a declared function")
            return ("call", target[0], target[1])

        # What: Return.
        if k == MicroopKind.RET:
            return ("ret",)

        # What: Stack push.
        if k == MicroopKind.PUSH_R:
            reg = self._resolve_reg(ops[0])
            rsp = self._gprs[RSP.idx] - 8
            self._gprs[RSP.idx] = rsp
            self._write_stack(rsp, self._read_gpr(reg))
            return None

        # What: Stack pop.
        if k == MicroopKind.POP_R:
            reg = self._resolve_reg(ops[0])
            rsp = self._gprs[RSP.idx]
            val = self._read_stack(rsp)
            self._write_gpr(reg, val)
            self._gprs[RSP.idx] = rsp + 8
            return None

        # What: Alloca (stack allocation).
        if k == MicroopKind.ALLOCA:
            if (len(ops) != 2 or ops[0].tag != "reg" or not isinstance(ops[0].value, PhysReg)
                    or ops[0].value.cls is not RegClass.GPR or not 0 <= ops[0].value.idx < len(self._gprs)
                    or ops[1].tag != "imm" or type(ops[1].value) is not int or ops[1].value <= 0):
                raise MicroopRuntimeError("ALLOCA requires a GPR and positive immediate size")
            dst = self._resolve_reg(ops[0])
            size = ops[1].value if len(ops) > 1 and ops[1].tag == "imm" else 0
            # What: Allocate from our simulated heap for simplicity.
            addr = self._next_heap_addr
            self._heap[addr] = bytearray(size)
            self._next_heap_addr += size + (8 - size % 8) % 8
            self._write_gpr(dst, addr)
            return None

        if k == MicroopKind.MANTLEOS_FAT_READ:
            raise MicroopRuntimeError("MantleOS FAT read requires a native guest")

        # What: Syscall (simulated).
        if k == MicroopKind.SYSCALL:
            return self._handle_syscall()

        # What: Trap.
        if k == MicroopKind.TRAP:
            raise MicroopRuntimeError("TRAP executed")

        # What: Breakpoint.
        if k == MicroopKind.BRK:
            return None

        # What: Unknown microop -- skip.
        return None

    # =========================================================================
    # Helper methods
    # =========================================================================

    def _resolve_reg(self, op: Operand) -> PhysReg:
        """What: Extract the PhysReg from an operand."""
        if op.tag == "reg":
            return op.value
        return PhysReg(RegClass.GPR, 0)

    def _read_gpr(self, reg: PhysReg) -> int:
        """What: Read a GPR value."""
        if reg.cls == RegClass.GPR and 0 <= reg.idx < len(self._gprs):
            return self._gprs[reg.idx]
        elif reg.cls == RegClass.STACK:
            return self._locals.get(reg.idx, 0)
        return 0

    def _write_gpr(self, reg: PhysReg, val: int) -> None:
        """What: Write a GPR value (64-bit two's-complement wrap)."""
        if reg.cls == RegClass.GPR and 0 <= reg.idx < len(self._gprs):
            self._gprs[reg.idx] = _to_i64(val)
        elif reg.cls == RegClass.STACK:
            self._locals[reg.idx] = _to_i64(val)

    def _read_data(self, data: bytes, offset: int) -> int:
        """What: Read an i64 from the data segment."""
        if offset + 8 <= len(data):
            return struct.unpack("<q", data[offset:offset + 8])[0]
        return 0

    def _read_data_float(self, data: bytes, offset: int) -> float:
        """What: Read an f64 from the data segment."""
        if offset + 8 <= len(data):
            return struct.unpack("<d", data[offset:offset + 8])[0]
        return 0.0

    def _read_mem(self, addr: int) -> int:
        """What: Read 8 bytes from stack or heap memory."""
        if 0 <= addr and addr + 8 <= len(self._stack):
            return self._read_stack(addr)
        for base, buf in self._heap.items():
            if base <= addr < base + len(buf):
                offset = addr - base
                if offset + 8 <= len(buf):
                    return struct.unpack("<q", buf[offset:offset + 8])[0]
                # What: Partial read, zero-extend.
                partial = buf[offset:]
                partial = partial + b"\x00" * (8 - len(partial))
                return struct.unpack("<q", partial)[0]
        return 0

    def _read_mem32(self, addr: int) -> int:
        """What: Read 4 bytes (unsigned 32-bit load) from stack or heap memory."""
        if 0 <= addr and addr + 4 <= len(self._stack):
            return struct.unpack("<I", self._stack[addr:addr + 4])[0]
        for base, buf in self._heap.items():
            if base <= addr < base + len(buf):
                offset = addr - base
                if offset + 4 <= len(buf):
                    return struct.unpack("<I", buf[offset:offset + 4])[0]
                partial = buf[offset:]
                partial = partial + b"\x00" * (4 - len(partial))
                return struct.unpack("<I", partial)[0]
        return 0

    def _read_mem16(self, addr: int) -> int:
        """What: Read 2 bytes (unsigned 16-bit load) from stack or heap memory."""
        if 0 <= addr and addr + 2 <= len(self._stack):
            return struct.unpack("<H", self._stack[addr:addr + 2])[0]
        for base, buf in self._heap.items():
            if base <= addr < base + len(buf):
                offset = addr - base
                if offset + 2 <= len(buf):
                    return struct.unpack("<H", buf[offset:offset + 2])[0]
                b0 = buf[offset] if offset < len(buf) else 0
                b1 = buf[offset + 1] if offset + 1 < len(buf) else 0
                return b0 | (b1 << 8)
        return 0

    def _read_mem_byte(self, addr: int) -> int:
        """What: Read 1 byte from stack or heap memory (zero-extended)."""
        if 0 <= addr < len(self._stack):
            return self._stack[addr]
        for base, buf in self._heap.items():
            if base <= addr < base + len(buf):
                return buf[addr - base]
        return 0

    def _read_mem_width(self, addr: int, width: int) -> int:
        """What: Read 1/2/4/8 little-endian bytes (unsigned, zero-extended)."""
        if width == 1:
            return self._read_mem_byte(addr)
        if width == 2:
            return self._read_mem16(addr)
        if width == 4:
            return self._read_mem32(addr)
        return self._read_mem(addr) & _MASK64

    def _write_mem_width(self, addr: int, width: int, val: int) -> None:
        """What: Write 1/2/4/8 little-endian bytes from the low bits of val."""
        if width == 1:
            self._write_mem_byte(addr, val)
        elif width == 2:
            self._write_mem16(addr, val)
        elif width == 4:
            self._write_mem32(addr, val)
        else:
            self._write_mem(addr, val)

    def _set_cmp_flags_width(self, a: int, b: int, width: int) -> None:
        """What: Set CMP-style flags for a - b at 8/16/32/64-bit width."""
        bits = width * 8
        mask = (1 << bits) - 1
        sign_bit = 1 << (bits - 1)
        ua = a & mask
        ub = b & mask
        sa = ua - (1 << bits) if ua >= sign_bit else ua
        sb = ub - (1 << bits) if ub >= sign_bit else ub
        self._flags_zero = (ua == ub)
        self._flags_sign = (((ua - ub) & mask) & sign_bit) != 0
        self._flags_less = (sa < sb)
        self._flags_below = (ua < ub)
        self._set_parity_flag((ua - ub) & mask)

    def _set_parity_flag(self, result: int) -> None:
        """Set x86 PF: even parity of the low byte of an integer result.

        `_flags_unord` also represents PF from UCOMISD, where unordered NaN
        operands set it. Integer flag producers set PF from the result byte.
        """
        self._flags_unord = ((int(result) & 0xFF).bit_count() & 1) == 0

    def _dispatch_runtime_shim(self, symbol: str) -> None:
        """What: Handle compiler runtime symbols kept symbolic by the ELF lifter.

        Why:  Relocatable .o files call __ubeloer_alloc for heap-backed array
              literals/structs and __panic_oob on bounds failures. The oracle
              implements the allocator via its simulated heap and traps loudly
              if an out-of-bounds path is actually reached.
        """
        if symbol == "__ubeloer_alloc":
            size = self._read_gpr(RDI) & 0xFFFFFFFFFFFFFFFF
            align = self._read_gpr(RSI) & 0xFFFFFFFFFFFFFFFF
            if align < 8 or (align & (align - 1)) != 0:
                align = 8
            addr = (self._next_heap_addr + align - 1) & ~(align - 1)
            alloc_size = max(size, 8)
            self._heap[addr] = bytearray(alloc_size)
            self._next_heap_addr = addr + alloc_size
            self._write_gpr(RAX, addr)
            return
        if symbol == "__panic_oob":
            raise MicroopRuntimeError("out-of-bounds panic (__panic_oob)")
        if symbol == "__stack_chk_fail":
            raise MicroopRuntimeError("stack check failed (__stack_chk_fail)")
        raise MicroopRuntimeError(f"unsupported runtime shim symbol '{symbol}'")

    def _write_mem(self, addr: int, val: int) -> None:
        """What: Write 8 bytes to stack or heap memory."""
        if 0 <= addr and addr + 8 <= len(self._stack):
            self._write_stack(addr, val)
            return
        packed = struct.pack("<Q", val & 0xFFFFFFFFFFFFFFFF)
        for base, buf in self._heap.items():
            if base <= addr < base + len(buf):
                offset = addr - base
                for i, b in enumerate(packed):
                    if offset + i < len(buf):
                        buf[offset + i] = b
                return
        # What: Write to unallocated memory -- ignore in oracle.

    def _read_stack(self, addr: int) -> int:
        """What: Read 8 bytes from stack."""
        if 0 <= addr and addr + 8 <= len(self._stack):
            return struct.unpack("<q", self._stack[addr:addr + 8])[0]
        return 0

    def _write_stack(self, addr: int, val: int) -> None:
        """What: Write 8 bytes to stack."""
        if 0 <= addr and addr + 8 <= len(self._stack):
            packed = struct.pack("<Q", val & 0xFFFFFFFFFFFFFFFF)
            self._stack[addr:addr + 8] = packed

    def _write_mem32(self, addr: int, val: int) -> None:
        """What: Write 4 bytes (32-bit store) to stack or heap memory."""
        packed = struct.pack("<I", val & 0xFFFFFFFF)
        if 0 <= addr and addr + 4 <= len(self._stack):
            self._stack[addr:addr + 4] = packed
            return
        for base, buf in self._heap.items():
            if base <= addr < base + len(buf):
                offset = addr - base
                for i, b in enumerate(packed):
                    if offset + i < len(buf):
                        buf[offset + i] = b
                return

    def _write_mem_byte(self, addr: int, val: int) -> None:
        """What: Write the low 8 bits to one byte of stack or heap memory."""
        byte = val & 0xFF
        if 0 <= addr < len(self._stack):
            self._stack[addr] = byte
            return
        for base, buf in self._heap.items():
            if base <= addr < base + len(buf):
                buf[addr - base] = byte
                return

    def _write_mem16(self, addr: int, val: int) -> None:
        """What: Write 2 bytes (little-endian 16-bit store) to stack or heap memory."""
        packed = struct.pack("<H", val & 0xFFFF)
        if 0 <= addr and addr + 2 <= len(self._stack):
            self._stack[addr:addr + 2] = packed
            return
        for base, buf in self._heap.items():
            if base <= addr < base + len(buf):
                offset = addr - base
                for i, byte in enumerate(packed):
                    if offset + i < len(buf):
                        buf[offset + i] = byte
                return

    def _binary_gpr(self, ops, func) -> None:
        """What: Execute a binary GPR operation (reg-reg or reg-imm)."""
        dst = self._resolve_reg(ops[0])
        a = self._read_gpr(dst)
        if ops[1].tag == "imm":
            b = ops[1].value
        else:
            src = self._resolve_reg(ops[1])
            b = self._read_gpr(src)
        self._write_gpr(dst, func(a, b))
        return None

    def _check_float_gprs(self, ops, dst: PhysReg, src: PhysReg) -> None:
        if (len(ops) != 2 or any(op.tag != "reg" for op in ops) or
                dst.cls != RegClass.GPR or src.cls != RegClass.GPR or
                not 0 <= dst.idx < len(self._gprs) or not 0 <= src.idx < len(self._gprs)):
            raise MicroopRuntimeError("GPR float operation requires two valid GPR operands")

    def _binary_float(self, ops, kind: MicroopKind, func) -> None:
        dst = self._resolve_reg(ops[0])
        src = self._resolve_reg(ops[1])
        if dst.cls == RegClass.GPR or src.cls == RegClass.GPR:
            self._check_float_gprs(ops, dst, src)
            result = _gpr_float_result(kind, self._read_gpr(dst), self._read_gpr(src))
            self._write_gpr(dst, result)
            return None
        return self._binary_xmm(ops, func)

    def _binary_xmm(self, ops, func) -> None:
        """What: Execute a binary XMM operation."""
        dst = self._resolve_reg(ops[0])
        src = self._resolve_reg(ops[1])
        if dst.cls == RegClass.XMM and src.cls == RegClass.XMM:
            self._xmms[dst.idx] = func(self._xmms[dst.idx], self._xmms[src.idx])
        return None

    def _check_condition(self, cc: int) -> bool:
        """What: Check a condition code against current flags."""
        if cc == CC_EQ:
            return self._flags_zero
        elif cc == CC_NE:
            return not self._flags_zero
        elif cc == CC_LT:
            return self._flags_less
        elif cc == CC_GT:
            return not self._flags_zero and not self._flags_less
        elif cc == CC_LE:
            return self._flags_zero or self._flags_less
        elif cc == CC_GE:
            return not self._flags_less
        elif cc == CC_Z:
            return self._flags_zero
        elif cc == CC_NZ:
            return not self._flags_zero
        # What: Class B1 (compare half) -- unsigned CCs (8-11), used by the now-unsigned
        #       float compares (UCOMISD sets CF/ZF/PF). Numeric literals mirror the .ub
        #       check_condition; Fcmp sets _flags_less=(a<b), _flags_zero=(a==b) from
        #       real f64 values, so unsigned below/above map onto those flags. CC_UGT=8,
        #       CC_ULT=9, CC_UGE=10, CC_ULE=11.
        elif cc == 8:
            return not self._flags_zero and not self._flags_below  # CC_UGT
        elif cc == 9:
            return self._flags_below                               # CC_ULT
        elif cc == 10:
            return not self._flags_below                           # CC_UGE
        elif cc == 11:
            return self._flags_zero or self._flags_below           # CC_ULE
        # What: Parity condition codes. CC_P=12 fires when PF=1 (even parity
        #       after integer flag setters, or unordered after UCOMISD); CC_NP=13
        #       fires when PF=0 (odd parity or ordered, respectively).
        elif cc == 12:
            return self._flags_unord                               # CC_P
        elif cc == 13:
            return not self._flags_unord                           # CC_NP
        # What: Sign condition codes for the Python x86-64 lifter (JS/JNS,
        #       CMOVS/CMOVNS, SETS/SETNS), which observes SF directly.
        elif cc == 14:
            return self._flags_sign                                # CC_S
        elif cc == 15:
            return not self._flags_sign                            # CC_NS
        return False

    def _handle_syscall(self) -> Optional[Any]:
        """
        What: Simulate a Linux syscall.
        Why:  The interpreter doesn't make real syscalls; it simulates
              the common ones needed for correctness testing.
        """
        syscall_num = self._gprs[RAX.idx]

        # What: exit_group (231) or exit (60).
        if syscall_num in (60, 231):
            exit_code = self._gprs[RDI.idx]
            return ("exit", exit_code)

        # What: mmap (9) -- simulated heap allocation.
        if syscall_num == 9:
            size = self._gprs[RSI.idx]
            addr = self._next_heap_addr
            self._heap[addr] = bytearray(max(size, 8))
            self._next_heap_addr += max(size, 8)
            self._gprs[RAX.idx] = addr
            return None

        # What: munmap (11) -- no-op in oracle.
        if syscall_num == 11:
            self._gprs[RAX.idx] = 0
            return None

        # What: write (1) -- no-op in oracle (side effect).
        if syscall_num == 1:
            self._gprs[RAX.idx] = self._gprs[RDX.idx]  # Return bytes written.
            return None

        # What: Unknown syscall -- return 0.
        self._gprs[RAX.idx] = 0
        return None


# =============================================================================
# FOOTER
# =============================================================================
# file: ubeloer_primitives/self_compiler/mom/interpreter.py
# proposal: FEAT-2026-05-15-Asthenosphere-ubeloer-self-hosted-completion-v01
# phase: 2.5 (MOM integration)
# exports: MicroopInterpreter, MicroopRuntimeError
# simulated_syscalls: exit(60), exit_group(231), mmap(9), munmap(11), write(1)
# version: 0.1.0

# [UBELoER] — File Metadata
# Author:     eta235
# Project:    UBELoER — self-hosting native x86-64/ELF compiler for Sigil
# Version:    1.0.0
# Updated:    2026-07-25
# Status:     active
# Role:       Python stage-0 / tooling
# Stability:  stable
# ErrorModel: TODO — refuse-loudly vs propagate; state it explicitly
# Depends:    see 'Depends on' in the top docstring
# Exposes:    see 'Owns' in the top docstring
# Lines:      682
