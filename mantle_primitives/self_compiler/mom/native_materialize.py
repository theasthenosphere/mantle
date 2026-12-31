"""
Mantle MOM -- Fail-Closed MOM -> Native x86-64 Linux ELF64 Materializer
=======================================================================
Materializes a supported subset of a lifted MOM `MicroopCrate` (both
`Target.X86_64Linux` and `Target.X86_64Windows`) into a standalone native
Linux x86-64 ELF64 executable for direct host CPU execution.

Scope & boundaries:
- Generates native x86-64 machine code strictly for the explicitly supported
  MOM `MicroopKind` subset below. Any unsupported micro-op, operand tag,
  register index, condition code, or out-of-range branch/call displacement
  raises `MaterializeError` (fail-closed).
- Executes on a Linux x86-64 host via a `_start` harness that loads entry
  arguments in the crate's target ABI (`X86_64Linux` SysV vs `X86_64Windows`
  Microsoft Win64 + 32-byte shadow space), invokes the materialized entry
  function natively on the CPU, writes the 8-byte little-endian `RAX` return
  value to `stdout` (`sys_write`), and exits cleanly (`sys_exit(0)`).
- Maps the crate's `data_segment` at `GLOBAL_DATA_BASE` (`0x20000000`) in a
  dedicated RW `PT_LOAD` segment and maps a 4KB RW scratch bank at
  `SCRATCH_BASE` (`0x21000000`) for virtual lifter scratch GPRs (`GPR16..19`)
  without touching `RSP` or `RFLAGS`.
- This proves direct host Linux x86-64 execution of the materialized MOM
  subset; it does not claim arbitrary Windows/Linux binary compatibility or
  bare-metal OS execution.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from bisect import bisect_right
import struct
from typing import Dict, List, Optional, Tuple

from mantle_primitives.self_compiler.mom.alloca_contract import allocation_contract
from mantle_primitives.self_compiler.mom.indirect_targets import address_taken_functions
from mantle_primitives.self_compiler.mom.static_symbols import static_initializers
from mantle_primitives.self_compiler.mom.linux_writev import WRITEV_BODY
from mantle_primitives.self_compiler.mom import microop as _microop_mod
from mantle_primitives.self_compiler.mom.elf_lifter import GLOBAL_DATA_BASE
from mantle_primitives.self_compiler.mom.microop import (
    CC_EQ,
    CC_GE,
    CC_GT,
    CC_LE,
    CC_LT,
    CC_NE,
    CC_NP,
    CC_NZ,
    CC_P,
    CC_UGE,
    CC_UGT,
    CC_ULE,
    CC_ULT,
    CC_Z,
    Microop,
    MicroopCrate,
    MicroopFn,
    MicroopKind,
    Operand,
    PhysReg,
    RegClass,
    Target,
)

# Place materialized code at 0x10000000 so standard linked Linux ET_EXEC
# data segments (typically 0x402000..0x602000) never collide with code.
CODE_VADDR = 0x10000000
# 4KB RW scratch page layout (all slots strictly disjoint):
#   [0..31]    GPR16..GPR19 virtual scratch registers
#   [32..39]   _SAVE_VREG0_ADDR (owned exclusively by _resolve_regs slot 0)
#   [40..47]   _SAVE_VREG1_ADDR (owned exclusively by _resolve_regs slot 1)
#   [48..55]   _SAVE_IMM_TMP_ADDR (owned exclusively by _encode_alu_ri >i32 imm temp)
#   [56..63]   _RESULT_ADDR (owned exclusively by _start return-value writeback)
#   [64..71]   _SAVE_RSP_ADDR (owned exclusively by red-zone-safe flag save/restore)
#   [72..79]   _SAVE_RCX_ADDR (owned exclusively by non-RCX rotate count save/restore)
#   [80..87]   _SAVE_CF_TMP0_ADDR (owned exclusively by CF-only flag merge)
#   [88..95]   _SAVE_CF_TMP1_ADDR (owned exclusively by CF-only flag merge)
#   [120..127] _FLAGS_SLOT_ADDR (dedicated 8-byte flag save slot; _FLAGS_STACK_TOP = +128)
#   [128..135] _FLAGS_CF_SLOT_ADDR (post-op RFLAGS slot for CF-only merge; _FLAGS_CF_STACK_TOP = +136)
#   [144..151] FNEG temporary RAX save (disjoint from virtual GPRs and flags)
#   [160..175], [176..191] full XMM0/XMM1 saves for GPR float arithmetic
#   [192..215] saved RAX/RDX/R11 and [216..223] MOD_R result
#   [256..4095] bounded local slots for leaf functions
SCRATCH_BASE = 0x21000000
_SAVE_VREG0_ADDR = SCRATCH_BASE + 32
_SAVE_VREG1_ADDR = SCRATCH_BASE + 40
_SAVE_IMM_TMP_ADDR = SCRATCH_BASE + 48
_RESULT_ADDR = SCRATCH_BASE + 56
_SAVE_RSP_ADDR = SCRATCH_BASE + 64
_SAVE_RCX_ADDR = SCRATCH_BASE + 72
_SAVE_CF_TMP0_ADDR = SCRATCH_BASE + 80
_SAVE_CF_TMP1_ADDR = SCRATCH_BASE + 88
_FLAGS_SLOT_ADDR = SCRATCH_BASE + 120
_FLAGS_STACK_TOP = SCRATCH_BASE + 128
_FLAGS_CF_SLOT_ADDR = SCRATCH_BASE + 128
_FLAGS_CF_STACK_TOP = SCRATCH_BASE + 136

FS_TLS_BASE = int(getattr(_microop_mod, "FS_TLS_BASE", 0x30000000))
GS_TLS_BASE = int(getattr(_microop_mod, "GS_TLS_BASE", 0x30100000))
TLS_REGION_SIZE = int(getattr(_microop_mod, "TLS_REGION_SIZE", 0x1000))

# MantleOS guest admission window and ABI v1 note constants
MANTLEOS_CODE_VADDR = 0x04000000
MANTLEOS_DATA_BASE = 0x04100000
MANTLEOS_LOAD_LIMIT = 0x041E0000
MANTLEOS_STACK_TOP = 0x041F0000
MANTLEOS_SCRATCH_BASE = 0x041D0000
# 36-byte .note.ubmeta: namesz=8, descsz=16, type=1, name="UBELoER\0", desc=(1, 0, 23, 0)
MANTLEOS_UBMETA_NOTE = (
    struct.pack("<III", 8, 16, 1)
    + b"UBELoER\x00"
    + struct.pack("<IIII", 1, 0, 23, 0)
)


@dataclass(frozen=True)
class _MaterializeLayout:
    os_profile: str
    code_vaddr: int
    scratch_base: int
    fs_tls_base: Optional[int]
    gs_tls_base: Optional[int]
    load_limit: Optional[int]
    process_start: bool = False
    source_abi: str = "auto"

    def scratch_addr(self, idx: int) -> int:
        if 16 <= idx <= 19:
            return self.scratch_base + (idx - 16) * 8
        if idx == 20:
            # Dedicated FP-spill virtual GPR20 mapped explicitly into unused slot +96..103
            # (disjoint from vreg16..19 at +0..31, save_vreg0..save_cf_tmp1 at +32..95,
            # flags_slot at +120, and flags_cf_slot at +128 in both Linux & MantleOS layouts).
            return self.scratch_base + 96
        raise MaterializeError(f"Unsupported virtual GPR index {idx}")

    @property
    def save_vreg0_addr(self) -> int:
        return self.scratch_base + 32

    @property
    def save_vreg1_addr(self) -> int:
        return self.scratch_base + 40

    @property
    def save_imm_tmp_addr(self) -> int:
        return self.scratch_base + 48

    @property
    def result_addr(self) -> int:
        return self.scratch_base + 56

    @property
    def save_rsp_addr(self) -> int:
        return self.scratch_base + 64

    @property
    def save_rcx_addr(self) -> int:
        return self.scratch_base + 72

    @property
    def save_cf_tmp0_addr(self) -> int:
        return self.scratch_base + 80

    @property
    def save_cf_tmp1_addr(self) -> int:
        return self.scratch_base + 88

    @property
    def flags_slot_addr(self) -> int:
        return self.scratch_base + 120

    @property
    def flags_stack_top(self) -> int:
        return self.scratch_base + 128

    @property
    def flags_cf_slot_addr(self) -> int:
        return self.scratch_base + 128

    @property
    def flags_cf_stack_top(self) -> int:
        return self.scratch_base + 136


_LINUX_LAYOUT = _MaterializeLayout(
    os_profile="linux",
    code_vaddr=CODE_VADDR,
    scratch_base=SCRATCH_BASE,
    fs_tls_base=FS_TLS_BASE,
    gs_tls_base=GS_TLS_BASE,
    load_limit=None,
)

_MANTLEOS_LAYOUT = _MaterializeLayout(
    os_profile="mantleos",
    code_vaddr=MANTLEOS_CODE_VADDR,
    scratch_base=MANTLEOS_SCRATCH_BASE,
    fs_tls_base=None,
    gs_tls_base=None,
    load_limit=MANTLEOS_LOAD_LIMIT,
)

_PROFILE_LAYOUTS: Dict[str, _MaterializeLayout] = {
    "linux": _LINUX_LAYOUT,
    "mantleos": _MANTLEOS_LAYOUT,
}

_FLAG_CLOBBERING_KINDS = frozenset({
    MicroopKind.ADD_R,
    MicroopKind.SUB_R,
    MicroopKind.MUL_R,
    MicroopKind.DIV_R,
    MicroopKind.UDIV_R,
    MicroopKind.UMOD_R,
    MicroopKind.MOD_R,
    MicroopKind.AND_R,
    MicroopKind.OR_R,
    MicroopKind.XOR_R,
    MicroopKind.SHL_R,
    MicroopKind.SHR_R,
    MicroopKind.SAR_R,
    MicroopKind.ROL_R,
    MicroopKind.ROR_R,
    MicroopKind.NEG_R,
    MicroopKind.INC_R,
    MicroopKind.DEC_R,
})

_GROUPABLE_ALU_KINDS = frozenset({
    MicroopKind.ADD_R, MicroopKind.SUB_R, MicroopKind.AND_R,
    MicroopKind.OR_R, MicroopKind.XOR_R,
})

_JCC_OP2: Dict[int, int] = {
    CC_EQ: 0x84,   # JE
    CC_Z: 0x84,    # JZ
    CC_NE: 0x85,   # JNE
    CC_NZ: 0x85,   # JNZ
    CC_LT: 0x8C,   # JL
    CC_GE: 0x8D,   # JGE
    CC_LE: 0x8E,   # JLE
    CC_GT: 0x8F,   # JG
    CC_ULT: 0x82,  # JB
    CC_UGE: 0x83,  # JAE
    CC_ULE: 0x86,  # JBE
    CC_UGT: 0x87,  # JA
    CC_P: 0x8A,    # JP
    CC_NP: 0x8B,   # JNP
    14: 0x88,      # JS  (_CC_S,  SF=1)
    15: 0x89,      # JNS (_CC_NS, SF=0)
}


class MaterializeError(Exception):
    """Fail-closed error during MOM -> native x86-64 ELF64 materialization."""


def _rex(w: int = 1, r: int = 0, x: int = 0, b: int = 0) -> int:
    return 0x40 | ((w & 1) << 3) | ((r & 1) << 2) | ((x & 1) << 1) | (b & 1)


def _modrm(mod: int, reg: int, rm: int) -> int:
    return ((mod & 3) << 6) | ((reg & 7) << 3) | (rm & 7)


def _sib(scale: int, index: int, base: int) -> int:
    return ((scale & 3) << 6) | ((index & 7) << 3) | (base & 7)


def _fits_i32(val: int) -> bool:
    return -0x80000000 <= val <= 0x7FFFFFFF


def _fits_i8(val: int) -> bool:
    return -128 <= val <= 127


def _u64(val: int) -> int:
    return val & 0xFFFFFFFFFFFFFFFF


def _scratch_addr(idx: int) -> int:
    if 16 <= idx <= 19:
        return SCRATCH_BASE + (idx - 16) * 8
    if idx == 20:
        return SCRATCH_BASE + 96
    raise MaterializeError(f"Unsupported virtual scratch register index GPR{idx}")


def _emit_mov_abs32_store(buf: bytearray, addr32: int, hw_reg: int) -> None:
    """mov qword ptr [abs32], hw_reg  (preserves RSP and RFLAGS)."""
    buf.append(_rex(w=1, r=(hw_reg >> 3)))
    buf.append(0x89)
    buf.append(_modrm(0, hw_reg & 7, 4))
    buf.append(_sib(0, 4, 5))
    buf.extend(struct.pack("<I", addr32))


def _emit_mov_abs32_load(buf: bytearray, hw_reg: int, addr32: int) -> None:
    """mov hw_reg, qword ptr [abs32]  (preserves RSP and RFLAGS)."""
    buf.append(_rex(w=1, r=(hw_reg >> 3)))
    buf.append(0x8B)
    buf.append(_modrm(0, hw_reg & 7, 4))
    buf.append(_sib(0, 4, 5))
    buf.extend(struct.pack("<I", addr32))


def _emit_mov_abs32_imm32_signext(buf: bytearray, addr32: int, value: int) -> None:
    """Store a sign-extended imm32 as a qword without changing flags."""
    buf.extend((0x48, 0xC7, 0x04, 0x25))
    buf.extend(struct.pack("<I", addr32))
    buf.extend(struct.pack("<I", value & 0xFFFFFFFF))


def _emit_mov_r64_imm64(buf: bytearray, hw_reg: int, imm: int) -> None:
    """Load the exact 64-bit value using the shortest flag-inert MOV form."""
    value = _u64(imm)
    if value <= 0xFFFFFFFF:
        # A 32-bit destination zero-extends to 64 bits on x86-64.
        if hw_reg >= 8:
            buf.append(_rex(w=0, b=1))
        buf.append(0xB8 + (hw_reg & 7))
        buf.extend(struct.pack("<I", value))
        return
    if value >= 0xFFFFFFFF80000000:
        # REX.W + C7 /0 sign-extends the encoded imm32.
        buf.append(_rex(w=1, b=(hw_reg >> 3)))
        buf.extend((0xC7, _modrm(3, 0, hw_reg & 7)))
        buf.extend(struct.pack("<I", value & 0xFFFFFFFF))
        return
    buf.append(_rex(w=1, b=(hw_reg >> 3)))
    buf.append(0xB8 + (hw_reg & 7))
    buf.extend(struct.pack("<Q", value))


def _emit_start_constant(buf: bytearray, reg: int, imm: int, compact: bool) -> None:
    """Load a Linux harness constant without changing flags or the final RSP."""
    value = _u64(imm)
    signed = value if value < (1 << 63) else value - (1 << 64)
    if compact and -128 <= signed <= 127:
        # PUSH imm8 sign-extends to 64 bits. POP restores RSP. The temporary
        # stack slot is below RSP and outside the entry function's arguments.
        buf.extend((0x6A, signed & 0xFF))
        if reg >= 8:
            buf.append(0x41)
        buf.append(0x58 + (reg & 7))
    else:
        _emit_mov_r64_imm64(buf, reg, imm)


def _emit_mov_r64_r64(buf: bytearray, dst: int, src: int) -> None:
    if dst == src:
        return
    buf.append(_rex(w=1, r=(src >> 3), b=(dst >> 3)))
    buf.append(0x89)
    buf.append(_modrm(3, src & 7, dst & 7))


def _emit_mem_modrm(buf: bytearray, reg_field: int, base: int, disp: int) -> None:
    """Emit ModRM (+ optional SIB + disp) for [base + disp]."""
    if not _fits_i32(disp):
        raise MaterializeError(f"Memory displacement {disp} out of 32-bit signed range")
    base_lo = base & 7
    if disp == 0 and base_lo != 5:
        mod = 0
        disp_bytes = b""
    elif _fits_i8(disp):
        mod = 1
        disp_bytes = struct.pack("<b", disp)
    else:
        mod = 2
        disp_bytes = struct.pack("<i", disp)
    if base_lo == 4:  # RSP / R12 requires SIB
        buf.append(_modrm(mod, reg_field & 7, 4))
        buf.append(_sib(0, 4, 4))
    else:
        buf.append(_modrm(mod, reg_field & 7, base_lo))
    buf.extend(disp_bytes)


def _check_gpr(op: Operand) -> int:
    if op.tag != "reg" or not isinstance(op.value, PhysReg) or op.value.cls is not RegClass.GPR:
        raise MaterializeError(f"Expected GPR operand, got {op!r}")
    idx = op.value.idx
    if type(idx) is not int:
        raise MaterializeError(f"GPR index must be an integer in 0..20: {idx!r}")
    if not (0 <= idx <= 20):
        raise MaterializeError(f"GPR index out of range: {idx}")
    return idx


def _check_mem_base(base: object, ctx: str) -> int:
    if not isinstance(base, PhysReg) or base.cls is not RegClass.GPR:
        raise MaterializeError(f"{ctx}: memory base must be GPR0..GPR19, got {base!r}")
    if type(base.idx) is not int or not (0 <= base.idx <= 19):
        raise MaterializeError(
            f"{ctx}: memory base GPR{base.idx} out of range (GPR20 is reserved for FP spill scratch)"
        )
    return base.idx


def _check_xmm(op: Operand) -> int:
    if op.tag != "reg" or not isinstance(op.value, PhysReg) or op.value.cls is not RegClass.XMM:
        raise MaterializeError(f"Expected XMM operand, got {op!r}")
    idx = op.value.idx
    if not (0 <= idx <= 15):
        raise MaterializeError(f"XMM index out of range: {idx}")
    return idx


def _emit_sse2_rr(
    buf: bytearray, prefix: int, op2: int, reg: int, rm: int, *, w: int = 0
) -> None:
    """Emit reg-reg SSE2 scalar double instruction: prefix [REX] 0F op2 ModRM(3, reg, rm)."""
    buf.append(prefix)
    if w or reg >= 8 or rm >= 8:
        buf.append(_rex(w=w, r=(reg >> 3), b=(rm >> 3)))
    buf.extend((0x0F, op2, _modrm(3, reg & 7, rm & 7)))


def _emit_float_temp_xmms(buf: bytearray, layout: _MaterializeLayout, *, restore: bool) -> None:
    """Save or restore the full XMM0/XMM1 values in disjoint scratch slots."""
    for xmm in (0, 1):
        buf.extend((0xF3, 0x0F, 0x6F if restore else 0x7F, _modrm(0, xmm, 4), 0x25))
        buf.extend(struct.pack("<I", layout.scratch_base + 160 + 16 * xmm))


def _resolve_regs_with_layout(
    buf: bytearray,
    read_regs: List[int],
    write_regs: List[int],
    layout: _MaterializeLayout = _LINUX_LAYOUT,
) -> Tuple[Dict[int, int], List[Tuple[int, int, int]]]:
    """Map any virtual scratch GPRs (16..19) onto temporary hardware regs (R11/R10),
    saving/restoring them via layout.scratch_base without modifying RSP or RFLAGS.

    Returns (vreg_to_hw, restore_plan) where restore_plan is emitted after the op.
    """
    all_virtual: List[int] = []
    for r in read_regs + write_regs:
        if r >= 16 and r not in all_virtual:
            all_virtual.append(r)
    if not all_virtual:
        return {}, []
    if len(all_virtual) > 2:
        raise MaterializeError(f"Scratch register exhaustion: microop uses {len(all_virtual)} virtual GPRs")

    used_hw = {r for r in read_regs + write_regs if r < 16}
    # Pick unused temp hardware regs (prefer R11=11, R10=10, then R9=9, R8=8)
    candidates = [11, 10, 9, 8]
    chosen: List[int] = []
    for c in candidates:
        if c not in used_hw:
            chosen.append(c)
            if len(chosen) == len(all_virtual):
                break
    if len(chosen) < len(all_virtual):
        raise MaterializeError("Scratch register exhaustion: no free temporary hardware register")

    save_addrs = [layout.save_vreg0_addr, layout.save_vreg1_addr]
    mapping: Dict[int, int] = {}
    restore_plan: List[Tuple[int, int, int]] = []  # (vreg_or_neg, hw_reg, save_addr)
    for idx_i, (vreg, hw) in enumerate(zip(all_virtual, chosen)):
        mapping[vreg] = hw
        _emit_mov_abs32_store(buf, save_addrs[idx_i], hw)
        if vreg in read_regs:
            _emit_mov_abs32_load(buf, hw, layout.scratch_addr(vreg))
        restore_plan.append((vreg if vreg in write_regs else -1, hw, save_addrs[idx_i]))
    return mapping, restore_plan


def _finish_regs_with_layout(
    buf: bytearray,
    restore_plan: List[Tuple[int, int, int]],
    layout: _MaterializeLayout = _LINUX_LAYOUT,
) -> None:
    for vreg_write, hw, save_addr in reversed(restore_plan):
        if vreg_write >= 16:
            _emit_mov_abs32_store(buf, layout.scratch_addr(vreg_write), hw)
        _emit_mov_abs32_load(buf, hw, save_addr)


def _encode_alu_rr(buf: bytearray, opcode: int, dst: int, src: int) -> None:
    buf.append(_rex(w=1, r=(src >> 3), b=(dst >> 3)))
    buf.append(opcode)
    buf.append(_modrm(3, src & 7, dst & 7))


def _encode_alu_abs32_imm(buf: bytearray, ext: int, addr: int, imm: int) -> None:
    """Apply a 64-bit ALU operation directly to a scratch slot."""
    short = _fits_i8(imm)
    buf.extend((0x48, 0x83 if short else 0x81, _modrm(0, ext, 4), 0x25))
    buf.extend(struct.pack("<I", addr))
    buf.extend(struct.pack("<b" if short else "<i", imm))


def _encode_alu_abs32_reg(buf: bytearray, opcode: int, reg: int, addr: int) -> None:
    """Encode an ALU operation between a hardware register and scratch memory."""
    buf.extend((_rex(w=1, r=(reg >> 3)), opcode, _modrm(0, reg & 7, 4), 0x25))
    buf.extend(struct.pack("<I", addr))


def _encode_alu_virtual_pair(
    buf: bytearray, opcode: int, dst: int, src: int, layout: _MaterializeLayout,
) -> None:
    """Use one saved hardware register for a scratch-to-scratch ALU operation."""
    tmp = 11
    _emit_mov_abs32_store(buf, layout.save_vreg0_addr, tmp)
    _emit_mov_abs32_load(buf, tmp, layout.scratch_addr(src))
    _encode_alu_abs32_reg(buf, opcode, tmp, layout.scratch_addr(dst))
    _emit_mov_abs32_load(buf, tmp, layout.save_vreg0_addr)


def _encode_alu_ri_with_layout(
    buf: bytearray,
    ext: int,
    dst: int,
    imm: int,
    layout: _MaterializeLayout = _LINUX_LAYOUT,
) -> None:
    if _fits_i8(imm):
        buf.append(_rex(w=1, b=(dst >> 3)))
        buf.append(0x83)
        buf.append(_modrm(3, ext, dst & 7))
        buf.extend(struct.pack("<b", imm))
    elif _fits_i32(imm):
        # RAX has dedicated ALU immediate opcodes without a ModRM byte.
        accumulator_op = {0: 0x05, 1: 0x0D, 4: 0x25, 5: 0x2D, 6: 0x35, 7: 0x3D}
        if dst == 0 and ext in accumulator_op:
            buf.extend((0x48, accumulator_op[ext]))
            buf.extend(struct.pack("<i", imm))
            return
        buf.append(_rex(w=1, b=(dst >> 3)))
        buf.append(0x81)
        buf.append(_modrm(3, ext, dst & 7))
        buf.extend(struct.pack("<i", imm))
    else:
        # Load 64-bit imm into a temp register saved to the disjoint save_imm_tmp_addr slot
        # (never collides with _resolve_regs's save_vreg0_addr / save_vreg1_addr).
        tmp = 11 if dst != 11 else 10
        _emit_mov_abs32_store(buf, layout.save_imm_tmp_addr, tmp)
        _emit_mov_r64_imm64(buf, tmp, imm)
        rr_op = {0: 0x01, 4: 0x21, 1: 0x09, 6: 0x31, 5: 0x29, 7: 0x39}[ext]
        _encode_alu_rr(buf, rr_op, dst, tmp)
        _emit_mov_abs32_load(buf, tmp, layout.save_imm_tmp_addr)


def _compute_flags_live_after(mops: List[Microop]) -> List[bool]:
    """Backward dataflow liveness for MOM condition flags (sound across CALL_DIRECT/RET).

    In the MOM oracle, flags are preserved across calls unless a callee executes
    CMP_R/TEST_R, and ALU/shift/inc/dec/neg ops are flag-inert. Treating RET as
    flags-live-out and CALL_DIRECT as preserving liveness ensures:
      1) caller flags survive across a callee that does not execute CMP_R/TEST_R,
      2) callee CMP_R/TEST_R flags survive across trailing flag-inert ops to RET.
    """
    n = len(mops)
    live_in = [False] * n
    live_out = [False] * n
    changed = True
    while changed:
        changed = False
        for i in range(n - 1, -1, -1):
            k = mops[i].kind
            ops = mops[i].operands
            if k is MicroopKind.RET:
                out_v = True
            elif k is MicroopKind.BR:
                tgt = int(ops[0].value) if ops and ops[0].tag == "label" else -1
                out_v = live_in[tgt] if 0 <= tgt < n else False
            elif k is MicroopKind.BR_IF:
                tgt = int(ops[0].value) if ops and ops[0].tag == "label" else -1
                fall = live_in[i + 1] if i + 1 < n else False
                taken = live_in[tgt] if 0 <= tgt < n else False
                out_v = fall or taken
            else:
                out_v = live_in[i + 1] if i + 1 < n else False

            if k in (MicroopKind.BR_IF, MicroopKind.CALL_INDIRECT):
                in_v = True
            elif k is MicroopKind.ADD_R and len(ops) == 3:
                in_v = False
            elif k in (
                MicroopKind.CMP_R,
                MicroopKind.TEST_R,
                MicroopKind.FCMP,
                MicroopKind.POPCNT_R,
                MicroopKind.ATOMIC_FADD,
                MicroopKind.ATOMIC_CAS,
            ):
                in_v = False
            elif (
                k in (MicroopKind.SHL_R, MicroopKind.SHR_R, MicroopKind.SAR_R)
                and len(ops) == 3
                and ops[1].tag == "imm"
                and ops[2].tag == "imm"
                and int(ops[2].value) in (1, 2, 4, 8)
                and (int(ops[1].value) & (0x3F if int(ops[2].value) == 8 else 0x1F)) != 0
            ):
                in_v = False
            else:
                in_v = out_v

            if out_v != live_out[i] or in_v != live_in[i]:
                live_out[i] = out_v
                live_in[i] = in_v
                changed = True
    return live_out


def _is_virtual_identity_alu(mop: Microop) -> bool:
    """Return whether this flag-inert ALU operation leaves its value unchanged."""
    if mop.kind not in (MicroopKind.AND_R, MicroopKind.OR_R) or len(mop.operands) < 2:
        return False
    dst, src = mop.operands[:2]
    return (
        dst.tag == src.tag == "reg" and isinstance(dst.value, PhysReg)
        and dst.value.cls is RegClass.GPR and 16 <= dst.value.idx <= 20
        and dst.value == src.value
    )


def _virtual_mul_constant(mop: Microop) -> int | None:
    """Return a flag-inert constant fold for a virtual GPR multiply."""
    if mop.kind is not MicroopKind.MUL_R or len(mop.operands) != 2:
        return None
    dst, rhs = mop.operands
    if (dst.tag != "reg" or not isinstance(dst.value, PhysReg)
            or dst.value.cls is not RegClass.GPR or not 16 <= dst.value.idx <= 20
            or rhs.tag != "imm" or rhs.value not in (0, 1)):
        return None
    return int(rhs.value)


def _grouped_flag_edges(mops: List[Microop], live_after: List[bool]) -> set[int]:
    """Return indices whose flag guard can extend to the next instruction.

    A branch into the second instruction must execute its own save. Restrict
    grouping to the simple ALU encoder, which never uses the flags save slot.
    """
    targets = {
        int(m.operands[0].value) for m in mops
        if m.kind in (MicroopKind.BR, MicroopKind.BR_IF)
        and m.operands and m.operands[0].tag == "label"
    }

    def eligible(m: Microop) -> bool:
        return (
            not _is_virtual_identity_alu(m)
            and not (m.kind is MicroopKind.ADD_R and len(m.operands) == 3)
            and m.kind in _GROUPABLE_ALU_KINDS and len(m.operands) >= 2
            and m.operands[0].tag == "reg"
            and isinstance(m.operands[0].value, PhysReg)
            and m.operands[0].value.cls is RegClass.GPR
            and m.operands[0].value.idx != 4
            and m.operands[1].tag in ("reg", "imm")
        )

    return {
        i for i in range(len(mops) - 1)
        if live_after[i] and live_after[i + 1] and i + 1 not in targets
        and eligible(mops[i]) and eligible(mops[i + 1])
    }


def _emit_save_flags_with_layout(buf: bytearray, layout: _MaterializeLayout = _LINUX_LAYOUT) -> None:
    """Save RFLAGS into layout.flags_slot_addr without writing to program stack or SysV red zone,
    and restore original program RSP before the guarded instruction executes."""
    _emit_mov_abs32_store(buf, layout.save_rsp_addr, 4)
    _emit_mov_r64_imm64(buf, 4, layout.flags_stack_top)
    buf.append(0x9C)                                     # pushfq -> [flags_slot_addr]
    _emit_mov_abs32_load(buf, 4, layout.save_rsp_addr)


def _emit_restore_flags_with_layout(buf: bytearray, layout: _MaterializeLayout = _LINUX_LAYOUT) -> None:
    """Restore RFLAGS from layout.flags_slot_addr without touching program stack or SysV red zone."""
    _emit_mov_abs32_store(buf, layout.save_rsp_addr, 4)
    _emit_mov_r64_imm64(buf, 4, layout.flags_slot_addr)
    buf.append(0x9D)                                     # popfq <- [flags_slot_addr]
    _emit_mov_abs32_load(buf, 4, layout.save_rsp_addr)


def _emit_merge_cf_with_layout(buf: bytearray, layout: _MaterializeLayout = _LINUX_LAYOUT) -> None:
    """Merge current hardware CF (bit 0) into saved RFLAGS at layout.flags_slot_addr
    and restore RFLAGS, preserving all non-CF flags, registers, and SysV red zone."""
    _emit_mov_abs32_store(buf, layout.save_rsp_addr, 4)
    _emit_mov_r64_imm64(buf, 4, layout.flags_cf_stack_top)
    buf.append(0x9C)                                     # pushfq -> [flags_cf_slot_addr]
    _emit_mov_abs32_load(buf, 4, layout.save_rsp_addr)

    _emit_mov_abs32_store(buf, layout.save_cf_tmp0_addr, 11)
    _emit_mov_abs32_store(buf, layout.save_cf_tmp1_addr, 10)
    _emit_mov_abs32_load(buf, 11, layout.flags_slot_addr)
    _encode_alu_ri_with_layout(buf, 4, 11, -2, layout=layout)  # and r11, ~1 (clear old CF)
    _emit_mov_abs32_load(buf, 10, layout.flags_cf_slot_addr)
    _encode_alu_ri_with_layout(buf, 4, 10, 1, layout=layout)   # and r10, 1  (isolate new CF)
    _encode_alu_rr(buf, 0x09, 11, 10)                          # or  r11, r10
    _emit_mov_abs32_store(buf, layout.flags_slot_addr, 11)
    _emit_mov_abs32_load(buf, 10, layout.save_cf_tmp1_addr)
    _emit_mov_abs32_load(buf, 11, layout.save_cf_tmp0_addr)
    _emit_restore_flags_with_layout(buf, layout=layout)


def _emit_rotate_imm(buf: bytearray, ext: int, hd: int, width: int, cnt: int) -> None:
    """Emit ROL (ext=0) / ROR (ext=1) r{8,16,32,64}, imm8."""
    if width == 8:
        buf.append(_rex(w=1, b=(hd >> 3)))
        buf.extend((0xC1, _modrm(3, ext, hd & 7), cnt & 0xFF))
    elif width == 4:
        if hd >= 8:
            buf.append(_rex(w=0, b=1))
        buf.extend((0xC1, _modrm(3, ext, hd & 7), cnt & 0xFF))
    elif width == 2:
        buf.append(0x66)
        if hd >= 8:
            buf.append(_rex(w=0, b=1))
        buf.extend((0xC1, _modrm(3, ext, hd & 7), cnt & 0xFF))
    elif width == 1:
        if hd >= 4:
            buf.append(_rex(w=0, b=(hd >> 3)))
        buf.extend((0xC0, _modrm(3, ext, hd & 7), cnt & 0xFF))
    else:
        raise MaterializeError(f"Unsupported rotate width: {width}")


def _emit_rotate_cl(buf: bytearray, ext: int, hd: int, width: int) -> None:
    """Emit ROL (ext=0) / ROR (ext=1) r{8,16,32,64}, CL."""
    if width == 8:
        buf.append(_rex(w=1, b=(hd >> 3)))
        buf.extend((0xD3, _modrm(3, ext, hd & 7)))
    elif width == 4:
        if hd >= 8:
            buf.append(_rex(w=0, b=1))
        buf.extend((0xD3, _modrm(3, ext, hd & 7)))
    elif width == 2:
        buf.append(0x66)
        if hd >= 8:
            buf.append(_rex(w=0, b=1))
        buf.extend((0xD3, _modrm(3, ext, hd & 7)))
    elif width == 1:
        if hd >= 4:
            buf.append(_rex(w=0, b=(hd >> 3)))
        buf.extend((0xD2, _modrm(3, ext, hd & 7)))
    else:
        raise MaterializeError(f"Unsupported rotate width: {width}")


def _emit_shift_rotate_reg(
    buf: bytearray, ext: int, dst: int, src: int, width: int,
    layout: _MaterializeLayout,
) -> None:
    """Emit a shift or rotate with an arbitrary MOM count register.

    x86 uses CL. Preserve the original RCX unless it is the destination.
    Register moves and scratch accesses leave condition flags unchanged.
    """
    vmap, plan = _resolve_regs_with_layout(buf, [dst, src], [dst], layout)
    hd, hs = vmap.get(dst, dst), vmap.get(src, src)
    save = layout.save_rcx_addr
    if hs == 1:
        _emit_rotate_cl(buf, ext, hd, width)
    elif hd != 1:
        _emit_mov_abs32_store(buf, save, 1)
        _emit_mov_r64_r64(buf, 1, hs)
        _emit_rotate_cl(buf, ext, hd, width)
        _emit_mov_abs32_load(buf, 1, save)
    else:
        tmp = 11 if hs != 11 else 10
        _emit_mov_abs32_store(buf, save, tmp)
        _emit_mov_r64_r64(buf, tmp, 1)
        _emit_mov_r64_r64(buf, 1, hs)
        _emit_rotate_cl(buf, ext, tmp, width)
        _emit_mov_r64_r64(buf, 1, tmp)
        _emit_mov_abs32_load(buf, tmp, save)
    _finish_regs_with_layout(buf, plan, layout)


def _relax_local_branches(
    name: str,
    buf: bytearray,
    mop_offsets: List[int],
    branch_fixups: List[Tuple[int, int]],
    call_fixups: List[Tuple[int, str]],
) -> Tuple[bytes, List[Tuple[int, str]]]:
    """Shorten local x86 branches and relocate calls after the final layout.

    All positions initially refer to the unrelaxed buffer. A branch can only
    become shorter, so repeated passes reach a fixed point even for cascades.
    """
    # (start, end, target, short opcode), in emission order.
    branches = []
    for rel_pos, target_idx in branch_fixups:
        if not 0 <= target_idx < len(mop_offsets):
            raise MaterializeError(f"{name}: branch target @{target_idx} out of range")
        if buf[rel_pos - 1] == 0xE9:
            start, short_op = rel_pos - 1, 0xEB
        else:
            start, short_op = rel_pos - 2, buf[rel_pos - 1] - 0x10
        branches.append((start, rel_pos + 4, mop_offsets[target_idx], short_op))

    shortened: set[int] = set()

    def layout() -> tuple[list[int], list[int]]:
        ends, removed = [], [0]
        for i, (start, end, _, _) in enumerate(branches):
            if i in shortened:
                ends.append(end)
                removed.append(removed[-1] + end - start - 2)
        return ends, removed

    def mapped(pos: int, ends: list[int], removed: list[int]) -> int:
        return pos - removed[bisect_right(ends, pos)]

    while True:
        ends, removed = layout()
        newly_short = set()
        for i, (start, end, target, _) in enumerate(branches):
            if i in shortened:
                continue
            # Account for this branch's own reduction on a forward jump.
            dest = mapped(target, ends, removed) - (end - start - 2 if target >= end else 0)
            disp = dest - (mapped(start, ends, removed) + 2)
            if _fits_i8(disp):
                newly_short.add(i)
        if not newly_short:
            break
        shortened.update(newly_short)

    ends, removed = layout()
    out = bytearray()
    cursor = 0
    for i, (start, end, target, short_op) in enumerate(branches):
        out.extend(buf[cursor:start])
        dest = mapped(target, ends, removed)
        if i in shortened:
            disp = dest - (len(out) + 2)
            if not _fits_i8(disp):
                raise MaterializeError(f"{name}: short branch displacement {disp} out of range")
            out.extend((short_op, disp & 0xFF))
        else:
            disp = dest - (len(out) + end - start)
            if not _fits_i32(disp):
                raise MaterializeError(f"{name}: branch displacement {disp} out of 32-bit range")
            out.extend(buf[start:end - 4])
            out.extend(struct.pack("<i", disp))
        cursor = end
    out.extend(buf[cursor:])
    return bytes(out), [(mapped(pos, ends, removed), callee) for pos, callee in call_fixups]


def _encode_function(
    fn: MicroopFn,
    fn_ids_to_name: Dict[int, str],
    layout: _MaterializeLayout = _LINUX_LAYOUT,
    data_base: Optional[int] = None,
    data_size: int = 0,
    extern_addrs: Optional[Dict[str, int]] = None,
    indirect_targets: Optional[Tuple[str, ...]] = None,
    omit_fallthrough_jumps: bool = False,
    reuse_virtual_loads: bool = False,
) -> Tuple[bytes, List[Tuple[int, str]]]:
    """Encode one MOM MicroopFn to native x86-64 bytes.

    Returns (code_bytes, call_fixups) where call_fixups are (rel32_offset, callee_name).
    """
    if layout.os_profile == "mantleos":
        # Reject any microop carrying source segment provenance (e.g. "fs"/"gs"
        # or any malformed/unknown non-None marker) independent of offset.
        # For untagged hand-authored crates, conservatively guard only explicit
        # memory operands targeting the nominal synthetic FS/GS TLS pages
        # (never ordinary immediate constants); dynamic untagged TLS addresses
        # cannot be statically distinguished and are out of scope for untagged crates.
        for mop_idx, mop in enumerate(fn.microops):
            seg = getattr(mop, "segment", None)
            if seg is not None:
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: segment-prefixed operation (segment={seg!r}) "
                    f"is unsupported in os_profile='mantleos'"
                )
            for op in mop.operands:
                if op.tag == "mem" and isinstance(op.value, tuple) and len(op.value) >= 2:
                    disp = int(op.value[1])
                    if (
                        FS_TLS_BASE <= disp < FS_TLS_BASE + TLS_REGION_SIZE
                        or GS_TLS_BASE <= disp < GS_TLS_BASE + TLS_REGION_SIZE
                    ):
                        raise MaterializeError(
                            f"{fn.name}@{mop_idx}: untagged TLS memory operand (0x{disp:x}) "
                            f"is unsupported in os_profile='mantleos'"
                        )

    def _resolve_regs(
        b: bytearray, r: List[int], w: List[int]
    ) -> Tuple[Dict[int, int], List[Tuple[int, int, int]]]:
        return _resolve_regs_with_layout(b, r, w, layout=layout)

    def _finish_regs(b: bytearray, rp: List[Tuple[int, int, int]]) -> None:
        _finish_regs_with_layout(b, rp, layout=layout)

    def _encode_alu_ri(b: bytearray, ext: int, dst: int, imm: int) -> None:
        _encode_alu_ri_with_layout(b, ext, dst, imm, layout=layout)

    def _emit_save_flags_redzone_safe(b: bytearray) -> None:
        _emit_save_flags_with_layout(b, layout=layout)

    def _emit_restore_flags_redzone_safe(b: bytearray) -> None:
        _emit_restore_flags_with_layout(b, layout=layout)

    def _emit_merge_cf_into_saved_flags_redzone_safe(b: bytearray) -> None:
        _emit_merge_cf_with_layout(b, layout=layout)

    _SAVE_RCX_ADDR = layout.save_rcx_addr

    buf = bytearray()
    # Allocate only for the shared, statically checked non-escape contract.
    try:
        allocations, alloca_regs = allocation_contract(fn.microops)
    except ValueError as exc:
        raise MaterializeError(f"{fn.name}: {exc}") from exc
    alloca_offsets: Dict[int, int] = {}
    frame_size = 0
    for i, size in allocations.items():
        alloca_offsets[i] = frame_size
        frame_size += (size + 7) & ~7
    if alloca_offsets:
        frame_size = (frame_size + 15) & ~15
        buf.append(_rex(w=1))
        buf.append(0x8D)
        _emit_mem_modrm(buf, 4, 4, -frame_size)
    # Local slots use the existing private scratch page. A function with
    # locals cannot call another function, so its slots cannot be reused by
    # a nested invocation. Initialize each referenced slot on every entry.
    local_slots: set[int] = set()
    for i, mop in enumerate(fn.microops):
        if mop.kind not in (MicroopKind.LOAD_LOCAL, MicroopKind.STORE_LOCAL):
            continue
        ops = mop.operands
        slot_op = ops[1] if mop.kind is MicroopKind.LOAD_LOCAL and len(ops) == 2 else (ops[0] if len(ops) == 2 else None)
        if slot_op is None or slot_op.tag != "imm" or type(slot_op.value) is not int or not 0 <= slot_op.value < 480:
            raise MaterializeError(f"{fn.name}@{i}: {mop.kind.name} requires a local slot in 0..479")
        local_slots.add(slot_op.value)
    if local_slots:
        if any(m.kind is MicroopKind.CALL_DIRECT for m in fn.microops):
            raise MaterializeError(f"{fn.name}: local slots require a leaf function")
        for slot in sorted(local_slots):
            _emit_mov_abs32_imm32_signext(buf, layout.scratch_base + 256 + slot * 8, 0)
    mop_offsets: List[int] = []
    # (rel32_pos_in_buf, target_mop_idx)
    branch_fixups: List[Tuple[int, int]] = []
    call_fixups: List[Tuple[int, str]] = []
    flags_live_after = _compute_flags_live_after(fn.microops)
    grouped_flag_edges = _grouped_flag_edges(fn.microops, flags_live_after)
    # A branch may enter the second move without executing the first one.
    move_entry_targets = {
        int(m.operands[0].value) for m in fn.microops
        if m.kind in (MicroopKind.BR, MicroopKind.BR_IF)
        and m.operands and m.operands[0].tag == "label"
    } if reuse_virtual_loads else set()

    for mop_idx, mop in enumerate(fn.microops):
        mop_offsets.append(len(buf))
        k = mop.kind
        ops = mop.operands
        if k is MicroopKind.MOD_R and (
            len(ops) != 2 or any(op.tag != "reg" or not isinstance(op.value, PhysReg)
                                 or op.value.cls is not RegClass.GPR or type(op.value.idx) is not int
                                 or not 0 <= op.value.idx <= 20 or op.value.idx == 4 for op in ops)
        ):
            raise MaterializeError(f"{fn.name}@{mop_idx}: MOD_R requires two non-RSP GPRs")

        # Preserve hardware RFLAGS across flag-inert MOM ALU/shift/rotate/inc/dec/neg ops
        # whenever a subsequent BR_IF can observe the prior CMP_R/TEST_R flags.
        # 3-operand SHL_R/SHR_R/SAR_R carry an explicit x86 operand width (1/2/4/8) and
        # intentionally update RFLAGS on non-zero effective count (preserving RFLAGS on 0).
        is_flag_setting_shift = (
            k in (MicroopKind.SHL_R, MicroopKind.SHR_R, MicroopKind.SAR_R)
            and len(ops) == 3
        )
        is_flag_setting_add = k is MicroopKind.ADD_R and len(ops) == 3
        if is_flag_setting_add and (ops[2].tag != "imm" or ops[2].value != 8):
            raise MaterializeError(f"{fn.name}@{mop_idx}: flag-setting ADD_R requires width 8")
        preserve_flags = (
            (k in _FLAG_CLOBBERING_KINDS)
            and (not is_flag_setting_shift)
            and (not is_flag_setting_add)
            and not _is_virtual_identity_alu(mop)
            and _virtual_mul_constant(mop) is None
            and flags_live_after[mop_idx]
        )
        if preserve_flags:
            if not ops:
                raise MaterializeError(f"{fn.name}@{mop_idx}: {k.name} missing destination operand")
            dst_idx = _check_gpr(ops[0])
            if dst_idx == 4:  # RSP
                if k in (MicroopKind.ADD_R, MicroopKind.SUB_R) and len(ops) >= 2 and ops[1].tag == "imm":
                    imm_val = int(ops[1].value)
                    disp = imm_val if k is MicroopKind.ADD_R else -imm_val
                    if _fits_i32(disp):
                        # LEA RSP, [RSP + disp] is 100% flag-inert on x86-64.
                        buf.append(_rex(w=1, r=0, b=0))
                        buf.append(0x8D)
                        _emit_mem_modrm(buf, 4, 4, disp)
                        continue
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: cannot preserve live flags across {k.name} mutating RSP"
                )
            if mop_idx - 1 not in grouped_flag_edges:
                _emit_save_flags_redzone_safe(buf)

        if k is MicroopKind.NOP:
            buf.append(0x90)
            continue

        if k is MicroopKind.RET:
            if alloca_offsets:
                for reg in sorted(alloca_regs):
                    if reg >= 16:
                        _emit_mov_abs32_imm32_signext(buf, layout.scratch_addr(reg), 0)
                    else:
                        _emit_mov_r64_imm64(buf, reg, 0)
                buf.append(_rex(w=1))
                buf.append(0x8D)
                _emit_mem_modrm(buf, 4, 4, frame_size)
            buf.append(0xC3)
            continue

        if k is MicroopKind.ALLOCA:
            dst = _check_gpr(ops[0])
            offset = alloca_offsets[mop_idx]
            size = (ops[1].value + 7) & ~7
            for disp in range(offset, offset + size, 8):
                buf.extend((0x48, 0xC7))
                _emit_mem_modrm(buf, 0, 4, disp)
                buf.extend(b"\x00\x00\x00\x00")
            vmap, rplan = _resolve_regs(buf, [], [dst])
            hw = vmap.get(dst, dst)
            buf.append(_rex(w=1, r=hw >> 3))
            buf.append(0x8D)
            _emit_mem_modrm(buf, hw, 4, offset)
            _finish_regs(buf, rplan)
            continue

        if k in (MicroopKind.LOAD_LOCAL, MicroopKind.STORE_LOCAL):
            if k is MicroopKind.LOAD_LOCAL:
                dst = _check_gpr(ops[0])
                addr = layout.scratch_base + 256 + ops[1].value * 8
                vmap, rplan = _resolve_regs(buf, [], [dst])
                _emit_mov_abs32_load(buf, vmap.get(dst, dst), addr)
            else:
                src = _check_gpr(ops[1])
                addr = layout.scratch_base + 256 + ops[0].value * 8
                vmap, rplan = _resolve_regs(buf, [src], [])
                _emit_mov_abs32_store(buf, addr, vmap.get(src, src))
            _finish_regs(buf, rplan)
            continue

        if k is MicroopKind.LOAD_IMM or (
            k is MicroopKind.MOV_R and len(ops) == 2 and ops[1].tag == "imm"
        ):
            dst = _check_gpr(ops[0])
            if ops[1].tag != "imm":
                raise MaterializeError(f"{fn.name}@{mop_idx}: LOAD_IMM requires imm operand")
            imm = int(ops[1].value)
            value = _u64(imm)
            if dst >= 16 and (value <= 0x7FFFFFFF or value >= 0xFFFFFFFF80000000):
                _emit_mov_abs32_imm32_signext(buf, layout.scratch_addr(dst), value)
                continue
            vmap, rplan = _resolve_regs(buf, [], [dst])
            _emit_mov_r64_imm64(buf, vmap.get(dst, dst), imm)
            _finish_regs(buf, rplan)
            continue

        # Opcode lowering keeps scalar float bits in GPRs. A GPR-to-GPR
        # FMOV is a bitwise move, so use the same encoding as MOV_R.
        if k is MicroopKind.FMOV and len(ops) != 2:
            raise MaterializeError(f"{fn.name}@{mop_idx}: FMOV expects 2 operands, got {len(ops)}")
        gpr_fmov = (k is MicroopKind.FMOV and ops[0].tag == "reg"
                    and isinstance(ops[0].value, PhysReg)
                    and ops[0].value.cls is RegClass.GPR)
        if k is MicroopKind.MOV_R or gpr_fmov:
            dst = _check_gpr(ops[0])
            src = _check_gpr(ops[1])
            if (reuse_virtual_loads and k is MicroopKind.MOV_R and src >= 16
                    and dst < 16 and dst != 4 and mop_idx > 0
                    and mop_idx not in move_entry_targets):
                prev = fn.microops[mop_idx - 1]
                if (prev.kind is MicroopKind.MOV_R and len(prev.operands) == 2
                        and prev.operands[0].tag == "reg" and prev.operands[1] == ops[1]):
                    prior_dst = _check_gpr(prev.operands[0])
                    if prior_dst < 16 and prior_dst != 4:
                        _emit_mov_r64_r64(buf, dst, prior_dst)
                        continue
            if dst == src:
                continue
            # A virtual GPR lives in the scratch bank. Direct transfers avoid
            # saving a temporary hardware register around a simple MOV.
            if dst >= 16 and src < 16:
                _emit_mov_abs32_store(buf, layout.scratch_addr(dst), src)
                continue
            if src >= 16 and dst < 16:
                _emit_mov_abs32_load(buf, dst, layout.scratch_addr(src))
                continue
            vmap, rplan = _resolve_regs(buf, [src], [dst])
            _emit_mov_r64_r64(buf, vmap.get(dst, dst), vmap.get(src, src))
            _finish_regs(buf, rplan)
            continue

        if k in (
            MicroopKind.ADD_R,
            MicroopKind.SUB_R,
            MicroopKind.AND_R,
            MicroopKind.OR_R,
            MicroopKind.XOR_R,
        ):
            rr_map = {
                MicroopKind.ADD_R: (0x01, 0),
                MicroopKind.SUB_R: (0x29, 5),
                MicroopKind.AND_R: (0x21, 4),
                MicroopKind.OR_R: (0x09, 1),
                MicroopKind.XOR_R: (0x31, 6),
            }
            rr_op, ri_ext = rr_map[k]
            dst = _check_gpr(ops[0])
            if ops[1].tag == "reg":
                src = _check_gpr(ops[1])
                if _is_virtual_identity_alu(mop):
                    continue
                if dst >= 16 and dst == src and k in (MicroopKind.SUB_R, MicroopKind.XOR_R):
                    # MOM integer ALU operations preserve condition flags.
                    _emit_mov_abs32_imm32_signext(buf, layout.scratch_addr(dst), 0)
                elif dst >= 16 and src < 16:
                    _encode_alu_abs32_reg(buf, rr_op, src, layout.scratch_addr(dst))
                elif dst < 16 and src >= 16:
                    _encode_alu_abs32_reg(buf, rr_op + 2, dst, layout.scratch_addr(src))
                elif dst >= 16 and src >= 16 and dst != src:
                    _encode_alu_virtual_pair(buf, rr_op, dst, src, layout)
                else:
                    vmap, rplan = _resolve_regs(buf, [dst, src], [dst])
                    _encode_alu_rr(buf, rr_op, vmap.get(dst, dst), vmap.get(src, src))
                    _finish_regs(buf, rplan)
            elif ops[1].tag == "imm":
                imm = int(ops[1].value)
                if dst >= 16 and _fits_i32(imm):
                    _encode_alu_abs32_imm(buf, ri_ext, layout.scratch_addr(dst), imm)
                else:
                    vmap, rplan = _resolve_regs(buf, [dst], [dst])
                    _encode_alu_ri(buf, ri_ext, vmap.get(dst, dst), imm)
                    _finish_regs(buf, rplan)
            else:
                raise MaterializeError(f"{fn.name}@{mop_idx}: unsupported ALU rhs {ops[1]!r}")
            if preserve_flags and mop_idx not in grouped_flag_edges:
                _emit_restore_flags_redzone_safe(buf)
            continue

        if k is MicroopKind.MUL_R:
            dst = _check_gpr(ops[0])
            folded = _virtual_mul_constant(mop)
            if folded is not None:
                if folded == 0:
                    _emit_mov_abs32_imm32_signext(buf, layout.scratch_addr(dst), 0)
                continue
            if ops[1].tag == "reg":
                src = _check_gpr(ops[1])
                vmap, rplan = _resolve_regs(buf, [dst, src], [dst])
                hd, hs = vmap.get(dst, dst), vmap.get(src, src)
                buf.append(_rex(w=1, r=(hd >> 3), b=(hs >> 3)))
                buf.extend((0x0F, 0xAF, _modrm(3, hd & 7, hs & 7)))
                _finish_regs(buf, rplan)
            elif ops[1].tag == "imm":
                imm = int(ops[1].value)
                vmap, rplan = _resolve_regs(buf, [dst], [dst])
                hd = vmap.get(dst, dst)
                if _fits_i8(imm):
                    buf.append(_rex(w=1, r=(hd >> 3), b=(hd >> 3)))
                    buf.extend((0x6B, _modrm(3, hd & 7, hd & 7)))
                    buf.extend(struct.pack("<b", imm))
                elif _fits_i32(imm):
                    buf.append(_rex(w=1, r=(hd >> 3), b=(hd >> 3)))
                    buf.extend((0x69, _modrm(3, hd & 7, hd & 7)))
                    buf.extend(struct.pack("<i", imm))
                else:
                    raise MaterializeError(f"{fn.name}@{mop_idx}: MUL_R imm out of 32-bit range")
                _finish_regs(buf, rplan)
            else:
                raise MaterializeError(f"{fn.name}@{mop_idx}: unsupported MUL_R rhs {ops[1]!r}")
            if preserve_flags:
                _emit_restore_flags_redzone_safe(buf)
            continue

        if k in (MicroopKind.MUL_WIDE, MicroopKind.IMUL_WIDE):
            if len(ops) < 1 or len(ops) > 2:
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: {k.name} expects 1 or 2 operands, got {len(ops)}"
                )
            src = _check_gpr(ops[0])
            if len(ops) == 2:
                if ops[1].tag != "imm":
                    raise MaterializeError(
                        f"{fn.name}@{mop_idx}: {k.name} width operand must be imm, got {ops[1]!r}"
                    )
                width = int(ops[1].value)
            else:
                width = 8
            if width not in (4, 8):
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: unsupported {k.name} width {width}"
                )
            ext = 4 if k is MicroopKind.MUL_WIDE else 5
            merge_cf = flags_live_after[mop_idx]
            if merge_cf:
                _emit_save_flags_redzone_safe(buf)
            vmap, rplan = _resolve_regs(buf, [src], [])
            hs = vmap.get(src, src)
            if width == 8:
                buf.append(_rex(w=1, b=(hs >> 3)))
            elif hs >= 8:
                buf.append(_rex(w=0, b=1))
            buf.extend((0xF7, _modrm(3, ext, hs & 7)))
            _finish_regs(buf, rplan)
            if merge_cf:
                _emit_merge_cf_into_saved_flags_redzone_safe(buf)
            continue

        if k is MicroopKind.MOD_R:
            dst, src = _check_gpr(ops[0]), _check_gpr(ops[1])
            # MOM MOD_R follows Python's signed floor remainder, with zero
            # for a zero divisor. Preserve all implicit hardware registers.
            saved = {0: layout.scratch_base + 192, 2: layout.scratch_base + 200,
                     11: layout.scratch_base + 208}
            result_addr = layout.scratch_base + 216
            for reg, addr in saved.items():
                _emit_mov_abs32_store(buf, addr, reg)
            if src >= 16:
                _emit_mov_abs32_load(buf, 11, layout.scratch_addr(src))
            else:
                _emit_mov_r64_r64(buf, 11, src)
            if dst == 11:
                _emit_mov_abs32_load(buf, 0, saved[11])
            elif dst >= 16:
                _emit_mov_abs32_load(buf, 0, layout.scratch_addr(dst))
            else:
                _emit_mov_r64_r64(buf, 0, dst)
            # Relative branches are patched after their destinations are known.
            def jcc(opcode: int) -> int:
                buf.extend((0x0F, opcode))
                pos = len(buf)
                buf.extend(b"\x00" * 4)
                return pos
            def patch(pos: int, target: int) -> None:
                struct.pack_into("<i", buf, pos, target - (pos + 4))
            buf.extend((0x49, 0x83, 0xFB, 0x00))  # cmp r11, 0
            zero_divisor = jcc(0x84)
            buf.extend((0x49, 0x83, 0xFB, 0xFF))  # cmp r11, -1 (also avoids idiv overflow)
            minus_one = jcc(0x84)
            buf.extend((0x48, 0x99, 0x49, 0xF7, 0xFB))  # cqo; idiv r11
            buf.extend((0x48, 0x85, 0xD2))  # test rdx, rdx
            exact = jcc(0x84)
            _emit_mov_r64_r64(buf, 0, 2)
            buf.extend((0x4C, 0x31, 0xD8))  # xor rax, r11
            same_sign = jcc(0x89)  # jns
            buf.extend((0x4C, 0x01, 0xDA))  # add rdx, r11
            buf.extend((0xE9,))
            finished = len(buf)
            buf.extend(b"\x00" * 4)
            zero_at = len(buf)
            buf.extend((0x31, 0xD2))  # xor edx, edx
            done = len(buf)
            for pos in (zero_divisor, minus_one):
                patch(pos, zero_at)
            for pos in (exact, same_sign, finished):
                patch(pos, done)
            _emit_mov_abs32_store(buf, result_addr, 2)
            for reg, addr in saved.items():
                _emit_mov_abs32_load(buf, reg, addr)
            if dst >= 16:
                _emit_mov_abs32_store(buf, layout.save_vreg0_addr, 11)
                _emit_mov_abs32_load(buf, 11, result_addr)
                _emit_mov_abs32_store(buf, layout.scratch_addr(dst), 11)
                _emit_mov_abs32_load(buf, 11, layout.save_vreg0_addr)
            else:
                _emit_mov_abs32_load(buf, dst, result_addr)
            if preserve_flags:
                _emit_restore_flags_redzone_safe(buf)
            continue

        if k in (MicroopKind.DIV_R, MicroopKind.UDIV_R, MicroopKind.UMOD_R):
            if k is MicroopKind.UMOD_R and len(ops) != 2:
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: UMOD_R requires two GPR operands"
                )
            if len(ops) < 2 or len(ops) > 4:
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: {k.name} expects 2 to 4 operands, got {len(ops)}"
                )
            ext = 7 if k is MicroopKind.DIV_R else 6
            dst = _check_gpr(ops[0])
            divisor = _check_gpr(ops[1])
            if len(ops) >= 3:
                hi_reg = _check_gpr(ops[2])
                if dst != 0 or hi_reg != 2:
                    raise MaterializeError(
                        f"{fn.name}@{mop_idx}: {k.name} two-limb form requires dst=RAX and hi=RDX"
                    )
                if len(ops) == 4:
                    if ops[3].tag != "imm":
                        raise MaterializeError(
                            f"{fn.name}@{mop_idx}: {k.name} width operand must be imm, got {ops[3]!r}"
                        )
                    width = int(ops[3].value)
                else:
                    width = 64
                if width not in (32, 64):
                    raise MaterializeError(
                        f"{fn.name}@{mop_idx}: unsupported {k.name} width {width}"
                    )
                vmap, rplan = _resolve_regs(buf, [divisor], [])
                hs = vmap.get(divisor, divisor)
                if width == 64:
                    buf.append(_rex(w=1, b=(hs >> 3)))
                elif hs >= 8:
                    buf.append(_rex(w=0, b=1))
                buf.extend((0xF7, _modrm(3, ext, hs & 7)))
                _finish_regs(buf, rplan)
            else:
                # 2-operand 64-bit form: [dst, divisor] -> RAX=quot, RDX=rem.
                vmap, rplan = _resolve_regs(buf, [dst, divisor], [])
                hd = vmap.get(dst, dst)
                hs = vmap.get(divisor, divisor)
                if hs in (0, 2):
                    tmp = 11 if hd != 11 else 10
                    _emit_mov_abs32_store(buf, layout.save_rcx_addr, tmp)
                    _emit_mov_r64_r64(buf, tmp, hs)
                    _emit_mov_r64_r64(buf, 0, hd)
                    if k is MicroopKind.DIV_R:
                        buf.extend((0x48, 0x99))  # CQO: sign-extend RAX -> RDX:RAX
                    else:
                        buf.extend((0x48, 0x31, 0xD2))  # XOR RDX, RDX
                    buf.append(_rex(w=1, b=(tmp >> 3)))
                    buf.extend((0xF7, _modrm(3, ext, tmp & 7)))
                    _emit_mov_abs32_load(buf, tmp, layout.save_rcx_addr)
                else:
                    _emit_mov_r64_r64(buf, 0, hd)
                    if k is MicroopKind.DIV_R:
                        buf.extend((0x48, 0x99))  # CQO
                    else:
                        buf.extend((0x48, 0x31, 0xD2))  # XOR RDX, RDX
                    buf.append(_rex(w=1, b=(hs >> 3)))
                    buf.extend((0xF7, _modrm(3, ext, hs & 7)))
                _finish_regs(buf, rplan)
            if preserve_flags:
                _emit_restore_flags_redzone_safe(buf)
            continue

        if k in (MicroopKind.SHL_R, MicroopKind.SHR_R, MicroopKind.SAR_R):
            if len(ops) < 2 or len(ops) > 3:
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: {k.name} expects 2 or 3 operands, got {len(ops)}"
                )
            ext = {MicroopKind.SHL_R: 4, MicroopKind.SHR_R: 5, MicroopKind.SAR_R: 7}[k]
            dst = _check_gpr(ops[0])
            if len(ops) == 3:
                if ops[2].tag != "imm":
                    raise MaterializeError(
                        f"{fn.name}@{mop_idx}: {k.name} width operand must be imm, got {ops[2]!r}"
                    )
                width = int(ops[2].value)
                if width not in (1, 2, 4, 8):
                    raise MaterializeError(
                        f"{fn.name}@{mop_idx}: unsupported {k.name} width {width}"
                    )
            else:
                width = 8
            if ops[1].tag == "imm":
                cnt = int(ops[1].value) & (0xFF if len(ops) == 3 else 0x3F)
                vmap, rplan = _resolve_regs(buf, [dst], [dst])
                hd = vmap.get(dst, dst)
                _emit_rotate_imm(buf, ext, hd, width, cnt)
                _finish_regs(buf, rplan)
            elif ops[1].tag == "reg":
                src = _check_gpr(ops[1])
                _emit_shift_rotate_reg(buf, ext, dst, src, width, layout)
            else:
                raise MaterializeError(f"{fn.name}@{mop_idx}: unsupported shift operand {ops[1]!r}")
            if preserve_flags:
                _emit_restore_flags_redzone_safe(buf)
            continue

        if k in (MicroopKind.SHLD_R, MicroopKind.SHRD_R):
            if len(ops) < 3 or len(ops) > 4:
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: {k.name} expects 3 or 4 operands, got {len(ops)}"
                )
            dst = _check_gpr(ops[0])
            src = _check_gpr(ops[1])
            if len(ops) == 4:
                if ops[3].tag != "imm":
                    raise MaterializeError(
                        f"{fn.name}@{mop_idx}: {k.name} width operand must be imm, got {ops[3]!r}"
                    )
                width = int(ops[3].value)
            else:
                width = 8
            if width not in (4, 8):
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: unsupported {k.name} width {width}"
                )
            if ops[2].tag == "imm":
                cnt = int(ops[2].value) & 0xFF
                eff_cnt = cnt & (0x3F if width == 8 else 0x1F)
                if eff_cnt == 0:
                    # Match MicroopInterpreter: effective count 0 is a complete no-op
                    # (preserves upper 32 bits on width=4 and preserves all flags).
                    continue
                op2 = 0xA4 if k is MicroopKind.SHLD_R else 0xAC
                vmap, rplan = _resolve_regs(buf, [dst, src], [dst])
                hd, hs = vmap.get(dst, dst), vmap.get(src, src)
                if width == 8:
                    buf.append(_rex(w=1, r=(hs >> 3), b=(hd >> 3)))
                elif hd >= 8 or hs >= 8:
                    buf.append(_rex(w=0, r=(hs >> 3), b=(hd >> 3)))
                buf.extend((0x0F, op2, _modrm(3, hs & 7, hd & 7), cnt))
                _finish_regs(buf, rplan)
            elif ops[2].tag == "reg":
                cnt_reg = _check_gpr(ops[2])
                if cnt_reg != 1:  # RCX/CL
                    raise MaterializeError(
                        f"{fn.name}@{mop_idx}: {k.name} register count must be RCX/CL"
                    )
                op2 = 0xA5 if k is MicroopKind.SHLD_R else 0xAD
                shift_buf = bytearray()
                vmap, rplan = _resolve_regs(shift_buf, [dst, src, 1], [dst])
                hd, hs = vmap.get(dst, dst), vmap.get(src, src)
                if width == 8:
                    shift_buf.append(_rex(w=1, r=(hs >> 3), b=(hd >> 3)))
                elif hd >= 8 or hs >= 8:
                    shift_buf.append(_rex(w=0, r=(hs >> 3), b=(hd >> 3)))
                shift_buf.extend((0x0F, op2, _modrm(3, hs & 7, hd & 7)))
                _finish_regs(shift_buf, rplan)
                if width == 4:
                    # Hardware 32-bit SHLD/SHRD zero-extends dst even when (CL & 31) == 0,
                    # whereas MicroopInterpreter returns early without modifying dst or flags.
                    zero_path = bytearray()
                    if flags_live_after[mop_idx]:
                        _emit_save_flags_redzone_safe(buf)
                        _emit_restore_flags_redzone_safe(zero_path)
                    # jmp rel32 over shift_buf
                    zero_path.append(0xE9)
                    zero_path.extend(struct.pack("<i", len(shift_buf)))
                    buf.extend((0xF6, 0xC1, 0x1F))  # test cl, 0x1f
                    buf.extend((0x0F, 0x85))        # jnz rel32 -> shift_buf
                    buf.extend(struct.pack("<i", len(zero_path)))
                    buf.extend(zero_path)
                    buf.extend(shift_buf)
                else:
                    buf.extend(shift_buf)
            else:
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: unsupported {k.name} count operand {ops[2]!r}"
                )
            continue

        if k in (MicroopKind.ROL_R, MicroopKind.ROR_R):
            if len(ops) < 2 or len(ops) > 3:
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: {k.name} expects 2 or 3 operands, got {len(ops)}"
                )
            ext = 0 if k is MicroopKind.ROL_R else 1
            dst = _check_gpr(ops[0])
            if len(ops) == 3:
                if ops[2].tag != "imm":
                    raise MaterializeError(
                        f"{fn.name}@{mop_idx}: {k.name} width operand must be imm, got {ops[2]!r}"
                    )
                width = int(ops[2].value)
            else:
                width = 8
            if width not in (1, 2, 4, 8):
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: unsupported {k.name} width {width}"
                )
            if ops[1].tag == "imm":
                cnt = int(ops[1].value) & 0xFF
                vmap, rplan = _resolve_regs(buf, [dst], [dst])
                hd = vmap.get(dst, dst)
                _emit_rotate_imm(buf, ext, hd, width, cnt)
                _finish_regs(buf, rplan)
            elif ops[1].tag == "reg":
                src = _check_gpr(ops[1])
                _emit_shift_rotate_reg(buf, ext, dst, src, width, layout)
            else:
                raise MaterializeError(f"{fn.name}@{mop_idx}: unsupported {k.name} count operand {ops[1]!r}")
            if preserve_flags:
                _emit_restore_flags_redzone_safe(buf)
            continue

        if k is MicroopKind.POPCNT_R:
            if len(ops) < 2 or len(ops) > 3:
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: POPCNT_R expects 2 or 3 operands, got {len(ops)}"
                )
            dst = _check_gpr(ops[0])
            src = _check_gpr(ops[1])
            if len(ops) == 3:
                if ops[2].tag != "imm":
                    raise MaterializeError(
                        f"{fn.name}@{mop_idx}: POPCNT_R width operand must be imm, got {ops[2]!r}"
                    )
                width = int(ops[2].value)
            else:
                width = 8
            if width not in (4, 8):
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: unsupported POPCNT_R width {width}"
                )
            vmap, rplan = _resolve_regs(buf, [src], [dst])
            hd = vmap.get(dst, dst)
            hs = vmap.get(src, src)
            buf.append(0xF3)
            if width == 8:
                buf.append(_rex(w=1, r=(hd >> 3), b=(hs >> 3)))
            elif hd >= 8 or hs >= 8:
                buf.append(_rex(w=0, r=(hd >> 3), b=(hs >> 3)))
            buf.extend((0x0F, 0xB8, _modrm(3, hd & 7, hs & 7)))
            _finish_regs(buf, rplan)
            continue

        if k in (
            MicroopKind.BT_R,
            MicroopKind.BTS_R,
            MicroopKind.BTR_R,
            MicroopKind.BTC_R,
        ):
            if len(ops) < 2 or len(ops) > 3:
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: {k.name} expects 2 or 3 operands, got {len(ops)}"
                )
            dst = _check_gpr(ops[0])
            if len(ops) == 3:
                if ops[2].tag != "imm":
                    raise MaterializeError(
                        f"{fn.name}@{mop_idx}: {k.name} width operand must be imm, got {ops[2]!r}"
                    )
                width = int(ops[2].value)
            else:
                width = 8
            if width not in (4, 8):
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: unsupported {k.name} width {width}"
                )
            merge_cf = flags_live_after[mop_idx]
            if merge_cf and k is not MicroopKind.BT_R and dst == 4:
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: cannot preserve live non-CF flags across {k.name} mutating RSP"
                )
            writes = [] if k is MicroopKind.BT_R else [dst]
            if ops[1].tag == "imm":
                bit_imm = int(ops[1].value) & 0xFF
                ext = {
                    MicroopKind.BT_R: 4,
                    MicroopKind.BTS_R: 5,
                    MicroopKind.BTR_R: 6,
                    MicroopKind.BTC_R: 7,
                }[k]
                if merge_cf:
                    _emit_save_flags_redzone_safe(buf)
                vmap, rplan = _resolve_regs(buf, [dst], writes)
                hd = vmap.get(dst, dst)
                if width == 8:
                    buf.append(_rex(w=1, b=(hd >> 3)))
                elif hd >= 8:
                    buf.append(_rex(w=0, b=1))
                buf.extend((0x0F, 0xBA, _modrm(3, ext, hd & 7), bit_imm))
                _finish_regs(buf, rplan)
                if merge_cf:
                    _emit_merge_cf_into_saved_flags_redzone_safe(buf)
            elif ops[1].tag == "reg":
                src = _check_gpr(ops[1])
                op2 = {
                    MicroopKind.BT_R: 0xA3,
                    MicroopKind.BTS_R: 0xAB,
                    MicroopKind.BTR_R: 0xB3,
                    MicroopKind.BTC_R: 0xBB,
                }[k]
                if merge_cf:
                    _emit_save_flags_redzone_safe(buf)
                vmap, rplan = _resolve_regs(buf, [dst, src], writes)
                hd = vmap.get(dst, dst)
                hs = vmap.get(src, src)
                if width == 8:
                    buf.append(_rex(w=1, r=(hs >> 3), b=(hd >> 3)))
                elif hd >= 8 or hs >= 8:
                    buf.append(_rex(w=0, r=(hs >> 3), b=(hd >> 3)))
                buf.extend((0x0F, op2, _modrm(3, hs & 7, hd & 7)))
                _finish_regs(buf, rplan)
                if merge_cf:
                    _emit_merge_cf_into_saved_flags_redzone_safe(buf)
            else:
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: unsupported {k.name} bit operand {ops[1]!r}"
                )
            continue

        if k in (
            MicroopKind.STRING_MOVS,
            MicroopKind.STRING_STOS,
            MicroopKind.STRING_LODS,
            MicroopKind.STRING_CMPS,
            MicroopKind.STRING_SCAS,
        ):
            if len(ops) > 2:
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: {k.name} expects at most 2 operands, got {len(ops)}"
                )
            if len(ops) >= 1:
                if ops[0].tag != "imm":
                    raise MaterializeError(
                        f"{fn.name}@{mop_idx}: {k.name} width operand must be imm, got {ops[0]!r}"
                    )
                width = int(ops[0].value)
            else:
                width = 1
            if len(ops) == 2:
                if ops[1].tag != "imm":
                    raise MaterializeError(
                        f"{fn.name}@{mop_idx}: {k.name} mode operand must be imm, got {ops[1]!r}"
                    )
                mode = int(ops[1].value)
            else:
                mode = 0
            if width not in (1, 2, 4, 8):
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: unsupported {k.name} width {width}"
                )
            valid_modes = (0, 1, 2) if k in (MicroopKind.STRING_CMPS, MicroopKind.STRING_SCAS) else (0, 1)
            if mode not in valid_modes:
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: unsupported {k.name} mode {mode}"
                )
            op_pair = {
                MicroopKind.STRING_MOVS: (0xA4, 0xA5),
                MicroopKind.STRING_STOS: (0xAA, 0xAB),
                MicroopKind.STRING_LODS: (0xAC, 0xAD),
                MicroopKind.STRING_CMPS: (0xA6, 0xA7),
                MicroopKind.STRING_SCAS: (0xAE, 0xAF),
            }[k]
            buf.append(0xFC)  # CLD: guarantee DF=0 without modifying condition flags
            if mode == 1:
                buf.append(0xF3)  # REP / REPE
            elif mode == 2:
                buf.append(0xF2)  # REPNE
            if width == 2:
                buf.append(0x66)
            elif width == 8:
                buf.append(_rex(w=1))
            buf.append(op_pair[0] if width == 1 else op_pair[1])
            continue

        if k in (MicroopKind.ATOMIC_STORE, MicroopKind.ATOMIC_FADD, MicroopKind.ATOMIC_CAS):
            if not (2 <= len(ops) <= 3):
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: {k.name} expects 2 or 3 operands, got {len(ops)}"
                )
            if ops[0].tag != "mem":
                raise MaterializeError(f"{fn.name}@{mop_idx}: {k.name} ops[0] must be mem, got {ops[0]!r}")
            if not isinstance(ops[0].value, tuple) or len(ops[0].value) != 2:
                raise MaterializeError(f"{fn.name}@{mop_idx}: {k.name} malformed memory operand")
            base_reg, disp = ops[0].value
            if (not isinstance(base_reg, PhysReg) or base_reg.cls is not RegClass.GPR
                    or type(base_reg.idx) is not int or not (0 <= base_reg.idx <= 19)):
                raise MaterializeError(f"{fn.name}@{mop_idx}: {k.name} invalid memory base")
            base_idx = base_reg.idx
            if type(disp) is not int:
                raise MaterializeError(f"{fn.name}@{mop_idx}: {k.name} displacement must be int")
            if (ops[1].tag == "reg" and isinstance(ops[1].value, PhysReg)
                    and type(ops[1].value.idx) is not int):
                raise MaterializeError(f"{fn.name}@{mop_idx}: {k.name} source index must be int")
            src = _check_gpr(ops[1])
            if len(ops) == 3:
                if ops[2].tag != "imm" or type(ops[2].value) is not int:
                    raise MaterializeError(
                        f"{fn.name}@{mop_idx}: {k.name} width operand must be imm, got {ops[2]!r}"
                    )
                width = ops[2].value
            else:
                width = 8
            if width not in (1, 2, 4, 8):
                raise MaterializeError(f"{fn.name}@{mop_idx}: unsupported {k.name} width {width}")
            w = 1 if width == 8 else 0
            write_regs = [] if k is MicroopKind.ATOMIC_CAS else [src]
            vmap, rplan = _resolve_regs(buf, [base_idx, src], write_regs)
            hb, hs = vmap.get(base_idx, base_idx), vmap.get(src, src)
            if k is MicroopKind.ATOMIC_STORE:
                if width == 2:
                    buf.append(0x66)
                if width == 1 or w or hs >= 8 or hb >= 8:
                    buf.append(_rex(w=w, r=(hs >> 3), b=(hb >> 3)))
                buf.append(0x86 if width == 1 else 0x87)
                _emit_mem_modrm(buf, hs, hb, disp)
            elif k is MicroopKind.ATOMIC_FADD:
                buf.append(0xF0)
                if width == 2:
                    buf.append(0x66)
                if width == 1 or w or hs >= 8 or hb >= 8:
                    buf.append(_rex(w=w, r=(hs >> 3), b=(hb >> 3)))
                buf.extend((0x0F, 0xC0 if width == 1 else 0xC1))
                _emit_mem_modrm(buf, hs, hb, disp)
            else:  # ATOMIC_CAS
                buf.append(0xF0)
                if width == 2:
                    buf.append(0x66)
                if width == 1 or w or hs >= 8 or hb >= 8:
                    buf.append(_rex(w=w, r=(hs >> 3), b=(hb >> 3)))
                buf.extend((0x0F, 0xB0 if width == 1 else 0xB1))
                _emit_mem_modrm(buf, hs, hb, disp)
            _finish_regs(buf, rplan)
            continue

        if k is MicroopKind.NOT_R:
            if len(ops) != 1:
                raise MaterializeError(f"{fn.name}@{mop_idx}: NOT_R expects 1 operand, got {len(ops)}")
            dst = _check_gpr(ops[0])
            vmap, rplan = _resolve_regs(buf, [dst], [dst])
            hd = vmap.get(dst, dst)
            buf.append(_rex(w=1, b=(hd >> 3)))
            buf.extend((0xF7, _modrm(3, 2, hd & 7)))
            _finish_regs(buf, rplan)
            continue

        if k in (MicroopKind.NEG_R, MicroopKind.BIT_NOT_R):
            ext = 3 if k is MicroopKind.NEG_R else 2
            dst = _check_gpr(ops[0])
            vmap, rplan = _resolve_regs(buf, [dst], [dst])
            hd = vmap.get(dst, dst)
            buf.append(_rex(w=1, b=(hd >> 3)))
            buf.extend((0xF7, _modrm(3, ext, hd & 7)))
            _finish_regs(buf, rplan)
            if preserve_flags:
                _emit_restore_flags_redzone_safe(buf)
            continue

        if k in (MicroopKind.INC_R, MicroopKind.DEC_R):
            ext = 0 if k is MicroopKind.INC_R else 1
            dst = _check_gpr(ops[0])
            vmap, rplan = _resolve_regs(buf, [dst], [dst])
            hd = vmap.get(dst, dst)
            buf.append(_rex(w=1, b=(hd >> 3)))
            buf.extend((0xFF, _modrm(3, ext, hd & 7)))
            _finish_regs(buf, rplan)
            if preserve_flags:
                _emit_restore_flags_redzone_safe(buf)
            continue

        if k is MicroopKind.PUSH_R:
            src = _check_gpr(ops[0])
            vmap, rplan = _resolve_regs(buf, [src], [])
            hs = vmap.get(src, src)
            if hs >= 8:
                buf.append(_rex(w=0, b=1))
            buf.append(0x50 + (hs & 7))
            _finish_regs(buf, rplan)
            continue

        if k is MicroopKind.POP_R:
            dst = _check_gpr(ops[0])
            vmap, rplan = _resolve_regs(buf, [], [dst])
            hd = vmap.get(dst, dst)
            if hd >= 8:
                buf.append(_rex(w=0, b=1))
            buf.append(0x58 + (hd & 7))
            _finish_regs(buf, rplan)
            continue

        if k is MicroopKind.LOAD_R:
            dst = _check_gpr(ops[0])
            mem = ops[1]
            if mem.tag != "mem":
                raise MaterializeError(f"{fn.name}@{mop_idx}: LOAD_R requires mem operand")
            base, disp = mem.value
            base_idx = _check_mem_base(base, f"{fn.name}@{mop_idx} LOAD_R")
            width = int(ops[2].value) if len(ops) >= 3 and ops[2].tag == "imm" else 8
            vmap, rplan = _resolve_regs(buf, [base_idx], [dst])
            hd, hb = vmap.get(dst, dst), vmap.get(base_idx, base_idx)
            if width == 8:
                buf.append(_rex(w=1, r=(hd >> 3), b=(hb >> 3)))
                buf.append(0x8B)
                _emit_mem_modrm(buf, hd, hb, disp)
            elif width == 4:
                if hd >= 8 or hb >= 8:
                    buf.append(_rex(w=0, r=(hd >> 3), b=(hb >> 3)))
                buf.append(0x8B)
                _emit_mem_modrm(buf, hd, hb, disp)
            elif width == 2:
                buf.append(_rex(w=1, r=(hd >> 3), b=(hb >> 3)))
                buf.extend((0x0F, 0xB7))  # movzx r64, word ptr [mem]
                _emit_mem_modrm(buf, hd, hb, disp)
            elif width == 1:
                buf.append(_rex(w=1, r=(hd >> 3), b=(hb >> 3)))
                buf.extend((0x0F, 0xB6))  # movzx r64, byte ptr [mem]
                _emit_mem_modrm(buf, hd, hb, disp)
            else:
                raise MaterializeError(f"{fn.name}@{mop_idx}: unsupported LOAD_R width {width}")
            _finish_regs(buf, rplan)
            continue

        if k is MicroopKind.LOAD_BYTE_R:
            dst = _check_gpr(ops[0])
            mem = ops[1]
            if mem.tag != "mem":
                raise MaterializeError(f"{fn.name}@{mop_idx}: LOAD_BYTE_R requires mem operand")
            base, disp = mem.value
            base_idx = _check_mem_base(base, f"{fn.name}@{mop_idx} LOAD_BYTE_R")
            vmap, rplan = _resolve_regs(buf, [base_idx], [dst])
            hd, hb = vmap.get(dst, dst), vmap.get(base_idx, base_idx)
            buf.append(_rex(w=1, r=(hd >> 3), b=(hb >> 3)))
            buf.extend((0x0F, 0xB6))
            _emit_mem_modrm(buf, hd, hb, disp)
            _finish_regs(buf, rplan)
            continue

        if k is MicroopKind.STORE_R:
            mem = ops[0]
            if mem.tag != "mem":
                raise MaterializeError(f"{fn.name}@{mop_idx}: STORE_R requires mem operand")
            base, disp = mem.value
            base_idx = _check_mem_base(base, f"{fn.name}@{mop_idx} STORE_R")
            src = _check_gpr(ops[1])
            width = int(ops[2].value) if len(ops) >= 3 and ops[2].tag == "imm" else 8
            vmap, rplan = _resolve_regs(buf, [base_idx, src], [])
            hb, hs = vmap.get(base_idx, base_idx), vmap.get(src, src)
            if width == 8:
                buf.append(_rex(w=1, r=(hs >> 3), b=(hb >> 3)))
                buf.append(0x89)
                _emit_mem_modrm(buf, hs, hb, disp)
            elif width == 4:
                if hs >= 8 or hb >= 8:
                    buf.append(_rex(w=0, r=(hs >> 3), b=(hb >> 3)))
                buf.append(0x89)
                _emit_mem_modrm(buf, hs, hb, disp)
            elif width == 2:
                buf.append(0x66)
                if hs >= 8 or hb >= 8:
                    buf.append(_rex(w=0, r=(hs >> 3), b=(hb >> 3)))
                buf.append(0x89)
                _emit_mem_modrm(buf, hs, hb, disp)
            elif width == 1:
                if hs >= 4 or hb >= 8:
                    buf.append(_rex(w=0, r=(hs >> 3), b=(hb >> 3)))
                buf.append(0x88)
                _emit_mem_modrm(buf, hs, hb, disp)
            else:
                raise MaterializeError(f"{fn.name}@{mop_idx}: unsupported STORE_R width {width}")
            _finish_regs(buf, rplan)
            continue

        if k is MicroopKind.STORE_BYTE_R:
            mem = ops[0]
            if mem.tag != "mem":
                raise MaterializeError(f"{fn.name}@{mop_idx}: STORE_BYTE_R requires mem operand")
            base, disp = mem.value
            base_idx = _check_mem_base(base, f"{fn.name}@{mop_idx} STORE_BYTE_R")
            src = _check_gpr(ops[1])
            vmap, rplan = _resolve_regs(buf, [base_idx, src], [])
            hb, hs = vmap.get(base_idx, base_idx), vmap.get(src, src)
            if hs >= 4 or hb >= 8:
                buf.append(_rex(w=0, r=(hs >> 3), b=(hb >> 3)))
            buf.append(0x88)
            _emit_mem_modrm(buf, hs, hb, disp)
            _finish_regs(buf, rplan)
            continue

        if k is MicroopKind.LEA:
            dst = _check_gpr(ops[0])
            mem = ops[1]
            if mem.tag != "mem":
                raise MaterializeError(f"{fn.name}@{mop_idx}: LEA requires mem operand")
            base, disp = mem.value
            base_idx = _check_mem_base(base, f"{fn.name}@{mop_idx} LEA")
            vmap, rplan = _resolve_regs(buf, [base_idx], [dst])
            hd, hb = vmap.get(dst, dst), vmap.get(base_idx, base_idx)
            buf.append(_rex(w=1, r=(hd >> 3), b=(hb >> 3)))
            buf.append(0x8D)
            _emit_mem_modrm(buf, hd, hb, disp)
            _finish_regs(buf, rplan)
            continue

        if k is MicroopKind.CMP_R:
            lhs = _check_gpr(ops[0])
            width = int(ops[2].value) if len(ops) >= 3 and ops[2].tag == "imm" else 64
            if width not in (8, 16, 32, 64):
                raise MaterializeError(f"{fn.name}@{mop_idx}: unsupported CMP_R width {width}")
            if ops[1].tag == "reg":
                rhs = _check_gpr(ops[1])
                if width == 64 and lhs >= 16 and lhs == rhs:
                    # x - x sets the same flags for every 64-bit value.
                    _encode_alu_rr(buf, 0x39, 0, 0)
                    continue
                if width == 64 and lhs >= 16 and rhs < 16:
                    _encode_alu_abs32_reg(buf, 0x39, rhs, layout.scratch_addr(lhs))
                    continue
                if width == 64 and lhs < 16 and rhs >= 16:
                    _encode_alu_abs32_reg(buf, 0x3B, lhs, layout.scratch_addr(rhs))
                    continue
                if width == 64 and lhs >= 16 and rhs >= 16 and lhs != rhs:
                    _encode_alu_virtual_pair(buf, 0x39, lhs, rhs, layout)
                    continue
                vmap, rplan = _resolve_regs(buf, [lhs, rhs], [])
                hl, hr = vmap.get(lhs, lhs), vmap.get(rhs, rhs)
                if width == 8:
                    if hl >= 4 or hr >= 4:
                        buf.append(_rex(w=0, r=(hr >> 3), b=(hl >> 3)))
                    buf.extend((0x38, _modrm(3, hr & 7, hl & 7)))
                elif width == 16:
                    buf.append(0x66)
                    if hl >= 8 or hr >= 8:
                        buf.append(_rex(w=0, r=(hr >> 3), b=(hl >> 3)))
                    buf.extend((0x39, _modrm(3, hr & 7, hl & 7)))
                else:
                    w = 1 if width == 64 else 0
                    if w or hl >= 8 or hr >= 8:
                        buf.append(_rex(w=w, r=(hr >> 3), b=(hl >> 3)))
                    buf.extend((0x39, _modrm(3, hr & 7, hl & 7)))
                _finish_regs(buf, rplan)
            elif ops[1].tag == "imm":
                imm = int(ops[1].value)
                if width == 64 and lhs >= 16 and _fits_i32(imm):
                    _encode_alu_abs32_imm(buf, 7, layout.scratch_addr(lhs), imm)
                    continue
                vmap, rplan = _resolve_regs(buf, [lhs], [])
                hl = vmap.get(lhs, lhs)
                if width == 8:
                    if not (-128 <= imm <= 255):
                        raise MaterializeError(f"{fn.name}@{mop_idx}: CMP_R width=8 imm out of 8-bit range")
                    if hl >= 4:
                        buf.append(_rex(w=0, b=(hl >> 3)))
                    buf.extend((0x80, _modrm(3, 7, hl & 7), imm & 0xFF))
                elif width == 16:
                    if not (-32768 <= imm <= 65535):
                        raise MaterializeError(f"{fn.name}@{mop_idx}: CMP_R width=16 imm out of 16-bit range")
                    buf.append(0x66)
                    if hl >= 8:
                        buf.append(_rex(w=0, b=(hl >> 3)))
                    buf.extend((0x81, _modrm(3, 7, hl & 7)))
                    buf.extend(struct.pack("<H", imm & 0xFFFF))
                else:
                    w = 1 if width == 64 else 0
                    if _fits_i8(imm):
                        if w or hl >= 8:
                            buf.append(_rex(w=w, b=(hl >> 3)))
                        buf.extend((0x83, _modrm(3, 7, hl & 7)))
                        buf.extend(struct.pack("<b", imm))
                    elif _fits_i32(imm):
                        if w or hl >= 8:
                            buf.append(_rex(w=w, b=(hl >> 3)))
                        buf.extend((0x81, _modrm(3, 7, hl & 7)))
                        buf.extend(struct.pack("<i", imm))
                    else:
                        raise MaterializeError(f"{fn.name}@{mop_idx}: CMP_R imm out of 32-bit range")
                _finish_regs(buf, rplan)
            else:
                raise MaterializeError(f"{fn.name}@{mop_idx}: unsupported CMP_R rhs {ops[1]!r}")
            continue

        if k in (MicroopKind.FLOAD, MicroopKind.LOAD_CONST_REF):
            if len(ops) != 2 or ops[1].tag != "data":
                raise MaterializeError(f"{fn.name}@{mop_idx}: {k.name} expects register and data reference")
            offset = ops[1].value
            if (data_base is None or type(offset) is not int or offset < 0 or
                    offset > data_size - 8):
                raise MaterializeError(f"{fn.name}@{mop_idx}: {k.name} outside data segment")
            if (k is MicroopKind.FLOAD and ops[0].tag == "reg" and isinstance(ops[0].value, PhysReg)
                    and ops[0].value.cls is RegClass.XMM):
                dst_x = _check_xmm(ops[0])
                # RAX is live across FLOAD. Use the dedicated temporary slot
                # and restore it after the full-width address load.
                temp_addr = layout.scratch_base + 144
                _emit_mov_abs32_store(buf, temp_addr, 0)
                _emit_mov_r64_imm64(buf, 0, data_base + offset)
                buf.append(0xF2)
                if dst_x >= 8:
                    buf.append(_rex(w=0, r=(dst_x >> 3)))
                buf.extend((0x0F, 0x10))  # MOVSD xmm, m64
                _emit_mem_modrm(buf, dst_x, 0, 0)
                _emit_mov_abs32_load(buf, 0, temp_addr)
                continue
            dst = _check_gpr(ops[0])
            vmap, rplan = _resolve_regs(buf, [], [dst])
            hd = vmap.get(dst, dst)
            # Load the current data segment bits without changing flags.
            _emit_mov_r64_imm64(buf, hd, data_base + offset)
            buf.append(_rex(w=1, r=(hd >> 3), b=(hd >> 3)))
            buf.append(0x8B)
            _emit_mem_modrm(buf, hd, hd, 0)
            _finish_regs(buf, rplan)
            continue

        if k is MicroopKind.LEA_SYM:
            if (len(ops) != 2 or ops[0].tag != "reg" or not isinstance(ops[0].value, PhysReg)
                    or type(ops[0].value.idx) is not int or ops[1].tag != "sym"
                    or type(ops[1].value) is not str):
                raise MaterializeError(f"{fn.name}@{mop_idx}: unresolved or malformed LEA_SYM")
            dst = _check_gpr(ops[0])
            if dst == 4:
                raise MaterializeError(f"{fn.name}@{mop_idx}: LEA_SYM cannot use RSP")
            symbol = ops[1].value
            static_addr = (extern_addrs or {}).get(symbol)
            if static_addr is None and symbol not in fn_ids_to_name.values():
                raise MaterializeError(f"{fn.name}@{mop_idx}: unresolved LEA_SYM '{symbol}'")
            vmap, rplan = _resolve_regs(buf, [], [dst])
            hw = vmap.get(dst, dst)
            if static_addr is not None:
                _emit_mov_r64_imm64(buf, hw, static_addr)
            else:
                # RIP-relative function addresses use the same rel32 relocation
                # as direct calls, measured from the end of the instruction.
                buf.append(_rex(w=1, r=hw >> 3))
                buf.extend((0x8D, _modrm(0, hw & 7, 5)))
                call_fixups.append((len(buf), symbol))
                buf.extend(b"\x00" * 4)
            _finish_regs(buf, rplan)
            continue

        if k in (MicroopKind.LOAD_EXTERN, MicroopKind.STORE_EXTERN):
            if len(ops) != 2:
                raise MaterializeError(f"{fn.name}@{mop_idx}: {k.name} requires a symbol and GPR")
            load = k is MicroopKind.LOAD_EXTERN
            sym, reg_op = (ops[1], ops[0]) if load else (ops[0], ops[1])
            if (sym.tag != "sym" or type(sym.value) is not str or not extern_addrs
                    or sym.value not in extern_addrs):
                raise MaterializeError(f"{fn.name}@{mop_idx}: unresolved {k.name} symbol")
            if (reg_op.tag != "reg" or not isinstance(reg_op.value, PhysReg)
                    or type(reg_op.value.idx) is not int):
                raise MaterializeError(f"{fn.name}@{mop_idx}: invalid {k.name} register")
            reg = _check_gpr(reg_op)
            if reg == 4:
                raise MaterializeError(f"{fn.name}@{mop_idx}: {k.name} cannot use RSP")
            vmap, rplan = _resolve_regs(buf, [] if load else [reg], [reg] if load else [])
            hw = vmap.get(reg, reg)
            if load:
                _emit_mov_abs32_load(buf, hw, extern_addrs[sym.value])
            else:
                _emit_mov_abs32_store(buf, extern_addrs[sym.value], hw)
            _finish_regs(buf, rplan)
            continue

        if k is MicroopKind.FSTORE:
            if len(ops) != 2 or ops[0].tag != "mem":
                raise MaterializeError(f"{fn.name}@{mop_idx}: FSTORE expects memory and XMM operands")
            base, disp = ops[0].value
            base_idx = _check_mem_base(base, f"{fn.name}@{mop_idx} FSTORE")
            if not isinstance(disp, int) or not -(1 << 31) <= disp < (1 << 31):
                raise MaterializeError(f"{fn.name}@{mop_idx}: FSTORE displacement out of range")
            # Bytecode lowering keeps f64 bits in GPRs. Store those bits
            # directly, including when either operand is a virtual GPR.
            if (ops[1].tag == "reg" and isinstance(ops[1].value, PhysReg)
                    and ops[1].value.cls is RegClass.GPR):
                src = _check_gpr(ops[1])
                vmap, rplan = _resolve_regs(buf, [base_idx, src], [])
                hb, hs = vmap.get(base_idx, base_idx), vmap.get(src, src)
                buf.append(_rex(w=1, r=(hs >> 3), b=(hb >> 3)))
                buf.append(0x89)
                _emit_mem_modrm(buf, hs, hb, disp)
                _finish_regs(buf, rplan)
                continue
            src_x = _check_xmm(ops[1])
            vmap, rplan = _resolve_regs(buf, [base_idx], [])
            hb = vmap.get(base_idx, base_idx)
            # MOVSD m64, xmm preserves flags and writes exactly eight bytes.
            buf.append(0xF2)
            if src_x >= 8 or hb >= 8:
                buf.append(_rex(w=0, r=(src_x >> 3), b=(hb >> 3)))
            buf.extend((0x0F, 0x11))
            _emit_mem_modrm(buf, src_x, hb, disp)
            _finish_regs(buf, rplan)
            continue

        if k is MicroopKind.FNEG:
            if len(ops) != 1:
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: FNEG expects 1 operand, got {len(ops)}"
                )
            if (ops[0].tag == "reg" and isinstance(ops[0].value, PhysReg)
                    and ops[0].value.cls is RegClass.GPR):
                dst = _check_gpr(ops[0])
                if flags_live_after[mop_idx]:
                    _emit_save_flags_redzone_safe(buf)
                vmap, rplan = _resolve_regs(buf, [dst], [dst])
                hd = vmap.get(dst, dst)
                # BTC changes only the binary64 sign bit, including for NaNs.
                buf.extend((_rex(w=1, b=(hd >> 3)), 0x0F, 0xBA, _modrm(3, 7, hd & 7), 63))
                _finish_regs(buf, rplan)
                if flags_live_after[mop_idx]:
                    _emit_restore_flags_redzone_safe(buf)
                continue
            dst_x = _check_xmm(ops[0])
            # Flip only the binary64 sign bit, preserving NaN payloads and signed
            # zero. RAX is saved even when it is live in the surrounding MOM.
            if flags_live_after[mop_idx]:
                _emit_save_flags_redzone_safe(buf)
            temp_addr = layout.scratch_base + 144
            _emit_mov_abs32_store(buf, temp_addr, 0)
            _emit_sse2_rr(buf, 0x66, 0x7E, dst_x, 0, w=1)
            buf.extend((0x48, 0x0F, 0xBA, 0xF8, 0x3F))  # BTC RAX, 63
            _emit_sse2_rr(buf, 0x66, 0x6E, dst_x, 0, w=1)
            _emit_mov_abs32_load(buf, 0, temp_addr)
            if flags_live_after[mop_idx]:
                _emit_restore_flags_redzone_safe(buf)
            continue

        if k in (
            MicroopKind.FADD,
            MicroopKind.FSUB,
            MicroopKind.FMUL,
            MicroopKind.FDIV,
            MicroopKind.FSQRT,
            MicroopKind.FMAX,
            MicroopKind.FMIN,
            MicroopKind.FMOV,
            MicroopKind.FCMP,
        ):
            if len(ops) != 2:
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: {k.name} expects 2 operands, got {len(ops)}"
                )
            if (k in (MicroopKind.FADD, MicroopKind.FSUB, MicroopKind.FMUL, MicroopKind.FDIV,
                      MicroopKind.FMAX, MicroopKind.FMIN)
                    and ops[0].tag == "reg" and isinstance(ops[0].value, PhysReg)
                    and ops[0].value.cls is RegClass.GPR):
                dst_g = _check_gpr(ops[0])
                src_g = _check_gpr(ops[1])
                vmap, rplan = _resolve_regs(buf, [dst_g, src_g], [dst_g])
                hd, hs = vmap.get(dst_g, dst_g), vmap.get(src_g, src_g)
                # Preserve all 128 bits of both temporary XMM registers.
                _emit_float_temp_xmms(buf, layout, restore=False)
                _emit_sse2_rr(buf, 0x66, 0x6E, 0, hd, w=1)  # MOVQ xmm0, dst
                _emit_sse2_rr(buf, 0x66, 0x6E, 1, hs, w=1)  # MOVQ xmm1, src
                op2 = {MicroopKind.FADD: 0x58, MicroopKind.FSUB: 0x5C,
                       MicroopKind.FMUL: 0x59, MicroopKind.FDIV: 0x5E,
                       MicroopKind.FMAX: 0x5F, MicroopKind.FMIN: 0x5D}[k]
                _emit_sse2_rr(buf, 0xF2, op2, 0, 1)
                _emit_sse2_rr(buf, 0x66, 0x7E, 0, hd, w=1)  # MOVQ dst, xmm0
                _emit_float_temp_xmms(buf, layout, restore=True)
                _finish_regs(buf, rplan)
                continue
            if (k is MicroopKind.FCMP and ops[0].tag == "reg" and isinstance(ops[0].value, PhysReg)
                    and ops[0].value.cls is RegClass.GPR):
                lhs = _check_gpr(ops[0])
                rhs = _check_gpr(ops[1])
                vmap, rplan = _resolve_regs(buf, [lhs, rhs], [])
                hl, hr = vmap.get(lhs, lhs), vmap.get(rhs, rhs)
                _emit_float_temp_xmms(buf, layout, restore=False)
                _emit_sse2_rr(buf, 0x66, 0x6E, 0, hl, w=1)
                _emit_sse2_rr(buf, 0x66, 0x6E, 1, hr, w=1)
                _emit_sse2_rr(buf, 0x66, 0x2E, 0, 1)  # UCOMISD sets ZF/CF/PF
                _emit_float_temp_xmms(buf, layout, restore=True)
                _finish_regs(buf, rplan)
                continue
            if (k is MicroopKind.FSQRT and ops[0].tag == "reg" and isinstance(ops[0].value, PhysReg)
                    and ops[0].value.cls is RegClass.GPR):
                dst = _check_gpr(ops[0])
                src = _check_gpr(ops[1])
                vmap, rplan = _resolve_regs(buf, [src], [dst])
                hd, hs = vmap.get(dst, dst), vmap.get(src, src)
                _emit_float_temp_xmms(buf, layout, restore=False)
                _emit_sse2_rr(buf, 0x66, 0x6E, 0, hs, w=1)
                _emit_sse2_rr(buf, 0xF2, 0x51, 0, 0)  # SQRTSD xmm0, xmm0
                _emit_sse2_rr(buf, 0x66, 0x7E, 0, hd, w=1)
                _emit_float_temp_xmms(buf, layout, restore=True)
                _finish_regs(buf, rplan)
                continue
            dst_x = _check_xmm(ops[0])
            src_x = _check_xmm(ops[1])
            if k is MicroopKind.FCMP:
                # UCOMISD xmm1, xmm2: 66 [REX.RB] 0F 2E /r
                _emit_sse2_rr(buf, 0x66, 0x2E, dst_x, src_x)
            else:
                op2 = {
                    MicroopKind.FADD: 0x58,   # ADDSD
                    MicroopKind.FSUB: 0x5C,   # SUBSD
                    MicroopKind.FMUL: 0x59,   # MULSD
                    MicroopKind.FDIV: 0x5E,   # DIVSD
                    MicroopKind.FSQRT: 0x51,  # SQRTSD
                    MicroopKind.FMAX: 0x5F,   # MAXSD
                    MicroopKind.FMIN: 0x5D,   # MINSD
                    MicroopKind.FMOV: 0x10,   # MOVSD xmm1, xmm2
                }[k]
                _emit_sse2_rr(buf, 0xF2, op2, dst_x, src_x)
            continue

        if k is MicroopKind.FCVT_I2F:
            if len(ops) != 2:
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: FCVT_I2F expects 2 operands, got {len(ops)}"
                )
            if (ops[0].tag == "reg" and isinstance(ops[0].value, PhysReg)
                    and ops[0].value.cls is RegClass.GPR):
                dst_g, src_g = _check_gpr(ops[0]), _check_gpr(ops[1])
                vmap, rplan = _resolve_regs(buf, [src_g], [dst_g])
                hd, hs = vmap.get(dst_g, dst_g), vmap.get(src_g, src_g)
                _emit_float_temp_xmms(buf, layout, restore=False)
                _emit_sse2_rr(buf, 0xF2, 0x2A, 0, hs, w=1)  # CVTSI2SD
                _emit_sse2_rr(buf, 0x66, 0x7E, 0, hd, w=1)
                _emit_float_temp_xmms(buf, layout, restore=True)
                _finish_regs(buf, rplan)
                continue
            dst_x = _check_xmm(ops[0])
            src_g = _check_gpr(ops[1])
            vmap, rplan = _resolve_regs(buf, [src_g], [])
            hs = vmap.get(src_g, src_g)
            # CVTSI2SD xmm1, r64: F2 REX.W(+RB) 0F 2A /r
            _emit_sse2_rr(buf, 0xF2, 0x2A, dst_x, hs, w=1)
            _finish_regs(buf, rplan)
            continue

        if k is MicroopKind.FCVT_F2I:
            if len(ops) != 2:
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: FCVT_F2I expects 2 operands, got {len(ops)}"
                )
            dst_g = _check_gpr(ops[0])
            if (ops[1].tag == "reg" and isinstance(ops[1].value, PhysReg)
                    and ops[1].value.cls is RegClass.GPR):
                src_g = _check_gpr(ops[1])
                vmap, rplan = _resolve_regs(buf, [src_g], [dst_g])
                hd, hs = vmap.get(dst_g, dst_g), vmap.get(src_g, src_g)
                _emit_float_temp_xmms(buf, layout, restore=False)
                _emit_sse2_rr(buf, 0x66, 0x6E, 0, hs, w=1)
                _emit_sse2_rr(buf, 0xF2, 0x2C, hd, 0, w=1)  # CVTTSD2SI
                _emit_float_temp_xmms(buf, layout, restore=True)
                _finish_regs(buf, rplan)
                continue
            src_x = _check_xmm(ops[1])
            vmap, rplan = _resolve_regs(buf, [], [dst_g])
            hd = vmap.get(dst_g, dst_g)
            # CVTTSD2SI r64, xmm2: F2 REX.W(+RB) 0F 2C /r
            _emit_sse2_rr(buf, 0xF2, 0x2C, hd, src_x, w=1)
            _finish_regs(buf, rplan)
            continue

        if k is MicroopKind.MOVQ_TO_XMM:
            if len(ops) != 2:
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: MOVQ_TO_XMM expects 2 operands, got {len(ops)}"
                )
            dst_x = _check_xmm(ops[0])
            src_g = _check_gpr(ops[1])
            vmap, rplan = _resolve_regs(buf, [src_g], [])
            hs = vmap.get(src_g, src_g)
            # MOVQ xmm1, r64: 66 REX.W(+RB) 0F 6E /r (ModRM.reg=xmm, ModRM.rm=gpr)
            _emit_sse2_rr(buf, 0x66, 0x6E, dst_x, hs, w=1)
            _finish_regs(buf, rplan)
            continue

        if k is MicroopKind.MOVQ_FROM_XMM:
            if len(ops) != 2:
                raise MaterializeError(
                    f"{fn.name}@{mop_idx}: MOVQ_FROM_XMM expects 2 operands, got {len(ops)}"
                )
            dst_g = _check_gpr(ops[0])
            src_x = _check_xmm(ops[1])
            vmap, rplan = _resolve_regs(buf, [], [dst_g])
            hd = vmap.get(dst_g, dst_g)
            # MOVQ r64, xmm1: 66 REX.W(+RB) 0F 7E /r (ModRM.reg=xmm, ModRM.rm=gpr)
            _emit_sse2_rr(buf, 0x66, 0x7E, src_x, hd, w=1)
            _finish_regs(buf, rplan)
            continue

        if k is MicroopKind.TEST_R:
            lhs = _check_gpr(ops[0])
            width = int(ops[2].value) if len(ops) >= 3 and ops[2].tag == "imm" else 64
            if width not in (8, 16, 32, 64):
                raise MaterializeError(f"{fn.name}@{mop_idx}: unsupported TEST_R width {width}")
            if ops[1].tag == "reg":
                rhs = _check_gpr(ops[1])
                if width == 64 and lhs >= 16 and lhs == rhs:
                    # TEST x, x has the same result flags as TEST x, -1.
                    buf.extend((0x48, 0xF7, 0x04, 0x25))
                    buf.extend(struct.pack("<I", layout.scratch_addr(lhs)))
                    buf.extend(struct.pack("<i", -1))
                    continue
                if width == 64 and (lhs >= 16) != (rhs >= 16):
                    virtual, physical = (lhs, rhs) if lhs >= 16 else (rhs, lhs)
                    _encode_alu_abs32_reg(buf, 0x85, physical, layout.scratch_addr(virtual))
                    continue
                if width == 64 and lhs >= 16 and rhs >= 16 and lhs != rhs:
                    _encode_alu_virtual_pair(buf, 0x85, lhs, rhs, layout)
                    continue
                vmap, rplan = _resolve_regs(buf, [lhs, rhs], [])
                hl, hr = vmap.get(lhs, lhs), vmap.get(rhs, rhs)
                if width == 8:
                    if hl >= 4 or hr >= 4:
                        buf.append(_rex(w=0, r=(hr >> 3), b=(hl >> 3)))
                    buf.extend((0x84, _modrm(3, hr & 7, hl & 7)))
                elif width == 16:
                    buf.append(0x66)
                    if hl >= 8 or hr >= 8:
                        buf.append(_rex(w=0, r=(hr >> 3), b=(hl >> 3)))
                    buf.extend((0x85, _modrm(3, hr & 7, hl & 7)))
                else:
                    w = 1 if width == 64 else 0
                    if w or hl >= 8 or hr >= 8:
                        buf.append(_rex(w=w, r=(hr >> 3), b=(hl >> 3)))
                    buf.extend((0x85, _modrm(3, hr & 7, hl & 7)))
                _finish_regs(buf, rplan)
            elif ops[1].tag == "imm":
                imm = int(ops[1].value)
                if width == 64 and lhs >= 16 and _fits_i32(imm):
                    buf.extend((0x48, 0xF7, 0x04, 0x25))
                    buf.extend(struct.pack("<I", layout.scratch_addr(lhs)))
                    buf.extend(struct.pack("<i", imm))
                    continue
                if width == 8:
                    if not (-128 <= imm <= 255):
                        raise MaterializeError(f"{fn.name}@{mop_idx}: TEST_R width=8 imm out of 8-bit range")
                    vmap, rplan = _resolve_regs(buf, [lhs], [])
                    hl = vmap.get(lhs, lhs)
                    if hl >= 4:
                        buf.append(_rex(w=0, b=(hl >> 3)))
                    buf.extend((0xF6, _modrm(3, 0, hl & 7), imm & 0xFF))
                elif width == 16:
                    if not (-32768 <= imm <= 65535):
                        raise MaterializeError(f"{fn.name}@{mop_idx}: TEST_R width=16 imm out of 16-bit range")
                    vmap, rplan = _resolve_regs(buf, [lhs], [])
                    hl = vmap.get(lhs, lhs)
                    buf.append(0x66)
                    if hl >= 8:
                        buf.append(_rex(w=0, b=(hl >> 3)))
                    buf.extend((0xF7, _modrm(3, 0, hl & 7)))
                    buf.extend(struct.pack("<H", imm & 0xFFFF))
                else:
                    if not _fits_i32(imm):
                        raise MaterializeError(f"{fn.name}@{mop_idx}: TEST_R imm out of 32-bit range")
                    w = 1 if width == 64 else 0
                    vmap, rplan = _resolve_regs(buf, [lhs], [])
                    hl = vmap.get(lhs, lhs)
                    if w or hl >= 8:
                        buf.append(_rex(w=w, b=(hl >> 3)))
                    buf.extend((0xF7, _modrm(3, 0, hl & 7)))
                    buf.extend(struct.pack("<i", imm))
                _finish_regs(buf, rplan)
            else:
                raise MaterializeError(f"{fn.name}@{mop_idx}: unsupported TEST_R rhs {ops[1]!r}")
            continue

        if k is MicroopKind.MANTLEOS_FAT_READ and layout.source_abi == "mantleos-fat-v1":
            if ops:
                raise MaterializeError(f"{fn.name}@{mop_idx}: MANTLEOS_FAT_READ takes no operands")
            # Admit only the explicitly requested native FAT read ABI. Preserve
            # all input registers and flags while checking the full RAX value.
            _emit_save_flags_with_layout(buf, layout)
            buf.extend((0x48, 0x83, 0xF8, 0x1E, 0x74, 0x02, 0x0F, 0x0B))
            _emit_restore_flags_with_layout(buf, layout)
            buf.extend((0xCD, 0x80))
            continue

        if k is MicroopKind.SYSCALL and layout.process_start:
            if ops:
                raise MaterializeError(f"{fn.name}@{mop_idx}: SYSCALL takes no operands")
            _emit_linux_process_syscall(buf, layout)
            continue

        if k is MicroopKind.BR:
            if ops[0].tag != "label":
                raise MaterializeError(f"{fn.name}@{mop_idx}: BR requires label operand")
            target_idx = int(ops[0].value)
            if omit_fallthrough_jumps and target_idx == mop_idx + 1:
                continue
            buf.append(0xE9)
            branch_fixups.append((len(buf), target_idx))
            buf.extend(b"\x00\x00\x00\x00")
            continue

        if k is MicroopKind.BR_IF:
            if ops[0].tag != "label" or ops[1].tag != "cond":
                raise MaterializeError(f"{fn.name}@{mop_idx}: BR_IF requires (label, cond)")
            target_idx = int(ops[0].value)
            cc = int(ops[1].value)
            op2 = _JCC_OP2.get(cc)
            if op2 is None:
                raise MaterializeError(f"{fn.name}@{mop_idx}: unsupported BR_IF cc {cc}")
            buf.extend((0x0F, op2))
            branch_fixups.append((len(buf), target_idx))
            buf.extend(b"\x00\x00\x00\x00")
            continue

        if k is MicroopKind.CALL_INDIRECT:
            if (len(ops) != 1 or ops[0].tag != "reg" or not isinstance(ops[0].value, PhysReg)
                    or type(ops[0].value.idx) is not int):
                raise MaterializeError(f"{fn.name}@{mop_idx}: CALL_INDIRECT requires a GPR")
            src = _check_gpr(ops[0])
            if src == 4:
                raise MaterializeError(f"{fn.name}@{mop_idx}: CALL_INDIRECT cannot use RSP")
            targets = tuple(fn_ids_to_name.values()) if indirect_targets is None else indirect_targets
            target_set = set(targets)
            if (len(targets) > 128 or len(set(targets)) != len(targets)
                    or tuple(name for name in fn_ids_to_name.values() if name in target_set) != targets or sum(
                    m.kind is MicroopKind.CALL_INDIRECT for m in fn.microops) > 64):
                raise MaterializeError(f"{fn.name}@{mop_idx}: indirect dispatch exceeds bounded function/site limit")
            if not targets:
                buf.extend((0x0F, 0x0B))  # No address-taken functions can be called.
                continue
            # Validate the opaque target against this module's function entries.
            # Restore registers and incoming flags before the selected call,
            # so the callee observes the same state as CALL_DIRECT.
            _emit_save_flags_redzone_safe(buf)
            _emit_mov_abs32_store(buf, layout.save_vreg0_addr, 10)
            _emit_mov_abs32_store(buf, layout.save_vreg1_addr, 11)
            if src >= 16:
                _emit_mov_abs32_load(buf, 10, layout.scratch_addr(src))
            else:
                _emit_mov_r64_r64(buf, 10, src)
            done_fixups: List[int] = []

            def emit_dispatch(lo: int, hi: int) -> None:
                # Function entries are laid out in declaration order. Search
                # their addresses with unsigned comparisons and direct calls.
                if lo == hi:
                    buf.extend((0x0F, 0x0B))  # unknown target
                    return
                mid = (lo + hi) // 2
                target = targets[mid]
                buf.extend((0x4C, 0x8D, 0x1D))  # lea r11,[rip+target]
                call_fixups.append((len(buf), target))
                buf.extend(b"\x00" * 4)
                buf.extend((0x4D, 0x39, 0xDA, 0x0F, 0x85))  # cmp r10,r11; jne next
                next_fix = len(buf)
                buf.extend(b"\x00" * 4)
                _emit_mov_abs32_load(buf, 10, layout.save_vreg0_addr)
                _emit_mov_abs32_load(buf, 11, layout.save_vreg1_addr)
                _emit_restore_flags_redzone_safe(buf)
                buf.append(0xE8)
                call_fixups.append((len(buf), target))
                buf.extend(b"\x00" * 4)
                buf.append(0xE9)
                done_fixups.append(len(buf))
                buf.extend(b"\x00" * 4)
                struct.pack_into("<i", buf, next_fix, len(buf) - (next_fix + 4))
                if lo < mid and mid + 1 < hi:
                    buf.extend((0x0F, 0x82))  # jb lower half
                    left_fix = len(buf)
                    buf.extend(b"\x00" * 4)
                    emit_dispatch(mid + 1, hi)
                    struct.pack_into("<i", buf, left_fix, len(buf) - (left_fix + 4))
                    emit_dispatch(lo, mid)
                elif lo < mid:
                    emit_dispatch(lo, mid)
                elif mid + 1 < hi:
                    emit_dispatch(mid + 1, hi)
                else:
                    buf.extend((0x0F, 0x0B))  # unknown target

            emit_dispatch(0, len(targets))
            for pos in done_fixups:
                struct.pack_into("<i", buf, pos, len(buf) - (pos + 4))
            continue

        if k is MicroopKind.CALL_DIRECT:
            target = ops[0]
            if target.tag == "fn":
                if isinstance(target.value, int):
                    callee = fn_ids_to_name.get(target.value)
                    if callee is None:
                        raise MaterializeError(f"{fn.name}@{mop_idx}: unknown CALL_DIRECT fn id {target.value}")
                else:
                    callee = str(target.value)
            else:
                raise MaterializeError(f"{fn.name}@{mop_idx}: CALL_DIRECT requires fn operand, got {target!r}")
            buf.append(0xE8)
            call_fixups.append((len(buf), callee))
            buf.extend(b"\x00\x00\x00\x00")
            continue

        raise MaterializeError(f"{fn.name}@{mop_idx}: unsupported MicroopKind {k.name}")

    # Local branches may shrink before call relocations are applied by the caller.
    mop_offsets.append(len(buf))  # sentinel for jump to end
    return _relax_local_branches(fn.name, buf, mop_offsets, branch_fixups, call_fixups)


def _emit_linux_process_syscall(buf: bytearray, layout: _MaterializeLayout) -> None:
    """Translate bounded Linux write/writev/exit/exit_group to MantleOS ABI v1.

    Unsupported numbers, descriptors, lengths and pointers trap. The kernel
    implements write on its user window and exit via int 0x80. The process
    profile has no threads, so exit_group terminates the same single task.
    """
    failures: List[int] = []
    def reject_if(opcode: int) -> None:
        buf.extend((0x0F, opcode))
        failures.append(len(buf))
        buf.extend(b"\x00\x00\x00\x00")
    # Save incoming flags before checks. SYSCALL exposes them in R11.
    _emit_save_flags_with_layout(buf, layout)
    # Linux x86-64 exit_group (231) terminates the single supported task.
    buf.extend((0x48, 0x3D))  # cmp rax,231
    buf.extend(struct.pack("<I", 231))
    buf.extend((0x0F, 0x84))
    group_exit_fix = len(buf)
    buf.extend(b"\x00" * 4)
    # Linux fsync/fdatasync (74/75) cannot sync stream descriptors.
    buf.extend((0x48, 0x83, 0xF8, 0x4A, 0x0F, 0x84))
    fsync_fix = len(buf)
    buf.extend(b"\x00" * 4)
    buf.extend((0x48, 0x83, 0xF8, 0x4B, 0x0F, 0x84))
    fdatasync_fix = len(buf)
    buf.extend(b"\x00" * 4)
    # Linux pread64/pwrite64 (17/18) cannot seek these streams.
    buf.extend((0x48, 0x83, 0xF8, 0x11, 0x0F, 0x84))
    pread_fix = len(buf)
    buf.extend(b"\x00" * 4)
    buf.extend((0x48, 0x83, 0xF8, 0x12, 0x0F, 0x84))
    pwrite_fix = len(buf)
    buf.extend(b"\x00" * 4)
    # Linux lseek (8) reports nonseekable profile descriptors.
    buf.extend((0x48, 0x83, 0xF8, 0x08, 0x0F, 0x84))
    lseek_fix = len(buf)
    buf.extend(b"\x00" * 4)
    # Linux fcntl (72) supports descriptor flag queries only.
    buf.extend((0x48, 0x83, 0xF8, 0x48, 0x0F, 0x84))
    fcntl_fix = len(buf)
    buf.extend(b"\x00" * 4)
    # Linux readv (19) supplies bounded EOF on stdin.
    buf.extend((0x48, 0x83, 0xF8, 0x13, 0x0F, 0x84))
    readv_fix = len(buf)
    buf.extend(b"\x00" * 4)
    # Linux x86-64 writev (20), limited to four vectors and 4096 total bytes.
    buf.extend((0x48, 0x83, 0xF8, 0x14, 0x0F, 0x84))
    writev_fix = len(buf)
    buf.extend(b"\x00" * 4)
    # Linux read (0) supplies bounded EOF on stdin.
    buf.extend((0x48, 0x85, 0xC0, 0x0F, 0x84))  # test rax,rax; je read_empty
    read_fix = len(buf)
    buf.extend(b"\x00" * 4)
    # cmp rax,1; je write; cmp rax,60; je exit; otherwise trap
    buf.extend((0x48, 0x83, 0xF8, 0x01, 0x0F, 0x84))
    write_fix = len(buf)
    buf.extend(b"\x00" * 4)
    buf.extend((0x48, 0x83, 0xF8, 0x3C, 0x0F, 0x84))
    exit_fix = len(buf)
    buf.extend(b"\x00" * 4)
    buf.extend((0x0F, 0x0B))  # ud2
    write_at = len(buf)
    # stdout and stderr share the MantleOS console.
    buf.extend((0x48, 0x83, 0xFF, 0x01, 0x74, 0x0A))  # cmp rdi,1; je accepted
    buf.extend((0x48, 0x83, 0xFF, 0x02))  # cmp rdi,2
    reject_if(0x85)  # jne
    buf.extend((0x48, 0x81, 0xFA))
    buf.extend(struct.pack("<I", 512))  # cmp rdx,512
    buf.extend((0x0F, 0x87))  # ja chunked_write
    chunk_fix = len(buf)
    buf.extend(b"\x00" * 4)
    # A zero-byte write succeeds without touching the supplied buffer.
    buf.extend((0x48, 0x85, 0xD2, 0x75, 0x07))  # test rdx,rdx; jnz nonempty
    buf.extend((0x31, 0xC0, 0xE9))  # xor eax,eax; jmp write resume
    empty_write_fix = len(buf)
    buf.extend(b"\x00" * 4)
    buf.extend((0x48, 0x81, 0xFE))
    buf.extend(struct.pack("<I", MANTLEOS_CODE_VADDR))  # cmp rsi,lower
    reject_if(0x82)  # jb
    # upper - count, without modifying argument registers
    buf.extend((0x49, 0xBB))
    buf.extend(struct.pack("<Q", MANTLEOS_STACK_TOP))
    buf.extend((0x49, 0x29, 0xD3, 0x4C, 0x39, 0xDE))  # sub r11,rdx; cmp rsi,r11
    reject_if(0x87)  # ja
    _emit_mov_abs32_store(buf, layout.scratch_base + 192, 7)  # save original fd
    buf.extend((0xBF, 0x01, 0x00, 0x00, 0x00))  # kernel console fd 1
    buf.extend((0xB8, 0x01, 0x00, 0x00, 0x00, 0xCD, 0x80))
    _emit_mov_abs32_load(buf, 7, layout.scratch_base + 192)
    write_resume_at = len(buf)
    _emit_restore_flags_with_layout(buf, layout)
    _emit_mov_abs32_load(buf, 11, layout.flags_slot_addr)  # R11 = incoming flags
    buf.extend((0x48, 0x8D, 0x0D))  # lea rcx,[rip+resume]
    resume_fix = len(buf)
    buf.extend(b"\x00" * 4)
    buf.extend((0xE9,))
    done_fix = len(buf)
    buf.extend(b"\x00" * 4)
    exit_at = len(buf)
    buf.extend((0x31, 0xC0, 0xCD, 0x80, 0x0F, 0x0B))
    trap_at = len(buf)
    buf.extend((0x0F, 0x0B))
    writev_at = len(buf)
    # Private slots 192..255 are disjoint from flags, virtual registers and
    # local slots (which start at 256). Preserve all writev temporaries.
    saved = (7, 6, 2, 8, 9, 10, 12, 13)
    for i, reg in enumerate(saved):
        _emit_mov_abs32_store(buf, layout.scratch_base + 192 + 8 * i, reg)
    buf.extend(WRITEV_BODY)
    for i, reg in enumerate(saved):
        _emit_mov_abs32_load(buf, reg, layout.scratch_base + 192 + 8 * i)
    buf.append(0xE9)
    writev_resume_fix = len(buf)
    buf.extend(b"\x00" * 4)
    read_eof_at = len(buf)
    buf.extend((0x48, 0x85, 0xFF))  # test rdi,rdi: stdin only
    reject_if(0x85)
    # The process profile supplies EOF on stdin. Bound requests and leave
    # the destination untouched, including for nonzero lengths.
    buf.extend((0x48, 0x81, 0xFA))  # cmp rdx,4096
    buf.extend(struct.pack("<I", 4096))
    reject_if(0x87)
    buf.extend((0x31, 0xC0, 0xE9))  # xor eax,eax; jmp shared resume
    read_resume_fix = len(buf)
    buf.extend(b"\x00" * 4)
    readv_at = len(buf)
    buf.extend((0x48, 0x85, 0xFF))  # test rdi,rdi: stdin only
    reject_if(0x85)
    buf.extend((0x48, 0x83, 0xFA, 0x04))  # cmp rdx,4
    reject_if(0x87)
    buf.extend((0x48, 0x85, 0xD2, 0x0F, 0x84))  # empty list ignores table
    readv_empty_fix = len(buf)
    buf.extend(b"\x00" * 4)
    buf.extend((0x48, 0x81, 0xFE))  # cmp rsi,user lower
    buf.extend(struct.pack("<I", MANTLEOS_CODE_VADDR))
    reject_if(0x82)
    buf.extend((0x49, 0xBB))  # r11 = user upper - count * 16
    buf.extend(struct.pack("<Q", MANTLEOS_STACK_TOP))
    buf.extend((0x48, 0x89, 0xD0, 0x48, 0xC1, 0xE0, 0x04,
                0x49, 0x29, 0xC3, 0x4C, 0x39, 0xDE))
    reject_if(0x87)
    buf.extend((0x49, 0x89, 0xF3, 0x48, 0x89, 0xD0))  # cursor, count
    buf.extend((0x31, 0xFF))  # xor edi,edi: bounded total, original fd is zero
    readv_loop = len(buf)
    buf.extend((0x49, 0x81, 0x7B, 0x08))  # cmp qword [r11+8],4096
    buf.extend(struct.pack("<I", 4096))
    reject_if(0x87)
    buf.extend((0x49, 0x03, 0x7B, 0x08))  # add rdi,[r11+8]
    buf.extend((0x48, 0x81, 0xFF))  # cmp rdi,4096
    buf.extend(struct.pack("<I", 4096))
    reject_if(0x87)
    buf.extend((0x49, 0x83, 0xC3, 0x10, 0x48, 0xFF, 0xC8, 0x0F, 0x85))
    readv_loop_fix = len(buf)
    buf.extend(b"\x00" * 4)
    struct.pack_into("<i", buf, readv_loop_fix, readv_loop - (readv_loop_fix + 4))
    buf.extend((0x31, 0xFF))  # restore fd 0
    readv_done_at = len(buf)
    buf.extend((0x31, 0xC0, 0xE9))  # xor eax,eax; shared resume
    readv_resume_fix = len(buf)
    buf.extend(b"\x00" * 4)
    sync_at = len(buf)
    buf.extend((0x48, 0x83, 0xFF, 0x02, 0x0F, 0x86))  # fd <= 2
    sync_fd_fix = len(buf)
    buf.extend(b"\x00" * 4)
    buf.extend((0x48, 0xC7, 0xC0))
    buf.extend(struct.pack("<i", -9))  # -EBADF
    buf.append(0xE9)
    sync_bad_resume_fix = len(buf)
    buf.extend(b"\x00" * 4)
    sync_stream_at = len(buf)
    buf.extend((0x48, 0xC7, 0xC0))
    buf.extend(struct.pack("<i", -22))  # -EINVAL: streams cannot be synced
    buf.append(0xE9)
    sync_resume_fix = len(buf)
    buf.extend(b"\x00" * 4)
    positional_at = len(buf)
    # Linux checks the signed offset before looking up the descriptor.
    buf.extend((0x4D, 0x85, 0xD2, 0x0F, 0x88))  # test r10,r10; js EINVAL
    positional_negative_fix = len(buf)
    buf.extend(b"\x00" * 4)
    buf.extend((0x48, 0x83, 0xFF, 0x02, 0x0F, 0x86))  # fd <= 2
    positional_pipe_fix = len(buf)
    buf.extend(b"\x00" * 4)
    buf.extend((0x48, 0xC7, 0xC0))
    buf.extend(struct.pack("<i", -9))  # -EBADF
    buf.append(0xE9)
    positional_badfd_resume_fix = len(buf)
    buf.extend(b"\x00" * 4)
    positional_negative_at = len(buf)
    buf.extend((0x48, 0xC7, 0xC0))
    buf.extend(struct.pack("<i", -22))  # -EINVAL
    buf.append(0xE9)
    positional_negative_resume_fix = len(buf)
    buf.extend(b"\x00" * 4)
    positional_pipe_at = len(buf)
    buf.extend((0x48, 0xC7, 0xC0))
    buf.extend(struct.pack("<i", -29))  # -ESPIPE
    buf.append(0xE9)
    positional_resume_fix = len(buf)
    buf.extend(b"\x00" * 4)
    lseek_at = len(buf)
    buf.extend((0x48, 0x83, 0xFF, 0x02, 0x0F, 0x86))  # valid fd <= 2
    lseek_fd_fix = len(buf)
    buf.extend(b"\x00" * 4)
    buf.extend((0x48, 0xC7, 0xC0))  # -EBADF
    buf.extend(struct.pack("<i", -9))
    buf.append(0xE9)
    lseek_badfd_resume_fix = len(buf)
    buf.extend(b"\x00" * 4)
    lseek_valid_fd = len(buf)
    buf.extend((0x48, 0x83, 0xFA, 0x04, 0x0F, 0x86))  # whence 0..4
    lseek_whence_fix = len(buf)
    buf.extend(b"\x00" * 4)
    buf.extend((0x48, 0xC7, 0xC0))  # -EINVAL
    buf.extend(struct.pack("<i", -22))
    buf.append(0xE9)
    lseek_badwhence_resume_fix = len(buf)
    buf.extend(b"\x00" * 4)
    lseek_pipe = len(buf)
    buf.extend((0x48, 0xC7, 0xC0))  # -ESPIPE
    buf.extend(struct.pack("<i", -29))
    buf.append(0xE9)
    lseek_resume_fix = len(buf)
    buf.extend(b"\x00" * 4)
    fcntl_at = len(buf)
    buf.extend((0x48, 0x83, 0xFF, 0x02))  # cmp rdi,2: supported descriptors
    reject_if(0x87)
    buf.extend((0x48, 0x83, 0xFE, 0x01, 0x0F, 0x84))  # F_GETFD
    getfd_fix = len(buf)
    buf.extend(b"\x00" * 4)
    buf.extend((0x48, 0x83, 0xFE, 0x03))  # F_GETFL
    reject_if(0x85)
    buf.extend((0x48, 0x85, 0xFF, 0x0F, 0x84))  # stdin is read-only
    readonly_fix = len(buf)
    buf.extend(b"\x00" * 4)
    buf.extend((0xB8, 0x01, 0x00, 0x00, 0x00, 0xE9))  # O_WRONLY
    writable_resume_fix = len(buf)
    buf.extend(b"\x00" * 4)
    getfd_at = len(buf)
    buf.extend((0x31, 0xC0, 0xE9))  # no FD_CLOEXEC or O_RDONLY
    getfd_resume_fix = len(buf)
    buf.extend(b"\x00" * 4)
    chunk_at = len(buf)
    # Validate the entire range before emitting any 512-byte ABI writes.
    buf.extend((0x48, 0x81, 0xFA))  # cmp rdx,4096
    buf.extend(struct.pack("<I", 4096))
    reject_if(0x87)
    buf.extend((0x48, 0x81, 0xFE))  # cmp rsi,lower
    buf.extend(struct.pack("<I", MANTLEOS_CODE_VADDR))
    reject_if(0x82)
    buf.extend((0x49, 0xBB))
    buf.extend(struct.pack("<Q", MANTLEOS_STACK_TOP))
    buf.extend((0x49, 0x29, 0xD3, 0x4C, 0x39, 0xDE))
    reject_if(0x87)
    for i, reg in enumerate(saved):
        _emit_mov_abs32_store(buf, layout.scratch_base + 192 + 8 * i, reg)
    buf.extend((0x49, 0x89, 0xF0, 0x49, 0x89, 0xD1, 0x49, 0x89, 0xD2))
    # r8 = cursor, r9 = remaining, r10 = total
    chunk_loop = len(buf)
    buf.extend((0x4C, 0x89, 0xCA, 0x48, 0x81, 0xFA))  # mov rdx,r9; cmp rdx,512
    buf.extend(struct.pack("<I", 512))
    buf.extend((0x76, 0x05, 0xBA, 0x00, 0x02, 0x00, 0x00))  # jbe size_ready; mov edx,512
    buf.extend((0x4C, 0x89, 0xC6, 0xBF, 0x01, 0x00, 0x00, 0x00,
                0xB8, 0x01, 0x00, 0x00, 0x00, 0xCD, 0x80))
    buf.extend((0x48, 0x39, 0xD0))  # cmp rax,rdx
    reject_if(0x85)
    buf.extend((0x49, 0x01, 0xD0, 0x49, 0x29, 0xD1))  # cursor += size; remaining -= size
    buf.extend((0x0F, 0x85))
    loop_fix = len(buf)
    buf.extend(b"\x00" * 4)
    struct.pack_into("<i", buf, loop_fix, chunk_loop - (loop_fix + 4))
    buf.extend((0x4C, 0x89, 0xD0))  # mov rax,r10
    for i, reg in enumerate(saved):
        _emit_mov_abs32_load(buf, reg, layout.scratch_base + 192 + 8 * i)
    buf.append(0xE9)
    chunk_resume_fix = len(buf)
    buf.extend(b"\x00" * 4)
    done_at = len(buf)
    for pos, target in [(fsync_fix, sync_at), (fdatasync_fix, sync_at),
                        (sync_fd_fix, sync_stream_at), (sync_bad_resume_fix, write_resume_at),
                        (sync_resume_fix, write_resume_at), (pread_fix, positional_at), (pwrite_fix, positional_at),
                        (positional_negative_fix, positional_negative_at),
                        (positional_pipe_fix, positional_pipe_at),
                        (positional_badfd_resume_fix, write_resume_at),
                        (positional_negative_resume_fix, write_resume_at),
                        (positional_resume_fix, write_resume_at), (lseek_fix, lseek_at), (lseek_fd_fix, lseek_valid_fd),
                        (lseek_whence_fix, lseek_pipe),
                        (lseek_badfd_resume_fix, write_resume_at),
                        (lseek_badwhence_resume_fix, write_resume_at),
                        (lseek_resume_fix, write_resume_at), (fcntl_fix, fcntl_at), (getfd_fix, getfd_at),
                        (readonly_fix, getfd_at), (writable_resume_fix, write_resume_at),
                        (getfd_resume_fix, write_resume_at),
                        (readv_fix, readv_at), (readv_empty_fix, readv_done_at),
                        (readv_resume_fix, write_resume_at),
                        (chunk_fix, chunk_at), (chunk_resume_fix, write_resume_at),
                        (read_fix, read_eof_at), (read_resume_fix, write_resume_at),
                        (group_exit_fix, exit_at), (writev_fix, writev_at),
                        (writev_resume_fix, write_resume_at), (empty_write_fix, write_resume_at),
                        (write_fix, write_at), (exit_fix, exit_at),
                        (resume_fix, done_at), (done_fix, done_at)] + [
        (pos, trap_at) for pos in failures
    ]:
        struct.pack_into("<i", buf, pos, target - (pos + 4))


def _emit_linux_process_start(argv: List[str], env: Optional[List[str]] = None,
                              auxv: bool = False, random_bytes: Optional[bytes] = None,
                              image_auxv: Optional[Tuple[int, int, int, int]] = None,
                              execfn: Optional[str] = None) -> Tuple[bytes, int]:
    """Construct a bounded deterministic Linux-style initial stack, then jump."""
    if not isinstance(argv, (list, tuple)) or not 1 <= len(argv) <= 8:
        raise MaterializeError("process_argv must contain 1..8 strings")
    encoded = []
    for arg in argv:
        if not isinstance(arg, str) or "\0" in arg:
            raise MaterializeError("process_argv requires NUL-free ASCII strings")
        try:
            raw = arg.encode("ascii")
        except UnicodeEncodeError as exc:
            raise MaterializeError("process_argv requires ASCII strings") from exc
        if len(raw) > 64:
            raise MaterializeError("process_argv strings must be at most 64 bytes")
        encoded.append(raw + b"\0")
    if env is None:
        env = []
    if not isinstance(env, (list, tuple)) or len(env) > 8:
        raise MaterializeError("process_env must contain 0..8 strings")
    encoded_env = []
    names = set()
    for item in env:
        if not isinstance(item, str) or "\0" in item or "=" not in item:
            raise MaterializeError("process_env requires NUL-free ASCII NAME=VALUE strings")
        name = item.split("=", 1)[0]
        if not name or name in names:
            raise MaterializeError("process_env names must be nonempty and unique")
        try:
            raw = item.encode("ascii")
        except UnicodeEncodeError as exc:
            raise MaterializeError("process_env requires ASCII strings") from exc
        if len(raw) > 64:
            raise MaterializeError("process_env strings must be at most 64 bytes")
        names.add(name)
        encoded_env.append(raw + b"\0")
    if type(auxv) is not bool:
        raise MaterializeError("process_auxv must be a boolean")
    if random_bytes is not None and (not auxv or type(random_bytes) is not bytes or len(random_bytes) != 16):
        raise MaterializeError("process_random requires process_auxv and exactly 16 bytes")
    if image_auxv is not None and not auxv:
        raise MaterializeError("image auxiliary entries require process_auxv")
    encoded_execfn = None
    if execfn is not None:
        if not auxv or type(execfn) is not str or not execfn or "\0" in execfn:
            raise MaterializeError("process_execfn requires process_auxv and a nonempty NUL-free ASCII string")
        try:
            encoded_execfn = execfn.encode("ascii") + b"\0"
        except UnicodeEncodeError as exc:
            raise MaterializeError("process_execfn requires ASCII") from exc
        if len(encoded_execfn) > 65:
            raise MaterializeError("process_execfn must be at most 64 bytes")
    # One page: argc, argv pointers, NULL, envp pointers, NULL, auxv, AT_NULL/0.
    base = MANTLEOS_STACK_TOP - 4096
    data = bytearray(4096)
    cursor = 8 * (len(encoded) + len(encoded_env) + 5 + (2 if auxv else 0) + (2 if random_bytes is not None else 0) + (8 if image_auxv is not None else 0) + (2 if encoded_execfn is not None else 0))
    struct.pack_into("<Q", data, 0, len(encoded))
    for i, raw in enumerate(encoded):
        struct.pack_into("<Q", data, 8 + i * 8, base + cursor)
        data[cursor:cursor + len(raw)] = raw
        cursor += len(raw)
    for i, raw in enumerate(encoded_env):
        struct.pack_into("<Q", data, 8 * (len(encoded) + 2 + i), base + cursor)
        data[cursor:cursor + len(raw)] = raw
        cursor += len(raw)
    if auxv:
        aux_offset = 8 * (len(encoded) + len(encoded_env) + 3)
        struct.pack_into("<QQ", data, aux_offset, 6, 4096)  # AT_PAGESZ
        next_aux = aux_offset + 16
        if image_auxv is not None:
            phdr, phent, phnum, entry = image_auxv
            for key, value in ((3, phdr), (4, phent), (5, phnum), (9, entry)):
                struct.pack_into("<QQ", data, next_aux, key, value)
                next_aux += 16
        if random_bytes is not None:
            cursor = (cursor + 7) & ~7
            struct.pack_into("<QQ", data, next_aux, 25, base + cursor)  # AT_RANDOM
            data[cursor:cursor + 16] = random_bytes
            cursor += 16
            next_aux += 16
        if encoded_execfn is not None:
            struct.pack_into("<QQ", data, next_aux, 31, base + cursor)  # AT_EXECFN
            data[cursor:cursor + len(encoded_execfn)] = encoded_execfn
            cursor += len(encoded_execfn)
    buf = bytearray()
    for offset in range(0, cursor, 8):
        value = int.from_bytes(data[offset:offset + 8], "little")
        _emit_mov_r64_imm64(buf, 0, value)
        _emit_mov_abs32_store(buf, base + offset, 0)
    _emit_mov_r64_imm64(buf, 4, base)  # RSP, 16-byte aligned
    buf.append(0xE9)  # jump to original entry, without a return address
    pos = len(buf)
    buf.extend(b"\x00" * 4)
    return bytes(buf), pos


def _emit_start_harness(
    target: Target,
    args: List[int],
    layout: _MaterializeLayout = _LINUX_LAYOUT,
    compact_constants: bool = False,
    assume_linux_entry_alignment: bool = False,
) -> Tuple[bytes, int]:
    """Emit `_start` ABI harness for Linux SysV or Windows Win64 calling convention.

    Returns (stub_bytes, call_rel32_offset).
    """
    buf = bytearray()
    # Align RSP to 16 bytes (Linux _start enters with RSP % 16 == 0)
    if not assume_linux_entry_alignment:
        buf.extend((0x48, 0x83, 0xE4, 0xF0))  # and rsp, -16

    if target is Target.X86_64Linux:
        reg_order = [7, 6, 2, 1, 8, 9]  # RDI, RSI, RDX, RCX, R8, R9
        stack_args = args[6:]
        pad = 8 if (len(stack_args) % 2 == 1) else 0
        if pad:
            buf.extend((0x48, 0x83, 0xEC, pad))  # sub rsp, 8
        for sa in reversed(stack_args):
            _emit_mov_r64_imm64(buf, 0, sa)
            buf.append(0x50)  # push rax
        for reg_idx, val in zip(reg_order, args[:6]):
            _emit_start_constant(buf, reg_idx, val, compact_constants)
    elif target is Target.X86_64Windows:
        reg_order = [1, 2, 8, 9]  # RCX, RDX, R8, R9
        stack_args = args[4:]
        # Total stack frame before CALL = 32B shadow space + 8*len(stack_args) + align pad
        total_bytes = 32 + 8 * len(stack_args)
        if total_bytes % 16 != 0:
            total_bytes += 8
        buf.extend((0x48, 0x81, 0xEC))  # sub rsp, imm32
        buf.extend(struct.pack("<I", total_bytes))
        for i, sa in enumerate(stack_args):
            _emit_mov_r64_imm64(buf, 0, sa)
            # mov [rsp + 32 + 8*i], rax
            buf.append(_rex(w=1, r=0, b=0))
            buf.append(0x89)
            _emit_mem_modrm(buf, 0, 4, 32 + 8 * i)
        for reg_idx, val in zip(reg_order, args[:4]):
            _emit_mov_r64_imm64(buf, reg_idx, val)
    else:
        raise MaterializeError(f"Unsupported crate target for native materialization: {target}")

    # CALL entry_fn
    buf.append(0xE8)
    call_rel32_pos = len(buf)
    buf.extend(b"\x00\x00\x00\x00")

    # Store 64-bit RAX result at layout.result_addr
    _emit_mov_abs32_store(buf, layout.result_addr, 0)

    if layout.os_profile == "linux":
        # sys_write(fd=1, buf=result_addr, count=8)
        _emit_start_constant(buf, 0, 1, compact_constants)  # SYS_write
        _emit_start_constant(buf, 7, 1, compact_constants)  # stdout
        _emit_start_constant(buf, 6, layout.result_addr, compact_constants)
        _emit_start_constant(buf, 2, 8, compact_constants)
        buf.extend((0x0F, 0x05))                         # syscall

        # sys_exit(0)
        _emit_start_constant(buf, 0, 60, compact_constants)  # SYS_exit
        _emit_start_constant(buf, 7, 0, compact_constants)
        buf.extend((0x0F, 0x05))                         # syscall
    elif layout.os_profile == "mantleos":
        # MantleOS ABI v1 write(1, result_addr, 8) via int 0x80
        _emit_mov_r64_imm64(buf, 0, 1)                   # rax = ABI v1 SYS_write (1)
        _emit_mov_r64_imm64(buf, 7, 1)                   # rdi = stdout/serial (1)
        _emit_mov_r64_imm64(buf, 6, layout.result_addr)  # rsi = in-window &result_addr
        _emit_mov_r64_imm64(buf, 2, 8)                   # rdx = 8 bytes
        buf.extend((0xCD, 0x80))                         # int 0x80

        # MantleOS ABI v1 exit(low32(result)) via int 0x80
        _emit_mov_abs32_load(buf, 7, layout.result_addr) # rdi = result
        buf.extend((0x89, 0xFF))                         # mov edi, edi (zero-extend low 32 bits)
        _emit_mov_r64_imm64(buf, 0, 0)                   # rax = ABI v1 SYS_exit (0)
        buf.extend((0xCD, 0x80))                         # int 0x80
        buf.append(0xF4)                                 # hlt
    else:
        raise MaterializeError(f"Unsupported os_profile: {layout.os_profile!r}")

    return bytes(buf), call_rel32_pos


_MAX_ENTRY_ARGS = 64
_MIN_I64 = -(1 << 63)
_MAX_U64 = (1 << 64) - 1


def _validate_entry_args(args: Optional[List[int]]) -> List[int]:
    if args is None:
        return []
    if not isinstance(args, (list, tuple)):
        raise MaterializeError("Entry args must be a list or tuple of 64-bit integers")
    if len(args) > _MAX_ENTRY_ARGS:
        raise MaterializeError(
            f"Too many entry arguments ({len(args)} > {_MAX_ENTRY_ARGS})"
        )
    validated: List[int] = []
    for idx, val in enumerate(args):
        if isinstance(val, bool) or not isinstance(val, int):
            raise MaterializeError(
                f"Entry argument {idx} must be an int (got {type(val).__name__})"
            )
        if val < _MIN_I64 or val > _MAX_U64:
            raise MaterializeError(
                f"Entry argument {idx} value {val} outside 64-bit integer range [{_MIN_I64}, {_MAX_U64}]"
            )
        validated.append(val)
    return validated


def materialize_crate_to_elf64(
    crate: MicroopCrate,
    entry: str,
    args: Optional[List[int]] = None,
    *,
    os_profile: str = "linux",
    source_abi: str = "auto",
    process_argv: Optional[List[str]] = None,
    process_env: Optional[List[str]] = None,
    process_auxv: bool = False,
    process_random: Optional[bytes] = None,
    process_image_auxv: bool = False,
    process_execfn: Optional[str] = None,
    function_alignment: int = 16,
    omit_zero_data_tail: bool = False,
    compact_start_constants: bool = False,
    omit_fallthrough_jumps: bool = False,
    reuse_virtual_loads: bool = False,
    assume_linux_entry_alignment: bool = False,
) -> bytes:
    """Materialize a supported MOM MicroopCrate into a standalone x86-64 ELF64 binary.

    `os_profile="linux"` (default) emits a host Linux x86-64 ELF64 executable.
    `os_profile="mantleos"` emits a MantleOS-admissible ELF64 with `.note.ubmeta`
    (`PT_NOTE`), in-window loads `[0x04000000, 0x041e0000)`, and ABI v1 `int 0x80`
    write+exit harness (no Linux `syscall` harness, no TLS setup).
    Linux callers may set `function_alignment=1` to omit padding between
    functions. The default is 16 bytes; unaligned entries can affect speed.
    `omit_fallthrough_jumps=True` omits Linux unconditional branches to the next micro-op.
    `omit_zero_data_tail=True` omits trailing zeros from the Linux writable
    data segment's file image. Its memory size and addresses remain unchanged.
    `compact_start_constants=True` uses flag-preserving push/pop loads for
    small Linux x86-64 harness constants. This requires a writable stack.
    `reuse_virtual_loads=True` reuses a hardware register loaded from a virtual
    GPR by the immediately preceding move, where no branch enters the second move.
    `assume_linux_entry_alignment=True` omits the redundant alignment of RSP
    at the Linux kernel entry point (SysV AMD64 process entry is 16-byte aligned).
    """
    if type(function_alignment) is not int or function_alignment not in (1, 16):
        raise MaterializeError("function_alignment must be 1 or 16")
    if function_alignment != 16 and os_profile != "linux":
        raise MaterializeError("unaligned functions are supported only for Linux output")
    if not isinstance(os_profile, str) or os_profile not in _PROFILE_LAYOUTS:
        raise MaterializeError(
            f"Unsupported os_profile {os_profile!r} (expected 'linux' or 'mantleos')"
        )
    layout = _PROFILE_LAYOUTS[os_profile]
    if type(assume_linux_entry_alignment) is not bool:
        raise MaterializeError("assume_linux_entry_alignment must be boolean")
    if assume_linux_entry_alignment and (os_profile != "linux" or crate.target is not Target.X86_64Linux or process_argv is not None):
        raise MaterializeError("assume_linux_entry_alignment requires Linux x86-64 function harness")
    if type(omit_fallthrough_jumps) is not bool:
        raise MaterializeError("omit_fallthrough_jumps must be boolean")
    if omit_fallthrough_jumps and os_profile != "linux":
        raise MaterializeError("omit_fallthrough_jumps requires os_profile='linux'")
    if type(reuse_virtual_loads) is not bool:
        raise MaterializeError("reuse_virtual_loads must be boolean")
    if reuse_virtual_loads and (os_profile != "linux" or crate.target is not Target.X86_64Linux):
        raise MaterializeError("reuse_virtual_loads requires Linux x86-64 output and target")
    if source_abi not in ("auto", "mantleos-fat-v1"):
        raise MaterializeError("unsupported source ABI")
    if source_abi != "auto":
        if os_profile != "mantleos" or crate.target is not Target.X86_64Linux:
            raise MaterializeError("MantleOS FAT source ABI requires MantleOS ELF x86-64 output")
        if process_argv is not None:
            raise MaterializeError("MantleOS FAT source ABI does not support Linux process startup")
        layout = replace(layout, source_abi=source_abi)
    if type(omit_zero_data_tail) is not bool:
        raise MaterializeError("omit_zero_data_tail must be boolean")
    if omit_zero_data_tail and os_profile != "linux":
        raise MaterializeError("omit_zero_data_tail requires os_profile='linux'")
    if type(compact_start_constants) is not bool:
        raise MaterializeError("compact_start_constants must be boolean")
    if compact_start_constants and (os_profile != "linux" or crate.target is not Target.X86_64Linux):
        raise MaterializeError("compact_start_constants requires Linux x86-64 output and target")

    if not crate.modules:
        raise MaterializeError("MicroopCrate contains no modules")
    if len(crate.modules) != 1:
        raise MaterializeError("Multi-module MOM crates are not yet supported by native_materialize")
    mod = crate.modules[0]
    fn_ids_to_name: Dict[int, str] = {}
    fn_names: set[str] = set()
    for idx, fn in enumerate(mod.functions):
        if fn.name in fn_names:
            raise MaterializeError(f"Duplicate function name '{fn.name}' in module '{mod.name}'")
        fn_names.add(fn.name)
        fn_ids_to_name[idx] = fn.name
    if entry not in fn_names:
        raise MaterializeError(f"Entry function '{entry}' not found in crate")

    if assume_linux_entry_alignment:
        # AND RSP also sets flags. Prove the entry cannot observe those flags
        # before an explicit comparison, or return without observing them.
        entry_fn = next(fn for fn in mod.functions if fn.name == entry)
        for mop in entry_fn.microops:
            if mop.kind in (MicroopKind.CMP_R, MicroopKind.TEST_R, MicroopKind.RET):
                break
            if mop.kind not in (MicroopKind.MOV_R, MicroopKind.LOAD_IMM, MicroopKind.NOP):
                raise MaterializeError("entry alignment requires flag-independent straight-line entry before comparison or return")

    call_args = _validate_entry_args(args)
    if type(process_auxv) is not bool or (process_auxv and process_argv is None):
        raise MaterializeError("process_auxv must be boolean and requires process_argv when enabled")
    if type(process_image_auxv) is not bool or (process_image_auxv and not process_auxv):
        raise MaterializeError("process_image_auxv must be boolean and requires process_auxv")
    if process_execfn is not None and (not process_auxv or process_argv is None):
        raise MaterializeError("process_execfn requires process_argv and process_auxv")
    if process_random is not None and (not process_auxv or process_argv is None):
        raise MaterializeError("process_random requires process_argv and process_auxv")
    if process_env is not None and process_argv is None:
        raise MaterializeError("process_env requires process_argv")
    if process_argv is not None:
        if os_profile != "mantleos" or crate.target is not Target.X86_64Linux or call_args:
            raise MaterializeError("process_argv requires MantleOS Linux x86-64 target and no function args")
        layout = replace(layout, process_start=True)
        image_auxv = None
        if process_image_auxv:
            # The generated ELF maps its header and program headers in the RX
            # PT_LOAD at file offset zero. Its e_entry names the startup stub.
            phnum = 4 if (mod.data_segment and mod.data_segment.data) or mod.bss_symbols else 3
            code_off = (64 + 56 * phnum + len(MANTLEOS_UBMETA_NOTE) + 15) & ~15
            image_auxv = (layout.code_vaddr + 64, 56, phnum, layout.code_vaddr + code_off)
        start_stub, start_call_pos = _emit_linux_process_start(
            process_argv, process_env, process_auxv, process_random, image_auxv, process_execfn)
    else:
        start_stub, start_call_pos = _emit_start_harness(
            crate.target, call_args, layout=layout, compact_constants=compact_start_constants,
            assume_linux_entry_alignment=assume_linux_entry_alignment)

    data_bytes = mod.data_segment.data if mod.data_segment else b""
    explicit_base = getattr(mod.data_segment, "data_base", None) if mod.data_segment else None
    data_base = (int(explicit_base) if explicit_base is not None else
                 (GLOBAL_DATA_BASE if layout.os_profile == "linux" else None))
    original_data_size = len(data_bytes)
    try:
        statics = static_initializers(mod.bss_symbols, mod.bss_inits)
    except ValueError as exc:
        raise MaterializeError(str(exc)) from exc
    extern_addrs: Dict[str, int] = {}
    if statics:
        if data_base is None:
            raise MaterializeError("Static symbols require an explicit data base on MantleOS")
        data_bytes = bytearray(data_bytes)
        data_bytes.extend(bytes((-len(data_bytes)) & 7))
        for symbol, value in statics.items():
            addr = data_base + len(data_bytes)
            # The absolute disp32 encoding sign-extends in 64-bit mode.
            if not 0 <= addr <= 0x7FFFFFF8:
                raise MaterializeError("Static symbol address exceeds absolute disp32 range")
            extern_addrs[symbol] = addr
            data_bytes.extend(struct.pack("<Q", value & 0xFFFFFFFFFFFFFFFF))
        data_bytes = bytes(data_bytes)
    code_blob = bytearray(start_stub)
    indirect_targets = address_taken_functions(mod.functions, statics)
    fn_offsets: Dict[str, int] = {}
    all_call_fixups: List[Tuple[int, str]] = [(start_call_pos, entry)]

    for fn in mod.functions:
        # x86-64 permits unaligned instruction entry.
        pad = (-len(code_blob)) & (function_alignment - 1)
        code_blob.extend(b"\x90" * pad)
        fn_off = len(code_blob)
        fn_offsets[fn.name] = fn_off
        fn_bytes, fn_calls = _encode_function(fn, fn_ids_to_name, layout=layout,
                                              data_base=data_base, data_size=original_data_size, extern_addrs=extern_addrs,
                                              indirect_targets=indirect_targets,
                                              omit_fallthrough_jumps=omit_fallthrough_jumps,
                                              reuse_virtual_loads=reuse_virtual_loads)
        for rel_off, callee in fn_calls:
            all_call_fixups.append((fn_off + rel_off, callee))
        code_blob.extend(fn_bytes)

    # Patch all inter-function CALL_DIRECT rel32 targets
    for rel_pos, callee in all_call_fixups:
        target_off = fn_offsets.get(callee)
        if target_off is None:
            raise MaterializeError(f"Unresolved CALL_DIRECT target '{callee}'")
        rel = target_off - (rel_pos + 4)
        if not _fits_i32(rel):
            raise MaterializeError(f"CALL_DIRECT displacement {rel} out of 32-bit range")
        struct.pack_into("<i", code_blob, rel_pos, rel)

    has_data = len(data_bytes) > 0
    # Linux zero-fills the portion of a PT_LOAD beyond p_filesz. Keep the
    # original memory size and addresses, including writable trailing zeros.
    file_data = data_bytes.rstrip(b"\x00") if omit_zero_data_tail else data_bytes
    is_mantleos = layout.os_profile == "mantleos"

    if is_mantleos:
        if has_data and explicit_base is None:
            raise MaterializeError(
                "Non-empty DataSegment without explicit in-window data_base is unsupported in os_profile='mantleos'"
            )
        data_vaddr = int(explicit_base) if explicit_base is not None else 0
        # Program headers: Code RX, [optional Data RW], Scratch RW, PT_NOTE (.note.ubmeta)
        phnum = 4 if has_data else 3
        ehdr_size = 64
        phdr_size = 56
        note_file_off = ehdr_size + phnum * phdr_size
        code_file_off = (note_file_off + len(MANTLEOS_UBMETA_NOTE) + 15) & ~15
    else:
        data_vaddr = int(explicit_base) if explicit_base is not None else GLOBAL_DATA_BASE
        # Program headers: Code RX, [optional Data RW], Scratch RW, FS TLS RW, GS TLS RW
        phnum = 5 if has_data else 4
        ehdr_size = 64
        phdr_size = 56
        note_file_off = 0
        code_file_off = (ehdr_size + phnum * phdr_size + 15) & ~15

    entry_vaddr = layout.code_vaddr + code_file_off
    code_filesz = code_file_off + len(code_blob)
    code_page_end = (layout.code_vaddr + code_filesz + 0xFFF) & ~0xFFF

    if is_mantleos:
        assert layout.load_limit is not None
        if code_page_end > layout.scratch_base or layout.scratch_base + 0x1000 > layout.load_limit:
            raise MaterializeError(
                f"Materialized code 0x{layout.code_vaddr:x}..0x{code_page_end:x} exceeds "
                f"MantleOS load window [0x{MANTLEOS_CODE_VADDR:x}, 0x{MANTLEOS_LOAD_LIMIT:x})"
            )

    # Validate data_vaddr bounds and ensure zero page-level overlap with fixed segments
    if has_data:
        if is_mantleos:
            assert layout.load_limit is not None
            if data_vaddr < MANTLEOS_CODE_VADDR or data_vaddr + len(data_bytes) > layout.load_limit:
                raise MaterializeError(
                    f"DataSegment.data_base 0x{data_vaddr:x}..0x{data_vaddr + len(data_bytes):x} "
                    f"outside MantleOS load window [0x{MANTLEOS_CODE_VADDR:x}, 0x{MANTLEOS_LOAD_LIMIT:x})"
                )
        else:
            if data_vaddr < 0x10000 or data_vaddr + len(data_bytes) > 0x7FFF00000000:
                raise MaterializeError(f"DataSegment.data_base 0x{data_vaddr:x} out of user-space bounds")
        d_start = data_vaddr & ~0xFFF
        d_end = (data_vaddr + len(data_bytes) + 0xFFF) & ~0xFFF
        if is_mantleos and d_end > MANTLEOS_LOAD_LIMIT:
            raise MaterializeError(
                f"DataSegment page-aligned end 0x{d_end:x} exceeds MantleOS load limit 0x{MANTLEOS_LOAD_LIMIT:x}"
            )
        reserved = [
            ("code", layout.code_vaddr, code_page_end),
            ("scratch", layout.scratch_base, layout.scratch_base + 0x1000),
        ]
        if layout.fs_tls_base is not None:
            reserved.append(("fs_tls", layout.fs_tls_base, layout.fs_tls_base + TLS_REGION_SIZE))
        if layout.gs_tls_base is not None:
            reserved.append(("gs_tls", layout.gs_tls_base, layout.gs_tls_base + TLS_REGION_SIZE))
        for seg_name, r_start, r_end in reserved:
            if d_start < r_end and r_start < d_end:
                raise MaterializeError(
                    f"DataSegment.data_base 0x{data_vaddr:x}..0x{data_vaddr + len(data_bytes):x} "
                    f"overlaps {seg_name} segment 0x{r_start:x}..0x{r_end:x}"
                )

    # Align data segment file offset so p_offset % 0x1000 == p_vaddr % 0x1000
    data_file_off = ((code_filesz + 0xFFF) & ~0xFFF) + (data_vaddr & 0xFFF)

    elf = bytearray()
    # ELF64 Header
    e_ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    elf.extend(struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident,
        2,              # ET_EXEC
        62,             # EM_X86_64
        1,              # EV_CURRENT
        entry_vaddr,    # e_entry
        ehdr_size,      # e_phoff
        0,              # e_shoff
        0,              # e_flags
        ehdr_size,      # e_ehsize
        phdr_size,      # e_phentsize
        phnum,          # e_phnum
        0, 0, 0,
    ))

    # PT_LOAD 0: Code segment (R | X)
    elf.extend(struct.pack(
        "<IIQQQQQQ",
        1,                  # PT_LOAD
        5,                  # PF_R | PF_X
        0,                  # p_offset
        layout.code_vaddr,  # p_vaddr
        layout.code_vaddr,  # p_paddr
        code_filesz,        # p_filesz
        code_filesz,        # p_memsz
        0x1000,             # p_align
    ))

    # PT_LOAD 1 (optional): Crate data_segment at data_vaddr (R | W)
    if has_data:
        elf.extend(struct.pack(
            "<IIQQQQQQ",
            1,                 # PT_LOAD
            6,                 # PF_R | PF_W
            data_file_off,     # p_offset
            data_vaddr,        # p_vaddr
            data_vaddr,        # p_paddr
            len(file_data),    # p_filesz
            len(data_bytes),   # p_memsz
            0x1000,            # p_align
        ))

    # PT_LOAD: Scratch bank at layout.scratch_base (R | W, zero-filled NOBITS)
    elf.extend(struct.pack(
        "<IIQQQQQQ",
        1,                    # PT_LOAD
        6,                    # PF_R | PF_W
        0,                    # p_offset
        layout.scratch_base,  # p_vaddr
        layout.scratch_base,  # p_paddr
        0,                    # p_filesz (zero-filled by kernel)
        0x1000,               # p_memsz (4KB)
        0x1000,               # p_align
    ))

    if is_mantleos:
        # PT_NOTE: 36-byte .note.ubmeta ABI v1 descriptor
        note_vaddr = layout.code_vaddr + note_file_off
        elf.extend(struct.pack(
            "<IIQQQQQQ",
            4,                           # PT_NOTE
            4,                           # PF_R
            note_file_off,               # p_offset
            note_vaddr,                  # p_vaddr
            note_vaddr,                  # p_paddr
            len(MANTLEOS_UBMETA_NOTE),   # p_filesz (36)
            len(MANTLEOS_UBMETA_NOTE),   # p_memsz (36)
            4,                           # p_align
        ))
        elf.extend(MANTLEOS_UBMETA_NOTE)
    else:
        # PT_LOAD: Synthetic FS_TLS_BASE and GS_TLS_BASE pages (R | W, zero-filled NOBITS)
        assert layout.fs_tls_base is not None and layout.gs_tls_base is not None
        for tls_base in (layout.fs_tls_base, layout.gs_tls_base):
            elf.extend(struct.pack(
                "<IIQQQQQQ",
                1,                # PT_LOAD
                6,                # PF_R | PF_W
                0,                # p_offset
                tls_base,         # p_vaddr
                tls_base,         # p_paddr
                0,                # p_filesz (zero-filled by kernel)
                TLS_REGION_SIZE,  # p_memsz
                0x1000,           # p_align
            ))

    # Pad to code_file_off and append code
    elf.extend(b"\x00" * (code_file_off - len(elf)))
    elf.extend(code_blob)

    if has_data:
        elf.extend(b"\x00" * (data_file_off - len(elf)))
        elf.extend(file_data)

    return bytes(elf)
