"""
UBELoER MOM Reverse-Ingest Milestone 1 -- Fail-Closed x86-64 ELF64 -> MOM Lifter
================================================================================
What: Read-only x86-64 ELF64 parser + explicit fail-closed x86-64 instruction
      decoder that lifts functions and relocations into MOM MicroopCrate IR
      executable by MicroopInterpreter.
Why:  Closes the MOM reverse-ingest boundary gap: independently compiled
      x86-64 ELF objects can be lifted into MOM and differentially verified
      against native CPU execution without silently skipping unsupported
      instructions or malformed headers.

Owns: ElfLiftError, ElfSection, ElfSymbol, ElfReloc, ElfObject, parse_elf64,
      lift_function_bytes, lift_elf64_to_mom
Depends on: __future__, dataclasses, struct, typing, ubeloer_primitives.self_compiler.mom.microop
"""

from __future__ import annotations

from dataclasses import dataclass, field
import struct
from typing import Callable, Dict, List, Optional, Tuple

from .microop import (
    CC_EQ, CC_NE, CC_LT, CC_GT, CC_LE, CC_GE,
    CC_ULT, CC_UGE, CC_ULE, CC_UGT, CC_P, CC_NP,
    FS_TLS_BASE, GS_TLS_BASE,
    DataSegment, Microop, MicroopCrate, MicroopFn, MicroopKind, MicroopModule,
    Operand, PhysReg, RegClass, Target,
    RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI,
)

# What: Sign condition codes verified by the Python x86-64 lifter (JS/JNS,
#       CMOVS/CMOVNS, SETS/SETNS). The interpreter also recognizes 14/15 via
#       its _flags_sign state; these never leave the lifter/verifier path.
_CC_S = 14
_CC_NS = 15

# x86 string instructions: MOVS/STOS/CMPS/SCAS/LODS (byte/word/dword/qword forms).
_STRING_OPCODES = frozenset({0xA4, 0xA5, 0xA6, 0xA7, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF})


class ElfLiftError(Exception):
    """Fail-closed error raised on malformed ELF input or unsupported x86-64 instructions."""


# ELF64 constants
ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
EV_CURRENT = 1
ET_REL = 1
ET_EXEC = 2
ET_DYN = 3
EM_X86_64 = 62

SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_RELA = 4
STT_FUNC = 2

R_X86_64_64 = 1
R_X86_64_PC32 = 2
R_X86_64_PLT32 = 4
R_X86_64_32 = 10
R_X86_64_32S = 11

# What: Synthetic base address for lifted ELF data/rodata/bss globals in the
#       MicroopInterpreter heap. Shared convention with mom/interpreter.py.
GLOBAL_DATA_BASE = 0x20000000

# What: Compiler runtime symbols that the correctness oracle shims. Calls to
#       these remain symbolic CALL_DIRECT operands and are handled by
#       MicroopInterpreter instead of failing object lifting.
RUNTIME_SHIM_SYMBOLS = frozenset({"__ubeloer_alloc", "__panic_oob", "__stack_chk_fail"})

# x86-64 hardware reg index (0..15) -> MOM PhysReg(RegClass.GPR, idx)
# Hardware encoding: 0=RAX, 1=RCX, 2=RDX, 3=RBX, 4=RSP, 5=RBP, 6=RSI, 7=RDI, 8..15=R8..R15
# Matches MOM PhysReg GPR indices 1:1.
_GPRS = [PhysReg(RegClass.GPR, i) for i in range(16)]
# Hardware x86-64 XMM register index 0..15 -> MOM PhysReg(RegClass.XMM, idx).
# Matches the XMM register indices accepted by MicroopInterpreter and
# native_materialize.py for scalar f64 SSE2 MicroopKinds.
_XMMS = [PhysReg(RegClass.XMM, i) for i in range(16)]

# Jcc low-nibble -> MOM condition code
_JCC_MAP: Dict[int, int] = {
    0x2: CC_ULT,  # JB / JC
    0x3: CC_UGE,  # JAE / JNC
    0x4: CC_EQ,   # JE / JZ
    0x5: CC_NE,   # JNE / JNZ
    0x6: CC_ULE,  # JBE
    0x7: CC_UGT,  # JA
    0x8: _CC_S,   # JS
    0x9: _CC_NS,  # JNS
    0xA: CC_P,    # JP / SETP / CMOVP (unordered/PF=1)
    0xB: CC_NP,   # JNP / SETNP / CMOVNP (ordered/PF=0)
    0xC: CC_LT,   # JL
    0xD: CC_GE,   # JGE
    0xE: CC_LE,   # JLE
    0xF: CC_GT,   # JG
}

_INV_CC: Dict[int, int] = {
    CC_EQ: CC_NE, CC_NE: CC_EQ,
    CC_LT: CC_GE, CC_GE: CC_LT,
    CC_LE: CC_GT, CC_GT: CC_LE,
    CC_ULT: CC_UGE, CC_UGE: CC_ULT,
    CC_ULE: CC_UGT, CC_UGT: CC_ULE,
    CC_P: CC_NP, CC_NP: CC_P,
    _CC_S: _CC_NS, _CC_NS: _CC_S,
}


@dataclass(frozen=True)
class ElfSection:
    index: int
    name: str
    sh_type: int
    sh_flags: int
    sh_addr: int
    sh_offset: int
    sh_size: int
    sh_link: int
    sh_info: int
    sh_entsize: int
    data: bytes


@dataclass(frozen=True)
class ElfSymbol:
    index: int
    name: str
    st_info: int
    st_shndx: int
    st_value: int
    st_size: int

    @property
    def st_type(self) -> int:
        return self.st_info & 0xF


@dataclass(frozen=True)
class ElfReloc:
    r_offset: int
    r_sym: int
    r_type: int
    r_addend: int
    sym_name: str


@dataclass
class ElfObject:
    e_type: int
    e_entry: int
    sections: List[ElfSection]
    sections_by_name: Dict[str, ElfSection]
    symbols: List[ElfSymbol]
    relocs_by_section: Dict[int, List[ElfReloc]]


def _read_cstr(blob: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(blob):
        raise ElfLiftError(f"String table offset {offset} out of bounds (len={len(blob)})")
    end = blob.find(b"\x00", offset)
    if end < 0:
        raise ElfLiftError(f"Unterminated string in string table at offset {offset}")
    return blob[offset:end].decode("utf-8", errors="strict")


def parse_elf64(data: bytes) -> ElfObject:
    """Parse and strictly validate a read-only x86-64 ELF64 binary/object."""
    if len(data) < 64:
        raise ElfLiftError(f"ELF64 truncated: {len(data)} < 64 bytes")
    if data[:4] != ELF_MAGIC:
        raise ElfLiftError("Invalid ELF magic")
    ei_class, ei_data, ei_ver = data[4], data[5], data[6]
    if ei_class != ELFCLASS64:
        raise ElfLiftError(f"Unsupported ELF class {ei_class} (expected ELFCLASS64=2)")
    if ei_data != ELFDATA2LSB:
        raise ElfLiftError(f"Unsupported ELF endianness {ei_data} (expected LSB=1)")
    if ei_ver != EV_CURRENT:
        raise ElfLiftError(f"Unsupported ELF version {ei_ver}")

    (
        e_type, e_machine, e_version, e_entry, e_phoff, e_shoff,
        e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx,
    ) = struct.unpack_from("<HHIQQQIHHHHHH", data, 16)

    if e_machine != EM_X86_64:
        raise ElfLiftError(f"Unsupported ELF machine {e_machine} (expected EM_X86_64=62)")
    if e_type not in (ET_REL, ET_EXEC, ET_DYN):
        raise ElfLiftError(f"Unsupported ELF type {e_type}")
    if e_version != EV_CURRENT:
        raise ElfLiftError(f"Unsupported ELF header version {e_version}")
    if e_shnum == 0 or e_shoff == 0:
        raise ElfLiftError("ELF contains no section headers")
    if e_shentsize < 64:
        raise ElfLiftError(f"Invalid section header entry size {e_shentsize}")
    sh_end = e_shoff + e_shnum * e_shentsize
    if e_shoff < 0 or sh_end > len(data):
        raise ElfLiftError(f"Section header table out of bounds ({e_shoff}..{sh_end} > {len(data)})")
    if e_shstrndx >= e_shnum:
        raise ElfLiftError(f"Invalid e_shstrndx {e_shstrndx} >= {e_shnum}")

    raw_shdrs = []
    for idx in range(e_shnum):
        off = e_shoff + idx * e_shentsize
        fields = struct.unpack_from("<IIQQQQIIQQ", data, off)
        sh_name_off, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = fields
        if sh_type != 8 and sh_size > 0:  # SHT_NOBITS = 8
            if sh_offset + sh_size > len(data):
                raise ElfLiftError(
                    f"Section {idx} out of bounds ({sh_offset}+{sh_size} > {len(data)})"
                )
            sdata = data[sh_offset:sh_offset + sh_size]
        else:
            sdata = b""
        raw_shdrs.append((idx, sh_name_off, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_entsize, sdata))

    shstrtab = raw_shdrs[e_shstrndx][10]
    sections: List[ElfSection] = []
    sections_by_name: Dict[str, ElfSection] = {}
    for idx, sh_name_off, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_entsize, sdata in raw_shdrs:
        name = _read_cstr(shstrtab, sh_name_off) if shstrtab else ""
        sec = ElfSection(
            index=idx, name=name, sh_type=sh_type, sh_flags=sh_flags,
            sh_addr=sh_addr, sh_offset=sh_offset, sh_size=sh_size,
            sh_link=sh_link, sh_info=sh_info, sh_entsize=sh_entsize, data=sdata,
        )
        sections.append(sec)
        if name:
            sections_by_name[name] = sec

    # Parse .symtab
    symbols: List[ElfSymbol] = []
    symtab_sec = next((s for s in sections if s.sh_type == SHT_SYMTAB), None)
    if symtab_sec is not None:
        if symtab_sec.sh_entsize < 24:
            raise ElfLiftError(f"Invalid symtab entsize {symtab_sec.sh_entsize}")
        if symtab_sec.sh_link >= len(sections):
            raise ElfLiftError(f"Invalid symtab sh_link {symtab_sec.sh_link}")
        strtab = sections[symtab_sec.sh_link].data
        count = len(symtab_sec.data) // symtab_sec.sh_entsize
        for i in range(count):
            off = i * symtab_sec.sh_entsize
            st_name, st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", symtab_sec.data, off)
            sname = _read_cstr(strtab, st_name) if st_name else ""
            symbols.append(ElfSymbol(
                index=i, name=sname, st_info=st_info,
                st_shndx=st_shndx, st_value=st_value, st_size=st_size,
            ))

    # Parse SHT_RELA sections
    relocs_by_section: Dict[int, List[ElfReloc]] = {}
    for sec in sections:
        if sec.sh_type != SHT_RELA:
            continue
        if sec.sh_entsize < 24:
            raise ElfLiftError(f"Invalid RELA entsize {sec.sh_entsize} in {sec.name}")
        target_shndx = sec.sh_info
        rlist: List[ElfReloc] = []
        count = len(sec.data) // sec.sh_entsize
        is_dynamic_rela = sec.name in (".rela.dyn", ".rela.plt") or sec.sh_info == 0
        for i in range(count):
            off = i * sec.sh_entsize
            r_offset, r_info, r_addend = struct.unpack_from("<QQq", sec.data, off)
            r_sym = r_info >> 32
            r_type = r_info & 0xFFFFFFFF
            if r_sym >= len(symbols):
                if not is_dynamic_rela:
                    raise ElfLiftError(f"Relocation symbol index {r_sym} out of bounds in {sec.name}")
                sym_name = ""
            else:
                sym_name = "" if is_dynamic_rela else symbols[r_sym].name
            rlist.append(ElfReloc(
                r_offset=r_offset, r_sym=r_sym, r_type=r_type,
                r_addend=r_addend, sym_name=sym_name,
            ))
        relocs_by_section[target_shndx] = rlist

    return ElfObject(
        e_type=e_type, e_entry=e_entry, sections=sections,
        sections_by_name=sections_by_name, symbols=symbols,
        relocs_by_section=relocs_by_section,
    )


def _s8(b: int) -> int:
    return b - 256 if b >= 128 else b


def _s32(v: int) -> int:
    return v - (1 << 32) if v >= (1 << 31) else v


# Bounded lift-time switch jump-table lowering. Canonical compiler shape:
#   cmp idx, N            ; 64-bit unsigned bound
#   ja default
#   [0..4 non-clobbering register moves]
#   lea base, [rip+disp32]        ; read-only signed int32[] offset table
#   movsxd dst, dword [base+idx*4]
#   add dst, base
#   jmp dst
# Lowered to CMP_R/BR_IF dispatch microops; no runtime indirect jump.
_MAX_SWITCH_TABLE_ENTRIES = 256
_MAX_SWITCH_ENTRIES_PER_FUNCTION = 1024
_MAX_SWITCH_ENTRIES_PER_CRATE = 8192
_SWITCH_MAX_INTERVENING_INSNS = 4
_SWITCH_TRACK_SPANS = 6  # CMP + JA + up to four intervening moves


class SwitchExpansionBudget:
    """Shared crate-level bounded budget for lowered switch dispatch entries."""

    __slots__ = ("max_entries", "used_entries")

    def __init__(self, max_entries: Optional[int] = None) -> None:
        self.max_entries = _MAX_SWITCH_ENTRIES_PER_CRATE if max_entries is None else max_entries
        self.used_entries = 0

    def reserve(self, entries: int) -> None:
        if entries <= 0:
            return
        if self.used_entries + entries > self.max_entries:
            raise ElfLiftError(
                f"Excessive cumulative switch jump-table expansion crate budget "
                f"({self.used_entries + entries} > {self.max_entries})"
            )
        self.used_entries += entries


class _SwitchSpanTracker:
    """Retain only the last spans needed for switch guard/suffix lookback."""

    __slots__ = ("spans",)

    def __init__(self) -> None:
        self.spans: List[Tuple[int, int]] = []

    def record(self, start: int, end: int) -> None:
        self.spans.append((start, end))
        if len(self.spans) > _SWITCH_TRACK_SPANS:
            del self.spans[0]


@dataclass(frozen=True)
class _SwitchSuffixMatch:
    lea_end: int
    end_pos: int
    disp32: int
    base_reg_idx: int
    index_reg_idx: int
    dst_reg_idx: int


def _parse_switch_lea_suffix(code: bytes, lea_off: int) -> Optional[_SwitchSuffixMatch]:
    """Match the canonical LEA/MOVSXD/ADD/JMP-reg suffix starting at `lea_off`."""
    n = len(code)
    p = lea_off
    if p + 2 > n:
        return None
    rex = code[p]
    if not (0x48 <= rex <= 0x4F) or not (rex & 0x08):
        return None
    if code[p + 1] != 0x8D:
        return None
    p += 2
    if p + 1 > n:
        return None
    modrm = code[p]
    p += 1
    mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
    if mod != 0 or rm != 5:  # RIP-relative LEA only
        return None
    base_idx = reg_f | (((rex >> 2) & 1) << 3)
    if p + 4 > n:
        return None
    disp32 = struct.unpack_from("<i", code, p)[0]
    p += 4
    lea_end = p

    # MOVSXD dst, dword [base + index*4] (REX.W, scale=4, zero/encoding disp8=0)
    if p + 3 > n:
        return None
    rex2 = code[p]
    if not (0x48 <= rex2 <= 0x4F) or not (rex2 & 0x08):
        return None
    if code[p + 1] != 0x63:
        return None
    p += 2
    modrm2 = code[p]
    p += 1
    mod2, reg2, rm2 = (modrm2 >> 6) & 3, (modrm2 >> 3) & 7, modrm2 & 7
    if mod2 not in (0, 1) or rm2 != 4:  # SIB required
        return None
    if p >= n:
        return None
    sib = code[p]
    p += 1
    if ((sib >> 6) & 3) != 2:  # scale must be 4
        return None
    index_idx = ((sib >> 3) & 7) | (((rex2 >> 1) & 1) << 3)
    if index_idx == 4:  # encoding 100 with REX.X=0 means "no index"
        return None
    base_low = sib & 7
    if mod2 == 0:
        if base_low == 5:  # no base (disp32) encoding
            return None
    else:
        if base_low != 5 or p >= n or code[p] != 0:
            return None
        p += 1
    if (base_low | ((rex2 & 1) << 3)) != base_idx:
        return None
    dst_idx = reg2 | (((rex2 >> 2) & 1) << 3)
    if dst_idx == base_idx or base_idx == index_idx:
        return None

    # ADD dst, base (either 0x01 MR or 0x03 RM encoding, REX.W)
    if p >= n:
        return None
    rex3 = 0
    if 0x40 <= code[p] <= 0x4F:
        rex3 = code[p]
        p += 1
    if p + 2 > n or not (rex3 & 0x08):
        return None
    op3 = code[p]
    modrm3 = code[p + 1]
    if op3 not in (0x01, 0x03):
        return None
    mod3, reg3, rm3 = (modrm3 >> 6) & 3, (modrm3 >> 3) & 7, modrm3 & 7
    if mod3 != 3:
        return None
    if op3 == 0x01:
        add_dst = rm3 | ((rex3 & 1) << 3)
        add_src = reg3 | (((rex3 >> 2) & 1) << 3)
    else:
        add_dst = reg3 | (((rex3 >> 2) & 1) << 3)
        add_src = rm3 | ((rex3 & 1) << 3)
    if add_dst != dst_idx or add_src != base_idx:
        return None
    p += 2

    # JMP dst (FF /4 register only)
    rex4 = 0
    if p < n and 0x40 <= code[p] <= 0x4F:
        rex4 = code[p]
        p += 1
    if p + 2 > n or code[p] != 0xFF:
        return None
    modrm4 = code[p + 1]
    p += 2
    mod4, sub4, rm4 = (modrm4 >> 6) & 3, (modrm4 >> 3) & 7, modrm4 & 7
    if mod4 != 3 or sub4 != 4:
        return None
    if (rm4 | ((rex4 & 1) << 3)) != dst_idx:
        return None
    return _SwitchSuffixMatch(
        lea_end=lea_end,
        end_pos=p,
        disp32=disp32,
        base_reg_idx=base_idx,
        index_reg_idx=index_idx,
        dst_reg_idx=dst_idx,
    )


def _parse_switch_cmp_imm_span(code: bytes, start: int, end: int, expected_idx: int) -> Optional[int]:
    """Parse a 64-bit `cmp reg, imm` instruction occupying exactly [start, end)."""
    if start >= end or end > len(code):
        return None
    p = start
    rex = 0
    if 0x40 <= code[p] <= 0x4F:
        rex = code[p]
        p += 1
    if not (rex & 0x08) or p >= end:
        return None
    op = code[p]
    p += 1
    if op == 0x83:
        if p + 2 != end:
            return None
        modrm = code[p]
        if ((modrm >> 6) & 3) != 3 or ((modrm >> 3) & 7) != 7:
            return None
        if ((modrm & 7) | ((rex & 1) << 3)) != expected_idx:
            return None
        return _s8(code[p + 1])
    if op == 0x81:
        if p + 5 != end:
            return None
        modrm = code[p]
        if ((modrm >> 6) & 3) != 3 or ((modrm >> 3) & 7) != 7:
            return None
        if ((modrm & 7) | ((rex & 1) << 3)) != expected_idx:
            return None
        return struct.unpack_from("<i", code, p + 1)[0]
    if op == 0x3D:
        if expected_idx != 0 or p + 4 != end:
            return None
        return struct.unpack_from("<i", code, p)[0]
    return None


def _parse_switch_ja_span(code: bytes, start: int, end: int) -> Optional[int]:
    """Return the target offset of a `ja` instruction occupying exactly [start, end)."""
    if end > len(code):
        return None
    if end - start == 2 and code[start] == 0x77:
        return end + _s8(code[start + 1])
    if end - start == 6 and code[start:start + 2] == b"\x0f\x87":
        return end + struct.unpack_from("<i", code, start + 2)[0]
    return None


def _switch_intervening_span_ok(code: bytes, start: int, end: int, index_idx: int) -> bool:
    """Whether [start, end) is a flags-neutral move/NOP allowed between guard and LEA."""
    if end > len(code) or start >= end:
        return False
    if end - start == 1 and code[start] == 0x90:
        return True
    p = start
    rex = 0
    if 0x40 <= code[p] <= 0x4F:
        rex = code[p]
        p += 1
    if p + 2 != end:
        return False
    op = code[p]
    modrm = code[p + 1]
    if op not in (0x89, 0x8B) or ((modrm >> 6) & 3) != 3:
        return False
    reg_f = (modrm >> 3) & 7
    rm = modrm & 7
    if op == 0x89:
        dst = rm | ((rex & 1) << 3)
    else:
        dst = reg_f | (((rex >> 2) & 1) << 3)
    return dst != index_idx


def _switch_add_flag_cmp_operands(
    base_value: int, rel_s: int,
) -> Optional[Tuple[int, int]]:
    """Find 64-bit CMP_R operands whose flags match a 64-bit ADD result.

    MOM exposes ZF/SF/CF(<-below)/signed-less (SF xor OF) through CMP_R.
    We know base and signed rel32 at lift time, so pick x,y such that
    CMP x,y reproduces the architectural ADD flags for the MOM flag model.
    Returns None if the flag combination is not representable (fail closed).
    """
    mask = 0xFFFFFFFFFFFFFFFF
    sign_bit = 1 << 63
    a = base_value & mask
    b = rel_s & mask
    full = a + b
    r = full & mask
    carry = full > mask
    sign_a = bool(a & sign_bit)
    sign_b = bool(b & sign_bit)
    sign_r = bool(r & sign_bit)
    overflow = (sign_a == sign_b) and (sign_r != sign_a)
    want_zero = r == 0
    want_sign = sign_r
    want_below = carry
    want_less = sign_r != overflow
    threshold = ((1 << 64) - r) & mask if r else 0
    candidates = {0, mask, 1 << 63, (1 << 63) - 1}
    if r:
        candidates.update({threshold, (threshold - 1) & mask, (threshold + 1) & mask})
    for y in sorted(candidates):
        x = (r + y) & mask
        if (x == y) != want_zero:
            continue
        if ((((x - y) & mask) & sign_bit) != 0) != want_sign:
            continue
        if (x < y) != want_below:
            continue
        sx = x - (1 << 64) if x >= sign_bit else x
        sy = y - (1 << 64) if y >= sign_bit else y
        if (sx < sy) != want_less:
            continue
        return x, y
    return None


def _lookup_readonly_range(
    ranges: Optional[List[Tuple[int, int, bytes]]], addr: int, size: int,
) -> Optional[bytes]:
    """Return exactly `size` bytes at virtual address `addr` if contained in one range."""
    if ranges is None or size <= 0:
        return None
    for start, end, data in ranges:
        if end <= start or not isinstance(data, (bytes, bytearray)):
            continue
        if len(data) != end - start:
            continue
        if start <= addr and addr + size <= end:
            off = addr - start
            return bytes(data[off:off + size])
    return None


def _decode_modrm_mem(
    code: bytes, pos: int, mod: int, rm: int, rex_b: int, rex_x: int, fn_name: str, insn_off: int,
    reloc_targets: Optional[Dict[int, Tuple[int, int, int]]] = None,
    trailing_len: int = 0,
    code_vaddr_base: Optional[int] = None,
    vaddr_resolver: Optional[Callable[[int], Optional[int]]] = None,
    segment_base: int = 0,
    import_got_by_vaddr: Optional[Dict[int, str]] = None,
) -> Tuple[Optional[PhysReg], Optional[PhysReg], int, int, int]:
    """Decode ModRM memory operand. Returns (base, index, scale, disp, new_pos).

    `reloc_targets[field_pos] = (reloc_type, symbol_address, reloc_addend)`
    resolves:
      - RIP-relative operands (PC32/PLT32) into an absolute synthetic address
        in GLOBAL_DATA_BASE space; unrelocated RIP-relative operands remain
        fail-closed unless `vaddr_resolver` (linked ET_EXEC/ET_DYN) maps the
        resolved link-time address into the synthetic data blob;
      - absolute disp32 memory operands (R_X86_64_32/32S/64, e.g. indexed
        global base addresses emitted by GCC at -O0) into the symbol's
        synthetic address.
    """
    rm_full = rm | (rex_b << 3)
    base: Optional[PhysReg] = None
    index: Optional[PhysReg] = None
    scale = 1
    disp = 0

    def _abs_disp(field_pos: int) -> Optional[int]:
        entry = reloc_targets.get(field_pos) if reloc_targets is not None else None
        if entry is None:
            return None
        rtype, sym_addr, r_addend = entry
        if rtype not in (R_X86_64_32, R_X86_64_32S, R_X86_64_64):
            raise ElfLiftError(
                f"{fn_name}+0x{insn_off:x}: unsupported displacement relocation type {rtype}"
            )
        return sym_addr + r_addend

    if rm == 4:  # SIB byte follows
        if pos >= len(code):
            raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated SIB byte")
        sib = code[pos]
        pos += 1
        scale = 1 << ((sib >> 6) & 3)
        idx_raw = ((sib >> 3) & 7) | (rex_x << 3)
        base_raw = (sib & 7) | (rex_b << 3)
        if idx_raw != 4:  # RSP cannot be index
            index = _GPRS[idx_raw]
        if mod == 0 and (sib & 7) == 5:
            if pos + 4 > len(code):
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated SIB disp32")
            disp_pos = pos
            raw = struct.unpack_from("<i", code, pos)[0]
            pos += 4
            resolved = _abs_disp(disp_pos)
            if resolved is None and segment_base == 0 and import_got_by_vaddr is not None:
                raw_vaddr = raw & 0xFFFFFFFFFFFFFFFF
                if raw_vaddr in import_got_by_vaddr:
                    raise ElfLiftError(
                        f"{fn_name}+0x{insn_off:x}: unsupported GOT/PLT import reference to "
                        f"'{import_got_by_vaddr[raw_vaddr]}' at 0x{raw_vaddr:x} (dynamic imports fail closed)"
                    )
            if resolved is None and segment_base == 0 and vaddr_resolver is not None:
                resolved = vaddr_resolver(raw & 0xFFFFFFFFFFFFFFFF)
                if resolved is None:
                    raise ElfLiftError(
                        f"{fn_name}+0x{insn_off:x}: absolute memory address 0x{raw & 0xFFFFFFFF:x} not mapped"
                    )
            disp = resolved if resolved is not None else raw
            base = None
        else:
            base = _GPRS[base_raw]
    elif mod == 0 and rm == 5:
        if segment_base != 0:
            raise ElfLiftError(
                f"{fn_name}+0x{insn_off:x}: segment override with RIP-relative addressing unsupported"
            )
        if pos + 4 > len(code):
            raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated RIP-relative disp32")
        disp_pos = pos
        raw_disp = struct.unpack_from("<i", code, pos)[0]
        pos += 4
        entry = reloc_targets.get(disp_pos) if reloc_targets is not None else None
        if entry is None:
            if code_vaddr_base is None or vaddr_resolver is None:
                raise ElfLiftError(
                    f"{fn_name}+0x{insn_off:x}: RIP-relative memory operand has no data relocation"
                )
            # Linked ET_EXEC/ET_DYN code has its RIP-relative displacement already
            # resolved to a link-time virtual address.
            target_vaddr = (code_vaddr_base + pos + trailing_len + raw_disp) & 0xFFFFFFFFFFFFFFFF
            if import_got_by_vaddr is not None and target_vaddr in import_got_by_vaddr:
                raise ElfLiftError(
                    f"{fn_name}+0x{insn_off:x}: unsupported GOT/PLT import reference to "
                    f"'{import_got_by_vaddr[target_vaddr]}' at 0x{target_vaddr:x} (dynamic imports fail closed)"
                )
            resolved = vaddr_resolver(target_vaddr)
            if resolved is None:
                raise ElfLiftError(
                    f"{fn_name}+0x{insn_off:x}: RIP-relative target 0x{target_vaddr:x} not mapped"
                )
            base = None
            index = None
            scale = 1
            return base, index, scale, resolved, pos
        rtype, sym_addr, r_addend = entry
        if rtype not in (R_X86_64_PC32, R_X86_64_PLT32):
            raise ElfLiftError(
                f"{fn_name}+0x{insn_off:x}: unsupported RIP-relative relocation type {rtype}"
            )
        # PC32 encoding: effective address = S + A + (4 + trailing immediate bytes).
        disp = sym_addr + r_addend + 4 + trailing_len
        base = None
        index = None
        scale = 1
        return base, index, scale, disp, pos
    else:
        base = _GPRS[rm_full]

    if mod == 1:
        if pos >= len(code):
            raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated disp8")
        disp = _s8(code[pos])
        pos += 1
    elif mod == 2:
        if pos + 4 > len(code):
            raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated disp32")
        disp_pos = pos
        raw = struct.unpack_from("<i", code, pos)[0]
        pos += 4
        resolved = _abs_disp(disp_pos)
        disp = resolved if resolved is not None else raw

    if segment_base:
        disp += segment_base
    return base, index, scale, disp, pos


def _emit_addr_calc(
    mops: List[Microop], dst: PhysReg, base: Optional[PhysReg], index: Optional[PhysReg], scale: int, disp: int,
) -> None:
    """Emit microops to compute dst = base + index*scale + disp."""
    if index is None:
        if base is None:
            mops.append(Microop(MicroopKind.LOAD_IMM, [Operand.reg(dst), Operand.imm(disp)]))
        else:
            mops.append(Microop(MicroopKind.LEA, [Operand.reg(dst), Operand.mem(base, disp)]))
        return
    # Use a temp computation directly into dst (safe when dst != base or handled carefully)
    if base is None:
        mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(dst), Operand.reg(index)]))
        if scale > 1:
            shift = {2: 1, 4: 2, 8: 3}[scale]
            mops.append(Microop(MicroopKind.SHL_R, [Operand.reg(dst), Operand.imm(shift)]))
        if disp != 0:
            mops.append(Microop(MicroopKind.ADD_R, [Operand.reg(dst), Operand.imm(disp)]))
    elif dst != base:
        mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(dst), Operand.reg(index)]))
        if scale > 1:
            shift = {2: 1, 4: 2, 8: 3}[scale]
            mops.append(Microop(MicroopKind.SHL_R, [Operand.reg(dst), Operand.imm(shift)]))
        mops.append(Microop(MicroopKind.ADD_R, [Operand.reg(dst), Operand.reg(base)]))
        if disp != 0:
            mops.append(Microop(MicroopKind.ADD_R, [Operand.reg(dst), Operand.imm(disp)]))
    else:
        # dst == base: use R11 as scratch (caller-saved volatile in SysV ABI)
        scratch = _GPRS[11]
        if scratch == index:
            scratch = _GPRS[10]
        mops.append(Microop(MicroopKind.PUSH_R, [Operand.reg(scratch)]))
        mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(scratch), Operand.reg(index)]))
        if scale > 1:
            shift = {2: 1, 4: 2, 8: 3}[scale]
            mops.append(Microop(MicroopKind.SHL_R, [Operand.reg(scratch), Operand.imm(shift)]))
        mops.append(Microop(MicroopKind.ADD_R, [Operand.reg(dst), Operand.reg(scratch)]))
        if disp != 0:
            mops.append(Microop(MicroopKind.ADD_R, [Operand.reg(dst), Operand.imm(disp)]))
        mops.append(Microop(MicroopKind.POP_R, [Operand.reg(scratch)]))


def _emit_zext32(mops: List[Microop], reg: PhysReg) -> None:
    """Zero-extend 32-bit GPR result into 64-bit register (x86-64 implicit zero-extension)."""
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(reg), Operand.imm(0xFFFFFFFF)]))


def _emit_xchg_gpr(mops: List[Microop], left: PhysReg, right: PhysReg, width: int) -> None:
    """Exchange architectural GPRs without changing the modeled flags."""
    tmp = _SCRATCH_TMP1
    if left != right:
        mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(tmp), Operand.reg(left)]))
        mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(left), Operand.reg(right)]))
        mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(right), Operand.reg(tmp)]))
    if width == 4:
        _emit_zext32(mops, left)
        if right != left:
            _emit_zext32(mops, right)


def _emit_sext32(mops: List[Microop], reg: PhysReg) -> None:
    """Sign-extend low 32 bits of GPR to 64-bit signed integer (MOVSXD / CDQE)."""
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(reg), Operand.imm(0xFFFFFFFF)]))
    mops.append(Microop(MicroopKind.XOR_R, [Operand.reg(reg), Operand.imm(0x80000000)]))
    mops.append(Microop(MicroopKind.SUB_R, [Operand.reg(reg), Operand.imm(0x80000000)]))


_SCRATCH_ADDR = PhysReg(RegClass.GPR, 16)
_SCRATCH_VAL = PhysReg(RegClass.GPR, 17)
_SCRATCH_TMP1 = PhysReg(RegClass.GPR, 18)
_SCRATCH_TMP2 = PhysReg(RegClass.GPR, 19)
# Dedicated virtual GPR20 scratch+96, reserved exclusively for Win64
# volatile-XMM low-64 spill/restore around scalar-f64 memory temporaries.
# Never used by integer/address/value lowering and never as a memory base.
# Closed scalar-harness soundness boundary: MOVQ_FROM_XMM/MOVQ_TO_XMM save and
# restore only low 64 bits and zero upper 64 bits, which is sound only while
# XMM bits [127:64] are unobservable across the self-contained MOM subset and
# the spilled tmp_x is a Win64-volatile XMM0..5 (never nonvolatile XMM6..15).
_SCRATCH_SPILL = PhysReg(RegClass.GPR, 20)


def _emit_cvttsd2si_r32_post(mops: List[Microop], dst: PhysReg) -> None:
    """Emulate CVTTSD2SI r32 result bits from the r64 FCVT_F2I result in `dst`.

    Hardware 64-bit CVTTSD2SI yields the exact truncated integer for values in
    int64 range and the indefinite sentinel 0x8000000000000000 otherwise.
    A 64-bit v64 fits int32 iff v64 == sign_extend32(low32(v64)); for valid
    int32 values output low32 zero-extended, otherwise output the 32-bit
    indefinite value 0x0000000080000000. Integer-result bits are exact;
    MXCSR sticky exception status is outside MOM semantics (using the r64
    intermediate may set different sticky invalid status for values beyond
    int32 but within int64). GPR18/GPR19 only scratch; all inserted ops are
    flag-inert in MOM and materializer preserves live RFLAGS around them.
    """
    t1, t2 = _SCRATCH_TMP1, _SCRATCH_TMP2
    # diff = v64 ^ sign_extend32(low32(v64))
    mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(t1), Operand.reg(dst)]))
    _emit_sext32(mops, t1)
    mops.append(Microop(MicroopKind.XOR_R, [Operand.reg(t1), Operand.reg(dst)]))
    # mismatch bit = (diff | -diff) >> 63; mask = 0 - mismatch_bit
    mops.append(Microop(MicroopKind.LOAD_IMM, [Operand.reg(t2), Operand.imm(0)]))
    mops.append(Microop(MicroopKind.SUB_R, [Operand.reg(t2), Operand.reg(t1)]))
    mops.append(Microop(MicroopKind.OR_R, [Operand.reg(t2), Operand.reg(t1)]))
    mops.append(Microop(MicroopKind.SHR_R, [Operand.reg(t2), Operand.imm(63)]))
    mops.append(Microop(MicroopKind.LOAD_IMM, [Operand.reg(t1), Operand.imm(0)]))
    mops.append(Microop(MicroopKind.SUB_R, [Operand.reg(t1), Operand.reg(t2)]))
    # L = zero_extend32(low32(v64)); dst = L ^ ((L ^ 0x80000000) & mask)
    mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(t2), Operand.reg(dst)]))
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(t2), Operand.imm(0xFFFFFFFF)]))
    mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(dst), Operand.reg(t2)]))
    mops.append(Microop(MicroopKind.XOR_R, [Operand.reg(t2), Operand.imm(0x80000000)]))
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(t2), Operand.reg(t1)]))
    mops.append(Microop(MicroopKind.XOR_R, [Operand.reg(dst), Operand.reg(t2)]))


# Marker comment on synthetic CMP_R microops that only model architectural
# condition flags after a non-CMP ALU instruction. The MicroopInterpreter
# updates its flag state only in CMP_R/TEST_R/FCMP, so the lifter inserts one
# of these after every ALU operation; a post-lift dead-flag pass removes them
# when no BR_IF can observe the flags.
_SYNTH_FLAGS_COMMENT = "flags:alu"


def _emit_alu_flags_cmp(mops: List[Microop], reg: PhysReg, width: int) -> None:
    mops.append(Microop(
        MicroopKind.CMP_R,
        [Operand.reg(reg), Operand.imm(0), Operand.imm(width)],
        _SYNTH_FLAGS_COMMENT,
    ))


def _emit_neg_flags(mops: List[Microop], original: PhysReg, width: int) -> None:
    """NEG flags are those of zero minus the original operand."""
    zero = _SCRATCH_TMP1
    mops.append(Microop(MicroopKind.LOAD_IMM, [Operand.reg(zero), Operand.imm(0)]))
    mops.append(Microop(MicroopKind.CMP_R, [
        Operand.reg(zero), Operand.reg(original), Operand.imm(width),
    ]))


_FLAG_SETTER_KINDS = frozenset({
    MicroopKind.CMP_R,
    MicroopKind.TEST_R,
    MicroopKind.FCMP,
})

_FLAG_PATH_BARRIER_KINDS = frozenset({
    MicroopKind.CALL_DIRECT,
    MicroopKind.CALL_INDIRECT,
    MicroopKind.SYSCALL,
    MicroopKind.BR_TABLE,
    MicroopKind.TRAP,
    MicroopKind.BRK,
})


def _alu_flags_are_dead(mops: List[Microop], start: int, cache: dict[int, bool]) -> bool:
    """Classify a flag path, caching shared successor tails in linear time."""
    path: set[int] = set()
    i = start
    n = len(mops)
    result = False
    while 0 <= i < n:
        if i in cache:
            result = cache[i]
            break
        if i in path:
            # A flag-neutral cycle cannot observe flags.
            result = True
            break
        path.add(i)
        mop = mops[i]
        k = mop.kind
        if k == MicroopKind.BR_IF or k in _FLAG_PATH_BARRIER_KINDS:
            result = False
            break
        if k in _FLAG_SETTER_KINDS or (k == MicroopKind.ADD_R and len(mop.operands) == 3):
            result = True
            break
        if (
            k in (MicroopKind.SHL_R, MicroopKind.SHR_R, MicroopKind.SAR_R)
            and len(mop.operands) == 3
            and mop.operands[1].tag == "imm"
            and mop.operands[2].tag == "imm"
        ):
            w = int(mop.operands[2].value)
            if w in (1, 2, 4, 8):
                eff = int(mop.operands[1].value) & (0x3F if w == 8 else 0x1F)
                if eff != 0:
                    result = True
                    break
        # RET can expose flags to a caller in the interpreter.
        if k == MicroopKind.RET:
            break
        if k == MicroopKind.BR:
            if not mop.operands or not isinstance(mop.operands[0].value, int):
                result = False
                break
            i = mop.operands[0].value
            if not 0 <= i <= n:
                result = False
                break
            continue
        i += 1
    for idx in path:
        cache[idx] = result
    return result


def _prune_dead_alu_flag_cmps(mops: List[Microop]) -> List[Microop]:
    """Drop synthetic post-ALU CMP_R flag models when no BR_IF can observe them."""
    dead_cache: dict[int, bool] = {}
    drop = [
        i for i, mop in enumerate(mops)
        if mop.kind == MicroopKind.CMP_R
        and mop.comment == _SYNTH_FLAGS_COMMENT
        and _alu_flags_are_dead(mops, i + 1, dead_cache)
    ]
    if not drop:
        return mops
    drop_set = set(drop)
    old_to_new: List[int] = [0] * (len(mops) + 1)
    new_idx = 0
    for i in range(len(mops)):
        old_to_new[i] = new_idx
        if i not in drop_set:
            new_idx += 1
    old_to_new[len(mops)] = new_idx
    out: List[Microop] = []
    for i, mop in enumerate(mops):
        if i in drop_set:
            continue
        if any(op.tag == "label" for op in mop.operands):
            ops = [
                Operand.label(old_to_new[op.value]) if op.tag == "label" else op
                for op in mop.operands
            ]
            out.append(Microop(mop.kind, ops, mop.comment, segment=mop.segment))
        else:
            out.append(mop)
    return out


def _emit_sext_width(mops: List[Microop], reg: PhysReg, bits: int, to_width: int) -> None:
    """Sign-extend a `bits`-wide low field in reg to 32 or 64 bits."""
    sign = 1 << (bits - 1)
    mask = (1 << bits) - 1
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(reg), Operand.imm(mask)]))
    mops.append(Microop(MicroopKind.XOR_R, [Operand.reg(reg), Operand.imm(sign)]))
    mops.append(Microop(MicroopKind.SUB_R, [Operand.reg(reg), Operand.imm(sign)]))
    if to_width == 32:
        _emit_zext32(mops, reg)


def _decode_byte_reg(field: int, has_rex: bool, rex_ext: int) -> Tuple[PhysReg, bool]:
    """Decode an r8 register field to (base GPR, is_high_byte).

    Without REX, encodings 4..7 select AH/CH/DH/BH (high byte of RAX..RBX);
    with any REX prefix they select SPL/BPL/SIL/DIL (low byte of RSP..RDI or
    extended R8..R15). Never alias high bytes onto the low byte of RSP..RDI.
    """
    if not has_rex and field >= 4:
        return _GPRS[field - 4], True
    return _GPRS[field | (rex_ext << 3)], False


def _emit_read_byte_reg(mops: List[Microop], dst: PhysReg, src: PhysReg, high: bool) -> None:
    """Extract low/high byte of src into dst (dst must not alias src if high)."""
    mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(dst), Operand.reg(src)]))
    if high:
        mops.append(Microop(MicroopKind.SHR_R, [Operand.reg(dst), Operand.imm(8)]))
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(dst), Operand.imm(0xFF)]))


def _emit_set_low_byte_reg(mops: List[Microop], dst: PhysReg, low_src: PhysReg) -> None:
    """Write low 8 bits of dst from masked low_src, preserving dst[63:8]."""
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(dst), Operand.imm(-256)]))
    mops.append(Microop(MicroopKind.OR_R, [Operand.reg(dst), Operand.reg(low_src)]))


def _emit_write_byte_reg(mops: List[Microop], dst: PhysReg, high: bool, low_src: PhysReg) -> None:
    """Write low_src[7:0] into byte 0 (AL/...) or byte 1 (AH/...) of dst, preserving other bits."""
    if not high:
        _emit_set_low_byte_reg(mops, dst, low_src)
        return
    tmp = _SCRATCH_TMP2 if low_src == _SCRATCH_TMP1 else _SCRATCH_TMP1
    mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(tmp), Operand.reg(low_src)]))
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(tmp), Operand.imm(0xFF)]))
    mops.append(Microop(MicroopKind.SHL_R, [Operand.reg(tmp), Operand.imm(8)]))
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(dst), Operand.imm(-65281)]))
    mops.append(Microop(MicroopKind.OR_R, [Operand.reg(dst), Operand.reg(tmp)]))


def _emit_mov_byte_reg(
    mops: List[Microop], dst: PhysReg, dst_high: bool, src: PhysReg, src_high: bool,
) -> None:
    if dst == src and dst_high == src_high:
        return
    tmp = _SCRATCH_TMP1
    _emit_read_byte_reg(mops, tmp, src, src_high)
    _emit_write_byte_reg(mops, dst, dst_high, tmp)


def _emit_mov_byte_imm_reg(mops: List[Microop], dst: PhysReg, high: bool, imm8: int) -> None:
    if high:
        mops.append(Microop(MicroopKind.AND_R, [Operand.reg(dst), Operand.imm(-65281)]))
        if imm8 & 0xFF:
            mops.append(Microop(MicroopKind.OR_R, [Operand.reg(dst), Operand.imm((imm8 & 0xFF) << 8)]))
        return
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(dst), Operand.imm(-256)]))
    if imm8 & 0xFF:
        mops.append(Microop(MicroopKind.OR_R, [Operand.reg(dst), Operand.imm(imm8 & 0xFF)]))


def _emit_set_low_word_reg(mops: List[Microop], dst: PhysReg, low_src: PhysReg) -> None:
    """Write low 16 bits of dst from masked low_src, preserving dst[63:16]."""
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(dst), Operand.imm(-65536)]))
    mops.append(Microop(MicroopKind.OR_R, [Operand.reg(dst), Operand.reg(low_src)]))


def _emit_mov_word_reg(mops: List[Microop], dst: PhysReg, src: PhysReg) -> None:
    if dst == src:
        return
    tmp = _SCRATCH_TMP1
    mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(tmp), Operand.reg(src)]))
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(tmp), Operand.imm(0xFFFF)]))
    _emit_set_low_word_reg(mops, dst, tmp)


def _emit_mov_word_imm_reg(mops: List[Microop], dst: PhysReg, imm16: int) -> None:
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(dst), Operand.imm(-65536)]))
    if imm16 & 0xFFFF:
        mops.append(Microop(MicroopKind.OR_R, [Operand.reg(dst), Operand.imm(imm16 & 0xFFFF)]))


def _emit_word_alu_reg(mops: List[Microop], kind: MicroopKind, dst: PhysReg, src: PhysReg) -> None:
    """Word-wide ALU/CMP r/m16, r16 with destination in a GPR (upper 48 bits preserved)."""
    t1, t2 = _SCRATCH_TMP1, _SCRATCH_TMP2
    mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(t1), Operand.reg(dst)]))
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(t1), Operand.imm(0xFFFF)]))
    mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(t2), Operand.reg(src)]))
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(t2), Operand.imm(0xFFFF)]))
    if kind == MicroopKind.CMP_R:
        mops.append(Microop(kind, [Operand.reg(t1), Operand.reg(t2), Operand.imm(16)]))
        return
    if kind == MicroopKind.TEST_R:
        mops.append(Microop(kind, [Operand.reg(t1), Operand.reg(t2), Operand.imm(16)]))
        return
    mops.append(Microop(kind, [Operand.reg(t1), Operand.reg(t2)]))
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(t1), Operand.imm(0xFFFF)]))
    _emit_set_low_word_reg(mops, dst, t1)
    _emit_alu_flags_cmp(mops, t1, 16)


def _emit_word_alu_imm_reg(mops: List[Microop], kind: MicroopKind, dst: PhysReg, imm16: int) -> None:
    t1 = _SCRATCH_TMP1
    mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(t1), Operand.reg(dst)]))
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(t1), Operand.imm(0xFFFF)]))
    if kind == MicroopKind.CMP_R:
        mops.append(Microop(kind, [Operand.reg(t1), Operand.imm(imm16), Operand.imm(16)]))
        return
    if kind == MicroopKind.TEST_R:
        mops.append(Microop(kind, [Operand.reg(t1), Operand.imm(imm16), Operand.imm(16)]))
        return
    mops.append(Microop(kind, [Operand.reg(t1), Operand.imm(imm16)]))
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(t1), Operand.imm(0xFFFF)]))
    _emit_set_low_word_reg(mops, dst, t1)
    _emit_alu_flags_cmp(mops, t1, 16)


def _emit_word_alu_mem(
    mops: List[Microop], kind: MicroopKind, base: PhysReg, disp: int,
    src_reg: Optional[PhysReg], imm16: Optional[int],
) -> None:
    """Word ALU/TEST/CMP with a memory r/m16 operand."""
    t1, t2 = _SCRATCH_TMP1, _SCRATCH_TMP2
    if src_reg is not None:
        mops.append(Microop(MicroopKind.LOAD_R, [Operand.reg(t1), Operand.mem(base, disp), Operand.imm(2)]))
        mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(t2), Operand.reg(src_reg)]))
        mops.append(Microop(MicroopKind.AND_R, [Operand.reg(t2), Operand.imm(0xFFFF)]))
        if kind == MicroopKind.CMP_R:
            mops.append(Microop(kind, [Operand.reg(t1), Operand.reg(t2), Operand.imm(16)]))
            return
        if kind == MicroopKind.TEST_R:
            mops.append(Microop(kind, [Operand.reg(t1), Operand.reg(t2), Operand.imm(16)]))
            return
        mops.append(Microop(kind, [Operand.reg(t1), Operand.reg(t2)]))
    else:
        imm = (imm16 or 0) & 0xFFFF
        mops.append(Microop(MicroopKind.LOAD_R, [Operand.reg(t1), Operand.mem(base, disp), Operand.imm(2)]))
        if kind == MicroopKind.CMP_R:
            mops.append(Microop(kind, [Operand.reg(t1), Operand.imm(imm), Operand.imm(16)]))
            return
        if kind == MicroopKind.TEST_R:
            mops.append(Microop(kind, [Operand.reg(t1), Operand.imm(imm), Operand.imm(16)]))
            return
        mops.append(Microop(kind, [Operand.reg(t1), Operand.imm(imm)]))
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(t1), Operand.imm(0xFFFF)]))
    mops.append(Microop(MicroopKind.STORE_R, [Operand.mem(base, disp), Operand.reg(t1), Operand.imm(2)]))
    _emit_alu_flags_cmp(mops, t1, 16)


def _emit_word_alu_mem_src(
    mops: List[Microop], kind: MicroopKind, dst: PhysReg, base: PhysReg, disp: int,
) -> None:
    """Word-wide ALU/CMP r16, r/m16 where destination is a GPR and source is memory."""
    t1, t2 = _SCRATCH_TMP1, _SCRATCH_TMP2
    mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(t1), Operand.reg(dst)]))
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(t1), Operand.imm(0xFFFF)]))
    mops.append(Microop(MicroopKind.LOAD_R, [Operand.reg(t2), Operand.mem(base, disp), Operand.imm(2)]))
    if kind == MicroopKind.CMP_R:
        mops.append(Microop(kind, [Operand.reg(t1), Operand.reg(t2), Operand.imm(16)]))
        return
    if kind == MicroopKind.TEST_R:
        mops.append(Microop(kind, [Operand.reg(t1), Operand.reg(t2), Operand.imm(16)]))
        return
    mops.append(Microop(kind, [Operand.reg(t1), Operand.reg(t2)]))
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(t1), Operand.imm(0xFFFF)]))
    _emit_set_low_word_reg(mops, dst, t1)
    _emit_alu_flags_cmp(mops, t1, 16)


def _emit_word_incdec(
    mops: List[Microop], delta: int, dst: Optional[PhysReg], base: Optional[PhysReg], disp: int,
) -> None:
    """Word INC/DEC for a GPR or memory operand with 16-bit flags."""
    t1 = _SCRATCH_TMP1
    kind = MicroopKind.ADD_R if delta > 0 else MicroopKind.SUB_R
    mag = 1
    if dst is not None:
        mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(t1), Operand.reg(dst)]))
        mops.append(Microop(MicroopKind.AND_R, [Operand.reg(t1), Operand.imm(0xFFFF)]))
        mops.append(Microop(kind, [Operand.reg(t1), Operand.imm(mag)]))
        mops.append(Microop(MicroopKind.AND_R, [Operand.reg(t1), Operand.imm(0xFFFF)]))
        _emit_set_low_word_reg(mops, dst, t1)
        _emit_alu_flags_cmp(mops, t1, 16)
    else:
        assert base is not None
        mops.append(Microop(MicroopKind.LOAD_R, [Operand.reg(t1), Operand.mem(base, disp), Operand.imm(2)]))
        mops.append(Microop(kind, [Operand.reg(t1), Operand.imm(mag)]))
        mops.append(Microop(MicroopKind.AND_R, [Operand.reg(t1), Operand.imm(0xFFFF)]))
        mops.append(Microop(MicroopKind.STORE_R, [Operand.mem(base, disp), Operand.reg(t1), Operand.imm(2)]))
        _emit_alu_flags_cmp(mops, t1, 16)


def _emit_byte_alu_reg(
    mops: List[Microop], kind: MicroopKind,
    dst: PhysReg, dst_high: bool, src: PhysReg, src_high: bool,
) -> None:
    """Byte-wide ALU r/m8, r8 with destination in a GPR (upper 56 bits preserved)."""
    t1, t2 = _SCRATCH_TMP1, _SCRATCH_TMP2
    _emit_read_byte_reg(mops, t1, dst, dst_high)
    _emit_read_byte_reg(mops, t2, src, src_high)
    if kind == MicroopKind.CMP_R:
        mops.append(Microop(kind, [Operand.reg(t1), Operand.reg(t2), Operand.imm(8)]))
        return
    mops.append(Microop(kind, [Operand.reg(t1), Operand.reg(t2)]))
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(t1), Operand.imm(0xFF)]))
    _emit_write_byte_reg(mops, dst, dst_high, t1)
    _emit_alu_flags_cmp(mops, t1, 8)


def _emit_byte_alu_imm_reg(
    mops: List[Microop], kind: MicroopKind, dst: PhysReg, dst_high: bool, imm8: int,
) -> None:
    t1 = _SCRATCH_TMP1
    imm = imm8 & 0xFF
    _emit_read_byte_reg(mops, t1, dst, dst_high)
    if kind == MicroopKind.CMP_R:
        mops.append(Microop(kind, [Operand.reg(t1), Operand.imm(imm), Operand.imm(8)]))
        return
    mops.append(Microop(kind, [Operand.reg(t1), Operand.imm(imm)]))
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(t1), Operand.imm(0xFF)]))
    _emit_write_byte_reg(mops, dst, dst_high, t1)
    _emit_alu_flags_cmp(mops, t1, 8)


def _emit_byte_alu_mem(
    mops: List[Microop], kind: MicroopKind, base: PhysReg, disp: int,
    src_reg: Optional[PhysReg], imm8: Optional[int], src_high: bool = False,
) -> None:
    """Byte ALU/TEST with a memory operand (source is either r8 or imm8)."""
    t1, t2 = _SCRATCH_TMP1, _SCRATCH_TMP2
    if src_reg is not None:
        mops.append(Microop(MicroopKind.LOAD_BYTE_R, [Operand.reg(t1), Operand.mem(base, disp)]))
        _emit_read_byte_reg(mops, t2, src_reg, src_high)
        if kind == MicroopKind.CMP_R:
            mops.append(Microop(kind, [Operand.reg(t1), Operand.reg(t2), Operand.imm(8)]))
            return
        if kind == MicroopKind.TEST_R:
            mops.append(Microop(kind, [Operand.reg(t1), Operand.reg(t2), Operand.imm(8)]))
            return
        mops.append(Microop(kind, [Operand.reg(t1), Operand.reg(t2)]))
    else:
        imm = (imm8 or 0) & 0xFF
        mops.append(Microop(MicroopKind.LOAD_BYTE_R, [Operand.reg(t1), Operand.mem(base, disp)]))
        if kind == MicroopKind.CMP_R:
            mops.append(Microop(kind, [Operand.reg(t1), Operand.imm(imm), Operand.imm(8)]))
            return
        if kind == MicroopKind.TEST_R:
            mops.append(Microop(kind, [Operand.reg(t1), Operand.imm(imm), Operand.imm(8)]))
            return
        mops.append(Microop(kind, [Operand.reg(t1), Operand.imm(imm)]))
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(t1), Operand.imm(0xFF)]))
    mops.append(Microop(MicroopKind.STORE_BYTE_R, [Operand.mem(base, disp), Operand.reg(t1)]))
    _emit_alu_flags_cmp(mops, t1, 8)


def _emit_byte_alu_mem_src(
    mops: List[Microop], kind: MicroopKind, dst: PhysReg, dst_high: bool, base: PhysReg, disp: int,
) -> None:
    """Byte-wide ALU r8, r/m8 where destination is a GPR and source is memory."""
    t1, t2 = _SCRATCH_TMP1, _SCRATCH_TMP2
    _emit_read_byte_reg(mops, t1, dst, dst_high)
    mops.append(Microop(MicroopKind.LOAD_BYTE_R, [Operand.reg(t2), Operand.mem(base, disp)]))
    if kind == MicroopKind.CMP_R:
        mops.append(Microop(kind, [Operand.reg(t1), Operand.reg(t2), Operand.imm(8)]))
        return
    mops.append(Microop(kind, [Operand.reg(t1), Operand.reg(t2)]))
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(t1), Operand.imm(0xFF)]))
    _emit_write_byte_reg(mops, dst, dst_high, t1)
    _emit_alu_flags_cmp(mops, t1, 8)


def _emit_bit_scan(
    mops: List[Microop], dst: PhysReg, src: PhysReg, width: int,
    trailing: bool, bsr_style: bool, count_flags: bool,
) -> None:
    """Emit BSF/BSR/TZCNT/LZCNT (src already loaded/masked; dst gets bit index)."""
    t1, t2 = src, _SCRATCH_TMP2
    mops.append(Microop(MicroopKind.LOAD_IMM, [Operand.reg(t2), Operand.imm(0)]))
    _emit_alu_flags_cmp(mops, t1, width)
    br_zero_idx = len(mops)
    mops.append(Microop(MicroopKind.BR_IF, [Operand.label(0), Operand.cond(CC_EQ)]))
    loop_idx = len(mops)
    if trailing:
        mops.append(Microop(MicroopKind.TEST_R, [Operand.reg(t1), Operand.imm(1), Operand.imm(8)]))
        br_done_idx = len(mops)
        mops.append(Microop(MicroopKind.BR_IF, [Operand.label(0), Operand.cond(CC_NE)]))
        mops.append(Microop(MicroopKind.SHR_R, [Operand.reg(t1), Operand.imm(1)]))
    else:
        _emit_alu_flags_cmp(mops, t1, width)
        br_done_idx = len(mops)
        mops.append(Microop(MicroopKind.BR_IF, [Operand.label(0), Operand.cond(CC_LT)]))
        mops.append(Microop(MicroopKind.SHL_R, [Operand.reg(t1), Operand.imm(1)]))
    mops.append(Microop(MicroopKind.ADD_R, [Operand.reg(t2), Operand.imm(1)]))
    mops.append(Microop(MicroopKind.BR, [Operand.label(loop_idx)]))
    zero_idx = len(mops)
    mops.append(Microop(MicroopKind.LOAD_IMM, [Operand.reg(t2), Operand.imm(width)]))
    done_idx = len(mops)
    mops[br_zero_idx].operands[0] = Operand.label(zero_idx)
    mops[br_done_idx].operands[0] = Operand.label(done_idx)
    if bsr_style:
        mops.append(Microop(MicroopKind.LOAD_IMM, [Operand.reg(t1), Operand.imm(width - 1)]))
        mops.append(Microop(MicroopKind.SUB_R, [Operand.reg(t1), Operand.reg(t2)]))
        mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(dst), Operand.reg(t1)]))
    else:
        mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(dst), Operand.reg(t2)]))
    if width == 32:
        _emit_zext32(mops, dst)
    # The loop changes flags. Restore the flags defined by the instruction.
    # For BSF/BSR only ZF is defined, and the count equals width on zero input.
    if not count_flags:
        mops.append(Microop(MicroopKind.CMP_R, [
            Operand.reg(t2), Operand.imm(width), Operand.imm(64),
        ]))
        return
    # TZCNT/LZCNT define CF for zero input and ZF for a zero result.
    # Encode those two flags with comparisons on a scratch register.
    mops.append(Microop(MicroopKind.CMP_R, [Operand.reg(t2), Operand.imm(width), Operand.imm(64)]))
    zero_input = len(mops)
    mops.append(Microop(MicroopKind.BR_IF, [Operand.label(0), Operand.cond(CC_EQ)]))
    mops.append(Microop(MicroopKind.CMP_R, [Operand.reg(t2), Operand.imm(0), Operand.imm(64)]))
    zero_result = len(mops)
    mops.append(Microop(MicroopKind.BR_IF, [Operand.label(0), Operand.cond(CC_EQ)]))
    mops.append(Microop(MicroopKind.LOAD_IMM, [Operand.reg(t1), Operand.imm(1)]))
    mops.append(Microop(MicroopKind.CMP_R, [Operand.reg(t1), Operand.imm(0), Operand.imm(64)]))
    done = len(mops)
    mops.append(Microop(MicroopKind.BR, [Operand.label(0)]))
    mops[zero_result].operands[0] = Operand.label(len(mops))
    mops.append(Microop(MicroopKind.LOAD_IMM, [Operand.reg(t1), Operand.imm(0)]))
    mops.append(Microop(MicroopKind.CMP_R, [Operand.reg(t1), Operand.imm(0), Operand.imm(64)]))
    result_done = len(mops)
    mops.append(Microop(MicroopKind.BR, [Operand.label(0)]))
    mops[zero_input].operands[0] = Operand.label(len(mops))
    mops.append(Microop(MicroopKind.LOAD_IMM, [Operand.reg(t1), Operand.imm(0)]))
    mops.append(Microop(MicroopKind.CMP_R, [Operand.reg(t1), Operand.imm(1), Operand.imm(64)]))
    mops[done].operands[0] = Operand.label(len(mops))
    mops[result_done].operands[0] = Operand.label(len(mops))


def _emit_bswap(mops: List[Microop], dst: PhysReg, width: int) -> None:
    """Byte-reverse dst (32 or 64 bit), using only existing microops."""
    a, b = _SCRATCH_TMP1, _SCRATCH_TMP2
    if width == 32:
        mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(a), Operand.reg(dst)]))
        mops.append(Microop(MicroopKind.AND_R, [Operand.reg(a), Operand.imm(0xFF)]))
        mops.append(Microop(MicroopKind.SHL_R, [Operand.reg(a), Operand.imm(24)]))
        mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(b), Operand.reg(dst)]))
        mops.append(Microop(MicroopKind.AND_R, [Operand.reg(b), Operand.imm(0xFF00)]))
        mops.append(Microop(MicroopKind.SHL_R, [Operand.reg(b), Operand.imm(8)]))
        mops.append(Microop(MicroopKind.OR_R, [Operand.reg(a), Operand.reg(b)]))
        mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(b), Operand.reg(dst)]))
        mops.append(Microop(MicroopKind.AND_R, [Operand.reg(b), Operand.imm(0xFF0000)]))
        mops.append(Microop(MicroopKind.SHR_R, [Operand.reg(b), Operand.imm(8)]))
        mops.append(Microop(MicroopKind.OR_R, [Operand.reg(a), Operand.reg(b)]))
        mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(b), Operand.reg(dst)]))
        mops.append(Microop(MicroopKind.SHR_R, [Operand.reg(b), Operand.imm(24)]))
        mops.append(Microop(MicroopKind.AND_R, [Operand.reg(b), Operand.imm(0xFF)]))
        mops.append(Microop(MicroopKind.OR_R, [Operand.reg(a), Operand.reg(b)]))
        mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(dst), Operand.reg(a)]))
        _emit_zext32(mops, dst)
        return
    # 64-bit: byte-pair swap, 16-bit half swap, then 32-bit half swap.
    mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(a), Operand.reg(dst)]))
    mops.append(Microop(MicroopKind.LOAD_IMM, [Operand.reg(b), Operand.imm(0x00FF00FF00FF00FF)]))
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(a), Operand.reg(b)]))
    mops.append(Microop(MicroopKind.SHL_R, [Operand.reg(a), Operand.imm(8)]))
    mops.append(Microop(MicroopKind.SHR_R, [Operand.reg(dst), Operand.imm(8)]))
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(dst), Operand.reg(b)]))
    mops.append(Microop(MicroopKind.OR_R, [Operand.reg(a), Operand.reg(dst)]))
    mops.append(Microop(MicroopKind.LOAD_IMM, [Operand.reg(b), Operand.imm(0x0000FFFF0000FFFF)]))
    mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(dst), Operand.reg(a)]))
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(dst), Operand.reg(b)]))
    mops.append(Microop(MicroopKind.SHL_R, [Operand.reg(dst), Operand.imm(16)]))
    mops.append(Microop(MicroopKind.SHR_R, [Operand.reg(a), Operand.imm(16)]))
    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(a), Operand.reg(b)]))
    mops.append(Microop(MicroopKind.OR_R, [Operand.reg(dst), Operand.reg(a)]))
    mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(a), Operand.reg(dst)]))
    mops.append(Microop(MicroopKind.SHR_R, [Operand.reg(a), Operand.imm(32)]))
    mops.append(Microop(MicroopKind.SHL_R, [Operand.reg(dst), Operand.imm(32)]))
    mops.append(Microop(MicroopKind.OR_R, [Operand.reg(dst), Operand.reg(a)]))


def _emit_mem_addr_begin(
    mops: List[Microop],
    base: Optional[PhysReg],
    index: Optional[PhysReg],
    scale: int,
    disp: int,
) -> Tuple[PhysReg, int]:
    """Prepare a (base, disp) pair for LOAD_R/STORE_R, materializing SIB/disp32 into _SCRATCH_ADDR."""
    if index is None and base is not None:
        return base, disp
    _emit_addr_calc(mops, _SCRATCH_ADDR, base, index, scale, disp)
    return _SCRATCH_ADDR, 0


def _load_mem_ops(dst: PhysReg, base: PhysReg, disp: int, width_bytes: int) -> List[Operand]:
    """Build LOAD_R operands, tagging 32-bit (4-byte) loads explicitly."""
    ops = [Operand.reg(dst), Operand.mem(base, disp)]
    if width_bytes == 4:
        ops.append(Operand.imm(4))
    return ops


def _checked_mem_rmw_addr(
    mops: List[Microop],
    base: Optional[PhysReg],
    index: Optional[PhysReg],
    scale: int,
    disp: int,
    fn_name: str,
    insn_off: int,
    mnem: str,
) -> Tuple[PhysReg, int]:
    """Prepare a flag-inert (base, disp) for memory-destination shift RMW.

    Indexed SIB lowering uses flag-clobbering SHL/ADD in `_emit_addr_calc`,
    which would corrupt the count==0 flag preservation required by shifts and
    the flag-inert rotate boundary. Keep indexed SIB fail-closed; base+disp,
    RIP/absolute (LOAD_IMM/LEA only) remain flag-inert.
    """
    if index is not None:
        raise ElfLiftError(
            f"{fn_name}+0x{insn_off:x}: indexed SIB memory operand in {mnem} "
            f"unsupported fail-closed"
        )
    return _emit_mem_addr_begin(mops, base, index, scale, disp)


def _emit_mem_shift_rotate(
    mops: List[Microop],
    kind: MicroopKind,
    eff_base: PhysReg,
    eff_disp: int,
    count_op: Operand,
    width_bytes: int,
) -> None:
    """Lower memory-destination rotate/shift via LOAD -> op -> STORE (GPR18)."""
    tmp = _SCRATCH_TMP1
    if width_bytes == 1:
        mops.append(Microop(
            MicroopKind.LOAD_BYTE_R,
            [Operand.reg(tmp), Operand.mem(eff_base, eff_disp)],
        ))
        mops.append(Microop(kind, [
            Operand.reg(tmp), count_op, Operand.imm(1),
        ]))
        mops.append(Microop(
            MicroopKind.STORE_BYTE_R,
            [Operand.mem(eff_base, eff_disp), Operand.reg(tmp)],
        ))
        return
    mops.append(Microop(MicroopKind.LOAD_R, [
        Operand.reg(tmp), Operand.mem(eff_base, eff_disp),
        Operand.imm(width_bytes),
    ]))
    mops.append(Microop(kind, [
        Operand.reg(tmp), count_op, Operand.imm(width_bytes),
    ]))
    mops.append(Microop(MicroopKind.STORE_R, [
        Operand.mem(eff_base, eff_disp), Operand.reg(tmp),
        Operand.imm(width_bytes),
    ]))


def _emit_mem_double_shift(
    mops: List[Microop],
    kind: MicroopKind,
    eff_base: PhysReg,
    eff_disp: int,
    src: PhysReg,
    count_op: Operand,
    width_bytes: int,
) -> None:
    """Lower memory-destination SHLD/SHRD via LOAD -> SHLD/SHRD -> STORE."""
    tmp = _SCRATCH_TMP1
    mops.append(Microop(MicroopKind.LOAD_R, [
        Operand.reg(tmp), Operand.mem(eff_base, eff_disp),
        Operand.imm(width_bytes),
    ]))
    mops.append(Microop(kind, [
        Operand.reg(tmp), Operand.reg(src), count_op,
        Operand.imm(width_bytes),
    ]))
    mops.append(Microop(MicroopKind.STORE_R, [
        Operand.mem(eff_base, eff_disp), Operand.reg(tmp),
        Operand.imm(width_bytes),
    ]))


def _emit_mem_bit_test(
    mops: List[Microop],
    kind: MicroopKind,
    eff_base: PhysReg,
    eff_disp: int,
    bit_op: Operand,
    width_bytes: int,
) -> None:
    """Lower memory-destination BT/BTS/BTR/BTC via LOAD -> bitop -> STORE.

    Register bit offsets use x86-64 signed bit-string addressing:
    address += floor(signed_bit_offset / bits_per_word) * width_bytes.
    GPR16 holds the adjusted address, GPR17 the signed byte offset, and GPR18
    the loaded word; all inserted preparation ops are flag-inert in MOM and
    preserve aliased base/bit-index registers. GPR20 stays untouched.
    """
    if bit_op.tag == "reg":
        offset = _SCRATCH_VAL
        mops.append(Microop(MicroopKind.MOV_R, [
            Operand.reg(offset), Operand.reg(bit_op.value),
        ]))
        if width_bytes == 4:
            # m32 register bit offsets use the signed low 32 bits.
            _emit_sext32(mops, offset)
        mops.append(Microop(MicroopKind.SAR_R, [
            Operand.reg(offset), Operand.imm(5 if width_bytes == 4 else 6),
        ]))
        mops.append(Microop(MicroopKind.SHL_R, [
            Operand.reg(offset), Operand.imm(2 if width_bytes == 4 else 3),
        ]))
        addr = _SCRATCH_ADDR
        if eff_base == addr:
            mops.append(Microop(MicroopKind.ADD_R, [
                Operand.reg(addr), Operand.reg(offset),
            ]))
        else:
            mops.append(Microop(MicroopKind.MOV_R, [
                Operand.reg(addr), Operand.reg(eff_base),
            ]))
            mops.append(Microop(MicroopKind.ADD_R, [
                Operand.reg(addr), Operand.reg(offset),
            ]))
        eff_base = addr
    tmp = _SCRATCH_TMP1
    mops.append(Microop(MicroopKind.LOAD_R, [
        Operand.reg(tmp), Operand.mem(eff_base, eff_disp),
        Operand.imm(width_bytes),
    ]))
    mops.append(Microop(kind, [
        Operand.reg(tmp), bit_op, Operand.imm(width_bytes),
    ]))
    if kind is not MicroopKind.BT_R:
        mops.append(Microop(MicroopKind.STORE_R, [
            Operand.mem(eff_base, eff_disp), Operand.reg(tmp),
            Operand.imm(width_bytes),
        ]))


# Placeholder XMM index for scalar f64 memory temporaries. Selected after the
# full function decode to an architectural XMM0..15 not referenced by any
# instruction in the lifted function (fail-closed if all 16 are referenced).
_XMM_TEMP_PLACEHOLDER = PhysReg(RegClass.XMM, 16)


def _xmm_temp_candidates(target: Target, fn_name: str) -> Tuple[int, ...]:
    """Return the ABI-volatile XMM indices allowed for scalar f64 memory temporaries.

    Windows x64 marks XMM6..XMM15 nonvolatile; lifting Windows-target code must
    only temporarily use volatile XMM0..XMM5 and fail closed if all six are
    referenced. SysV x86-64 makes all XMM0..XMM15 caller-saved/volatile.
    """
    if target is Target.X86_64Linux:
        return tuple(range(16))
    if target is Target.X86_64Windows:
        return tuple(range(6))
    raise ElfLiftError(
        f"{fn_name}: unsupported target {target!r} for scalar f64 XMM temporary selection"
    )


def _resolve_xmm_temp_placeholders(
    mops: List[Microop],
    fn_name: str,
    target: Target,
    off_to_mop: Dict[int, int],
    branch_fixups: List[Tuple[int, int, int, int]],
) -> Tuple[List[Microop], Dict[int, int], List[Tuple[int, int, int, int]]]:
    """Resolve scalar f64 memory temp placeholders.

    Normal path: lowest unused ABI-volatile XMM (Win64 0..5; SysV 0..15).
    Win64 fallback when all XMM0..5 are referenced: spill/restore a volatile
    tmp_x low-64 via dedicated GPR20 scratch (never XMM6..15) and remap mop
    indices, off_to_mop, labels, and branch fixups when inserting save/restore.
    SysV all-XMM0..15 exhaustion remains fail-closed.
    """
    placeholder_idx = _XMM_TEMP_PLACEHOLDER.idx

    def _is_placeholder(op: Operand) -> bool:
        return (
            op.tag == "reg"
            and isinstance(op.value, PhysReg)
            and op.value.cls == RegClass.XMM
            and op.value.idx == placeholder_idx
        )

    used_xmm: set = set()
    placeholder_count = 0
    for mop in mops:
        for op in mop.operands:
            if (
                op.tag == "reg"
                and isinstance(op.value, PhysReg)
                and op.value.cls == RegClass.XMM
            ):
                idx = op.value.idx
                if idx == placeholder_idx:
                    placeholder_count += 1
                elif 0 <= idx < len(_XMMS):
                    used_xmm.add(idx)
    if placeholder_count == 0:
        return mops, off_to_mop, branch_fixups

    sites: List[Tuple[int, int, int, Optional[int]]] = []
    for i, mop in enumerate(mops):
        if mop.kind is not MicroopKind.MOVQ_TO_XMM or not mop.operands or not _is_placeholder(mop.operands[0]):
            continue
        if i < 1 or i + 1 >= len(mops):
            raise ElfLiftError(f"{fn_name}: malformed scalar f64 XMM temp sequence")
        if mops[i - 1].kind is not MicroopKind.LOAD_R:
            raise ElfLiftError(f"{fn_name}: malformed scalar f64 XMM temp load sequence")
        fop = mops[i + 1]
        if sum(1 for op in fop.operands if _is_placeholder(op)) != 1:
            raise ElfLiftError(f"{fn_name}: malformed scalar f64 XMM temp FP sequence")
        dst_x_idx: Optional[int] = None
        if fop.operands and fop.operands[0].tag == "reg":
            v = fop.operands[0].value
            if isinstance(v, PhysReg) and v.cls == RegClass.XMM:
                dst_x_idx = v.idx
        sites.append((i - 1, i, i + 1, dst_x_idx))
    if placeholder_count != 2 * len(sites):
        raise ElfLiftError(f"{fn_name}: unexpected scalar f64 XMM temp placeholder layout")

    candidates = _xmm_temp_candidates(target, fn_name)
    free_idx = next((i for i in candidates if i not in used_xmm), None)
    if free_idx is not None:
        temp_reg = _XMMS[free_idx]
        resolved: List[Microop] = []
        for mop in mops:
            if any(_is_placeholder(op) for op in mop.operands):
                new_ops = [
                    Operand.reg(temp_reg) if _is_placeholder(op) else op
                    for op in mop.operands
                ]
                resolved.append(Microop(mop.kind, new_ops, mop.comment, mop.segment))
            else:
                resolved.append(mop)
        return resolved, off_to_mop, branch_fixups

    if target is not Target.X86_64Windows:
        raise ElfLiftError(
            f"{fn_name}: no unused XMM register available for scalar f64 memory temporary "
            f"(all XMM0..XMM15 are referenced); fail-closed"
        )

    # Win64-only spill fallback: tmp_x is always volatile XMM0..5 (never
    # XMM6..15), saved/restored low-64 via dedicated GPR20 scratch+96.
    insert_before: Dict[int, List[Microop]] = {}
    insert_after: Dict[int, List[Microop]] = {}
    placeholder_repl: Dict[int, PhysReg] = {}
    for load_idx, movq_idx, fop_idx, dst_x_idx in sites:
        if dst_x_idx is None:
            tmp_idx = 0  # CVTTSD2SI r64, m64: no XMM destination
        else:
            tmp_idx = 0 if dst_x_idx != 0 else 1
        if not (0 <= tmp_idx < 6):
            raise ElfLiftError(f"{fn_name}: invalid Win64 volatile XMM temp index {tmp_idx}")
        tmp_reg = _XMMS[tmp_idx]
        if load_idx in insert_before or movq_idx in placeholder_repl or fop_idx in placeholder_repl:
            raise ElfLiftError(f"{fn_name}: overlapping scalar f64 XMM temp sites")
        placeholder_repl[movq_idx] = tmp_reg
        placeholder_repl[fop_idx] = tmp_reg
        insert_before[load_idx] = [Microop(
            MicroopKind.MOVQ_FROM_XMM,
            [Operand.reg(_SCRATCH_SPILL), Operand.reg(tmp_reg)],
        )]
        insert_after[fop_idx] = [Microop(
            MicroopKind.MOVQ_TO_XMM,
            [Operand.reg(tmp_reg), Operand.reg(_SCRATCH_SPILL)],
        )]

    old_to_group_start = [0] * (len(mops) + 1)
    old_to_exact = [0] * len(mops)
    cursor = 0
    for i in range(len(mops)):
        old_to_group_start[i] = cursor
        cursor += len(insert_before.get(i, ()))
        old_to_exact[i] = cursor
        cursor += 1
        cursor += len(insert_after.get(i, ()))
    old_to_group_start[len(mops)] = cursor

    new_mops: List[Microop] = []
    for i, mop in enumerate(mops):
        new_mops.extend(insert_before.get(i, ()))
        new_ops: List[Operand] = []
        for op in mop.operands:
            if _is_placeholder(op):
                repl = placeholder_repl.get(i)
                if repl is None:
                    raise ElfLiftError(f"{fn_name}: unresolved scalar f64 XMM temp placeholder")
                new_ops.append(Operand.reg(repl))
            elif op.tag == "label":
                v = op.value
                if not isinstance(v, int) or not (0 <= v <= len(mops)):
                    raise ElfLiftError(f"{fn_name}: invalid MOM label during XMM spill remap")
                new_ops.append(Operand.label(old_to_group_start[v]))
            else:
                new_ops.append(op)
        new_mops.append(Microop(mop.kind, new_ops, mop.comment, mop.segment))
        new_mops.extend(insert_after.get(i, ()))

    new_off_to_mop: Dict[int, int] = {}
    for off, old_idx in off_to_mop.items():
        if not (0 <= old_idx <= len(mops)):
            raise ElfLiftError(f"{fn_name}: invalid instruction mop index during XMM spill remap")
        new_off_to_mop[off] = old_to_group_start[old_idx]
    new_fixups: List[Tuple[int, int, int, int]] = []
    for mop_idx, op_idx, target_off, src_off in branch_fixups:
        if not (0 <= mop_idx < len(mops)):
            raise ElfLiftError(f"{fn_name}: invalid branch mop index during XMM spill remap")
        new_fixups.append((old_to_exact[mop_idx], op_idx, target_off, src_off))
    return new_mops, new_off_to_mop, new_fixups


def lift_function_bytes(
    fn_name: str,
    code: bytes,
    fn_section_offset: int,
    fn_ids_by_name: Dict[str, int],
    fn_ids_by_section_off: Dict[int, int],
    relocs_by_sec_off: Dict[int, ElfReloc],
    data_sym_addrs: Optional[Dict[int, int]] = None,
    code_vaddr_base: Optional[int] = None,
    vaddr_resolver: Optional[Callable[[int], Optional[int]]] = None,
    discovered_calls: Optional[set] = None,
    plt_symbol_by_vaddr: Optional[Dict[int, str]] = None,
    plt_section_ranges: Optional[List[Tuple[int, int, str]]] = None,
    import_got_by_vaddr: Optional[Dict[int, str]] = None,
    readonly_data_ranges: Optional[List[Tuple[int, int, bytes]]] = None,
    switch_code_vaddr_base: Optional[int] = None,
    switch_expansion_budget: Optional[SwitchExpansionBudget] = None,
    relocatable_switch_tables: bool = False,
    target: Target = Target.X86_64Windows,
    source_abi: str = "auto",
) -> MicroopFn:
    """Decode x86-64 machine code for one function into a MOM MicroopFn. Fail-closed.

    `target` controls scalar f64 memory temporary XMM selection. The conservative
    Win64 default (volatile XMM0..XMM5 only) ensures shared callers such as
    pe_lifter.lift_pe32plus_to_mom never clobber nonvolatile XMM6..XMM15;
    lift_elf64_to_mom explicitly passes Target.X86_64Linux for SysV policy
    (all XMM0..XMM15 volatile).
    """
    if source_abi not in ("auto", "mantleos-fat-v1"):
        raise ElfLiftError("unsupported source ABI")
    if source_abi != "auto" and target is not Target.X86_64Linux:
        raise ElfLiftError("MantleOS FAT source ABI requires ELF x86-64")
    mops: List[Microop] = []
    # Map byte offset within `code` -> starting microop index
    off_to_mop: Dict[int, int] = {}
    # Deferred branch fixups: (mop_index, operand_index, target_byte_off, insn_off)
    branch_fixups: List[Tuple[int, int, int, int]] = []
    switch_code_base = (
        switch_code_vaddr_base if switch_code_vaddr_base is not None else code_vaddr_base
    )
    span_tracker = (
        _SwitchSpanTracker()
        if readonly_data_ranges is not None and switch_code_base is not None
        else None
    )
    prev_insn_off: Optional[int] = None
    switch_entries_used = 0

    # Data relocations inside this function -> (reloc type, symbol synthetic
    # addr, addend). Covers RIP-relative PC32 operands and absolute disp32
    # memory bases / immediates referencing data symbols.
    reloc_targets: Dict[int, Tuple[int, int, int]] = {}
    if data_sym_addrs:
        fn_end = fn_section_offset + len(code)
        for rl in relocs_by_sec_off.values():
            if fn_section_offset <= rl.r_offset < fn_end and rl.r_type in (
                R_X86_64_PC32, R_X86_64_PLT32, R_X86_64_32, R_X86_64_32S, R_X86_64_64,
            ):
                sym_addr = data_sym_addrs.get(rl.r_sym)
                if sym_addr is not None:
                    reloc_targets[rl.r_offset - fn_section_offset] = (rl.r_type, sym_addr, rl.r_addend)

    current_segment_base = 0

    def _decode_mem(
        code_pos: int, mod: int, rm: int, rex_b_val: int, rex_x_val: int, insn_off_val: int,
        trailing_len: int = 0,
    ) -> Tuple[Optional[PhysReg], Optional[PhysReg], int, int, int]:
        return _decode_modrm_mem(
            code, code_pos, mod, rm, rex_b_val, rex_x_val, fn_name, insn_off_val,
            reloc_targets=reloc_targets, trailing_len=trailing_len,
            code_vaddr_base=code_vaddr_base, vaddr_resolver=vaddr_resolver,
            segment_base=current_segment_base,
            import_got_by_vaddr=import_got_by_vaddr,
        )

    def _raise_if_plt_target(target_vaddr: int, insn_off_val: int, mnemonic: str) -> None:
        if plt_symbol_by_vaddr and target_vaddr in plt_symbol_by_vaddr:
            sym = plt_symbol_by_vaddr[target_vaddr]
            raise ElfLiftError(
                f"{fn_name}+0x{insn_off_val:x}: unsupported imported PLT {mnemonic} to '{sym}' "
                f"at 0x{target_vaddr:x} (PLT/GOT imports fail closed)"
            )
        if plt_section_ranges:
            for start, end, secname in plt_section_ranges:
                if start <= target_vaddr < end:
                    raise ElfLiftError(
                        f"{fn_name}+0x{insn_off_val:x}: unsupported imported PLT {mnemonic} "
                        f"at 0x{target_vaddr:x} in {secname} (PLT/GOT imports fail closed)"
                    )

    def _abs_imm(field_pos: int, raw: int, insn_off_val: int) -> int:
        """Apply an absolute data relocation to an immediate field, if present.

        Immediate fields without a relocation are intentionally left raw: a
        linked binary's integer literal and a link-time pointer immediate are
        indistinguishable here, so silently rewriting a matching vaddr would
        miscompile literals. Unrelocated immediate pointer references are a
        documented limitation; address operands resolve via RIP-relative or
        absolute memory forms instead.
        """
        if not data_sym_addrs:
            return raw
        rl = relocs_by_sec_off.get(fn_section_offset + field_pos)
        if rl is None:
            return raw
        if rl.r_type not in (R_X86_64_32, R_X86_64_32S, R_X86_64_64):
            raise ElfLiftError(
                f"{fn_name}+0x{insn_off_val:x}: unsupported immediate relocation type {rl.r_type}"
            )
        sym_addr = data_sym_addrs.get(rl.r_sym)
        if sym_addr is None:
            raise ElfLiftError(
                f"{fn_name}+0x{insn_off_val:x}: unresolved immediate relocation symbol '{rl.sym_name}'"
            )
        return sym_addr + rl.r_addend

    pos = 0
    n = len(code)
    active_segment: Optional[str] = None
    insn_mop_start = 0

    def _stamp_pending_segment() -> None:
        nonlocal active_segment
        if active_segment is not None:
            for _idx in range(insn_mop_start, len(mops)):
                mops[_idx].segment = active_segment
            active_segment = None

    while pos < n:
        _stamp_pending_segment()
        insn_mop_start = len(mops)
        insn_off = pos
        if span_tracker is not None:
            if prev_insn_off is not None:
                span_tracker.record(prev_insn_off, insn_off)
            prev_insn_off = insn_off
        off_to_mop[insn_off] = len(mops)

        # Handle endbr64 (F3 0F 1E FA) as NOP
        if pos + 4 <= n and code[pos:pos + 4] == b"\xf3\x0f\x1e\xfa":
            mops.append(Microop(MicroopKind.NOP, []))
            pos += 4
            continue

        # Handle 66 90 (2-byte NOP)
        if pos + 2 <= n and code[pos:pos + 2] == b"\x66\x90":
            mops.append(Microop(MicroopKind.NOP, []))
            pos += 2
            continue

        # Optional 0x66 (data16) / 0x2E (CS) / 0x64 (FS) / 0x65 (GS) / F2 / F3 (rep) / F0 (lock) prefixes
        # (0x66/0x2E accepted for alignment NOPs; F2/F3 for string ops; F0 for locked atomics)
        has_66 = False
        has_2e = False
        has_fs = False
        has_gs = False
        has_f2 = False
        has_f3 = False
        has_lock = False
        n_66 = 0
        n_f2 = 0
        n_f3 = 0
        while pos < n and code[pos] in (0x66, 0x2E, 0x64, 0x65, 0xF2, 0xF3, 0xF0):
            if code[pos] == 0x66:
                has_66 = True
                n_66 += 1
            elif code[pos] == 0x2E:
                has_2e = True
            elif code[pos] == 0x64:
                has_fs = True
            elif code[pos] == 0x65:
                has_gs = True
            elif code[pos] == 0xF2:
                has_f2 = True
                n_f2 += 1
            elif code[pos] == 0xF3:
                has_f3 = True
                n_f3 += 1
            else:
                has_lock = True
            pos += 1

        # Optional REX prefix (0x40..0x4F)
        rex_w = rex_r = rex_x = rex_b = 0
        has_rex = False
        if pos < n and 0x40 <= code[pos] <= 0x4F:
            has_rex = True
            rex = code[pos]
            rex_w = (rex >> 3) & 1
            rex_r = (rex >> 2) & 1
            rex_x = (rex >> 1) & 1
            rex_b = rex & 1
            pos += 1

        if pos >= n:
            raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated instruction after prefix")

        if has_fs and has_gs:
            raise ElfLiftError(
                f"{fn_name}+0x{insn_off:x}: combined 0x64/0x65 segment prefixes unsupported"
            )
        current_segment_base = FS_TLS_BASE if has_fs else (GS_TLS_BASE if has_gs else 0)
        active_segment = "fs" if has_fs else ("gs" if has_gs else None)

        op = code[pos]
        pos += 1

        # Multi-byte NOP: 0F 1F /0 (with optional 0x66 / 0x2E alignment prefixes)
        if op == 0x0F and pos < n and code[pos] == 0x1F:
            pos += 1
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated 0F 1F NOP")
            modrm = code[pos]
            pos += 1
            mod = (modrm >> 6) & 3
            rm = modrm & 7
            if mod != 3:
                _, _, _, _, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
            mops.append(Microop(MicroopKind.NOP, []))
            continue

        if has_2e:
            raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported 0x2e prefix before opcode 0x{op:02x}")

        # A11 scalar 32-bit MOVSS memory load/store raw-bit transfers:
        #   F3 [REX] 0F 10 /r mod!=3 -> MOVSS xmm, m32 (zero-extended low32)
        #   F3 [REX] 0F 11 /r mod!=3 -> MOVSS m32, xmm (stores low32)
        # SysV/ELF target only; register-direct merge forms, REX.W, and Win64/
        # other targets remain fail-closed. Closed scalar-harness boundary:
        # only XMM low32/low64 bits modeled; no scalar-f32 arithmetic added.
        if (
            op == 0x0F
            and pos < n
            and has_f3
            and not has_66
            and not has_f2
            and not has_lock
            and not has_fs
            and not has_gs
            and code[pos] in (0x10, 0x11)
        ):
            _movss_op2 = code[pos]
            if n_f3 != 1:
                raise ElfLiftError(
                    f"{fn_name}+0x{insn_off:x}: duplicate mandatory F3 prefix on scalar f32 "
                    f"MOVSS 0F {_movss_op2:02x} unsupported fail-closed"
                )
            if target is not Target.X86_64Linux:
                raise ElfLiftError(
                    f"{fn_name}+0x{insn_off:x}: F3 0F {_movss_op2:02x} MOVSS memory form "
                    f"unsupported target {target!r} fail-closed"
                )
            pos += 1
            if pos >= n:
                raise ElfLiftError(
                    f"{fn_name}+0x{insn_off:x}: truncated scalar f32 MOVSS ModRM"
                )
            modrm = code[pos]
            pos += 1
            mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
            xmm_reg = reg_f | (rex_r << 3)
            if rex_w:
                raise ElfLiftError(
                    f"{fn_name}+0x{insn_off:x}: unsupported REX.W width variant on "
                    f"MOVSS 0F {_movss_op2:02x}"
                )
            if mod == 3:
                raise ElfLiftError(
                    f"{fn_name}+0x{insn_off:x}: register-direct MOVSS 0F {_movss_op2:02x} "
                    f"unsupported (memory form only; scalar low32 merge outside closed subset)"
                )
            base, index, scale, disp, pos = _decode_mem(
                pos, mod, rm, rex_b, rex_x, insn_off,
            )
            eff_base, eff_disp = _emit_mem_addr_begin(
                mops, base, index, scale, disp,
            )
            if _movss_op2 == 0x10:
                mops.append(Microop(MicroopKind.LOAD_R, [
                    Operand.reg(_SCRATCH_TMP1),
                    Operand.mem(eff_base, eff_disp),
                    Operand.imm(4),
                ]))
                mops.append(Microop(MicroopKind.MOVQ_TO_XMM, [
                    Operand.reg(_XMMS[xmm_reg]),
                    Operand.reg(_SCRATCH_TMP1),
                ]))
            else:
                mops.append(Microop(MicroopKind.MOVQ_FROM_XMM, [
                    Operand.reg(_SCRATCH_TMP1),
                    Operand.reg(_XMMS[xmm_reg]),
                ]))
                mops.append(Microop(MicroopKind.STORE_R, [
                    Operand.mem(eff_base, eff_disp),
                    Operand.reg(_SCRATCH_TMP1),
                    Operand.imm(4),
                ]))
            continue

        # Bounded scalar f64 SSE2 / bitwise vector / MOVQ forms matching existing
        # MicroopKinds (A2 register-direct + A3b memory/MOVQ/XOR + A7 bitwise
        # XORPS/XORPD, ANDPS/ANDPD, ORPS/ORPD):
        #   F2 [REX] 0F {58,5C,59,5E,10,11} /r:
        #     reg-direct 58/5C/59/5E/10 -> FADD/FSUB/FMUL/FDIV/FMOV xmm, xmm
        #     memory 10/11 -> MOVSD load/store (64-bit LOAD_R/STORE_R + MOVQ*)
        #     memory 58/5C/59/5E -> arithmetic xmm, m64 via unused temp XMM
        #   66 [REX] 0F 2E /r -> FCMP UCOMISD xmm, xmm/m64
        #   F2 REX.W 0F 2A /r -> FCVT_I2F CVTSI2SD xmm, r64/m64
        #   F2 REX.W 0F 2C /r -> FCVT_F2I CVTTSD2SI r64, xmm/m64
        #   66 REX.W 0F 6E/7E /r reg-direct -> MOVQ_TO_XMM / MOVQ_FROM_XMM
        #   [REX] 0F {54,56,57} /r and 66 [REX] 0F {54,56,57} /r:
        #     ANDPS/ANDPD, ORPS/ORPD, XORPS/XORPD reg/m64 memory forms; the
        #     existing self-zero XORPS/XORPD xmm,xmm shape is preserved.
        # Strict mandatory prefix multiplicity; memory forms use the existing
        # ELF address/RIP-relocation path; memory temps use an architectural XMM
        # register not referenced by any instruction in this function (resolved
        # after decode) and GPR scratch 16..19 via existing resolver.
        if (
            op == 0x0F
            and pos < n
            and not has_f3
            and not has_lock
            and not has_fs
            and not has_gs
        ):
            _f64_op2 = code[pos]
            _f64_f2 = (
                has_f2
                and not has_66
                and _f64_op2 in (
                    0x10, 0x11, 0x51, 0x58, 0x59, 0x5C, 0x5E, 0x5F, 0x5D, 0x2A, 0x2C,
                )
            )
            _f64_66 = (
                has_66
                and not has_f2
                and _f64_op2 in (0x28, 0x2E, 0x54, 0x56, 0x57, 0x6E, 0x7E)
            )
            _f64_ps = (
                not has_66
                and not has_f2
                and _f64_op2 in (0x54, 0x56, 0x57)
            )
            _f64_movaps = (
                not has_66
                and not has_f2
                and _f64_op2 == 0x28
            )
            if _f64_f2 or _f64_66 or _f64_ps or _f64_movaps:
                if _f64_f2 and n_f2 != 1:
                    raise ElfLiftError(
                        f"{fn_name}+0x{insn_off:x}: duplicate mandatory F2 prefix on scalar f64 SSE2 "
                        f"opcode F2 0F {_f64_op2:02x} unsupported fail-closed"
                    )
                if _f64_66 and n_66 != 1:
                    raise ElfLiftError(
                        f"{fn_name}+0x{insn_off:x}: duplicate mandatory 66 prefix on scalar f64 SSE2 "
                        f"opcode 66 0F {_f64_op2:02x} unsupported fail-closed"
                    )
                pos += 1
                if pos >= n:
                    raise ElfLiftError(
                        f"{fn_name}+0x{insn_off:x}: truncated scalar f64/SSE2 ModRM"
                    )
                modrm = code[pos]
                pos += 1
                mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
                xmm_reg = reg_f | (rex_r << 3)
                xmm_rm = rm | (rex_b << 3)

                if _f64_op2 == 0x28:
                    # Register-direct MOVAPS (0F 28) / MOVAPD (66 0F 28)
                    # lower to scalar FMOV.  Closed-subset soundness invariant:
                    # MOVAPS/MOVAPD are 128-bit copies, but under the supported
                    # scalar-f64 MOM subset XMM bits [127:64] cannot be read,
                    # stored, or observed across the self-contained MOM harness
                    # boundary, so only the low 64-bit lane is modeled.  Any
                    # future 128-bit read/store instruction or external Win64
                    # ABI vector boundary requires a full-width XMM move/state
                    # operation instead of this scalar lowering.
                    mnem = "MOVAPD" if _f64_66 else "MOVAPS"
                    if mod != 3:
                        raise ElfLiftError(
                            f"{fn_name}+0x{insn_off:x}: memory operand in {mnem} 0F 28 "
                            f"unsupported (register-direct only; scalar FMOV closed-subset boundary)"
                        )
                    if rex_w or rex_x:
                        raise ElfLiftError(
                            f"{fn_name}+0x{insn_off:x}: unsupported REX.W/REX.X prefix on "
                            f"{mnem} 0F 28 fail-closed"
                        )
                    mops.append(Microop(MicroopKind.FMOV, [
                        Operand.reg(_XMMS[xmm_reg]), Operand.reg(_XMMS[xmm_rm]),
                    ]))
                    continue

                if _f64_66 and _f64_op2 == 0x2E:
                    # UCOMISD xmm, xmm/m64
                    if rex_w:
                        raise ElfLiftError(
                            f"{fn_name}+0x{insn_off:x}: unsupported REX.W width variant on "
                            f"UCOMISD 66 0F 2E"
                        )
                    if mod == 3:
                        if rex_x:
                            raise ElfLiftError(
                                f"{fn_name}+0x{insn_off:x}: unsupported REX.X prefix on "
                                f"register-direct scalar f64 SSE2 2e"
                            )
                        mops.append(Microop(
                            MicroopKind.FCMP,
                            [Operand.reg(_XMMS[xmm_reg]), Operand.reg(_XMMS[xmm_rm])],
                        ))
                    else:
                        base, index, scale, disp, pos = _decode_mem(
                            pos, mod, rm, rex_b, rex_x, insn_off,
                        )
                        eff_base, eff_disp = _emit_mem_addr_begin(
                            mops, base, index, scale, disp,
                        )
                        mops.append(Microop(MicroopKind.LOAD_R, [
                            Operand.reg(_SCRATCH_TMP1),
                            Operand.mem(eff_base, eff_disp),
                            Operand.imm(8),
                        ]))
                        mops.append(Microop(MicroopKind.MOVQ_TO_XMM, [
                            Operand.reg(_XMM_TEMP_PLACEHOLDER),
                            Operand.reg(_SCRATCH_TMP1),
                        ]))
                        mops.append(Microop(MicroopKind.FCMP, [
                            Operand.reg(_XMMS[xmm_reg]),
                            Operand.reg(_XMM_TEMP_PLACEHOLDER),
                        ]))
                    continue

                if _f64_66 and _f64_op2 in (0x6E, 0x7E):
                    # 66 REX.W 0F 6E/7E register-direct MOVQ raw-bit transfer.
                    # 66 [REX] 0F 6E/7E REX.W=0 MOVD r/m32 <-> XMM low32 is a
                    # SysV/ELF-only A10 form; Win64/other targets stay
                    # fail-closed with the existing REX.W diagnostic.
                    if not rex_w and target is not Target.X86_64Linux:
                        raise ElfLiftError(
                            f"{fn_name}+0x{insn_off:x}: 66 0F {_f64_op2:02x} MOVQ requires "
                            f"REX.W 64-bit width (MOVD/32-bit unsupported fail-closed)"
                        )
                    if rex_w and mod != 3:
                        raise ElfLiftError(
                            f"{fn_name}+0x{insn_off:x}: memory operand in MOVQ "
                            f"66 0F {_f64_op2:02x} unsupported (register-direct only)"
                        )
                    if mod == 3 and rex_x:
                        raise ElfLiftError(
                            f"{fn_name}+0x{insn_off:x}: unsupported REX.X prefix on "
                            f"register-direct MOVQ 66 0F {_f64_op2:02x}"
                        )
                    if _f64_op2 == 0x6E:
                        if rex_w:
                            mops.append(Microop(MicroopKind.MOVQ_TO_XMM, [
                                Operand.reg(_XMMS[xmm_reg]),
                                Operand.reg(_GPRS[rm | (rex_b << 3)]),
                            ]))
                        elif mod == 3:
                            mops.append(Microop(MicroopKind.MOV_R, [
                                Operand.reg(_SCRATCH_TMP1),
                                Operand.reg(_GPRS[rm | (rex_b << 3)]),
                            ]))
                            _emit_zext32(mops, _SCRATCH_TMP1)
                            mops.append(Microop(MicroopKind.MOVQ_TO_XMM, [
                                Operand.reg(_XMMS[xmm_reg]),
                                Operand.reg(_SCRATCH_TMP1),
                            ]))
                        else:
                            base, index, scale, disp, pos = _decode_mem(
                                pos, mod, rm, rex_b, rex_x, insn_off,
                            )
                            eff_base, eff_disp = _emit_mem_addr_begin(
                                mops, base, index, scale, disp,
                            )
                            mops.append(Microop(MicroopKind.LOAD_R, [
                                Operand.reg(_SCRATCH_TMP1),
                                Operand.mem(eff_base, eff_disp),
                                Operand.imm(4),
                            ]))
                            mops.append(Microop(MicroopKind.MOVQ_TO_XMM, [
                                Operand.reg(_XMMS[xmm_reg]),
                                Operand.reg(_SCRATCH_TMP1),
                            ]))
                    else:
                        if rex_w:
                            mops.append(Microop(MicroopKind.MOVQ_FROM_XMM, [
                                Operand.reg(_GPRS[rm | (rex_b << 3)]),
                                Operand.reg(_XMMS[xmm_reg]),
                            ]))
                        elif mod == 3:
                            dst_gpr = _GPRS[rm | (rex_b << 3)]
                            mops.append(Microop(MicroopKind.MOVQ_FROM_XMM, [
                                Operand.reg(dst_gpr),
                                Operand.reg(_XMMS[xmm_reg]),
                            ]))
                            _emit_zext32(mops, dst_gpr)
                        else:
                            base, index, scale, disp, pos = _decode_mem(
                                pos, mod, rm, rex_b, rex_x, insn_off,
                            )
                            eff_base, eff_disp = _emit_mem_addr_begin(
                                mops, base, index, scale, disp,
                            )
                            mops.append(Microop(MicroopKind.MOVQ_FROM_XMM, [
                                Operand.reg(_SCRATCH_TMP1),
                                Operand.reg(_XMMS[xmm_reg]),
                            ]))
                            mops.append(Microop(MicroopKind.STORE_R, [
                                Operand.mem(eff_base, eff_disp),
                                Operand.reg(_SCRATCH_TMP1),
                                Operand.imm(4),
                            ]))
                    continue

                if _f64_op2 in (0x54, 0x56, 0x57):
                    # A7 scalar f64 bitwise vector family:
                    #   0F 54 / 66 0F 54 -> ANDPS / ANDPD
                    #   0F 56 / 66 0F 56 -> ORPS / ORPD
                    #   0F 57 / 66 0F 57 -> XORPS / XORPD
                    # Register-direct and memory (base/disp/SIB/RIP+reloc)
                    # forms are lowered with existing microops only:
                    #   MOVQ_FROM_XMM -> GPR AND_R/OR_R/XOR_R -> MOVQ_TO_XMM
                    # (memory form first LOAD_R width=8 low-64 bits).
                    # Closed scalar-harness soundness boundary: these are
                    # 128-bit bitwise vector ops, but under the supported
                    # scalar-f64 MOM subset only XMM low-64 bits can be read,
                    # stored, or observed. The upper lane [127:64] is modeled
                    # as cleared by MOVQ_TO_XMM; memory operands are assumed
                    # 16-byte aligned as required by hardware (alignment-fault
                    # delivery is outside the closed scalar harness); any
                    # full-vector or external ABI boundary requires full-width
                    # XMM state. The GPR bitwise microops are flag-inert in the
                    # MOM oracle and the native materializer preserves live
                    # RFLAGS across them.
                    mnem = {
                        0x54: "ANDPD" if _f64_66 else "ANDPS",
                        0x56: "ORPD" if _f64_66 else "ORPS",
                        0x57: "XORPD" if _f64_66 else "XORPS",
                    }[_f64_op2]
                    # Preserve the existing exact self-zero XORPS/XORPD shape.
                    if _f64_op2 == 0x57 and mod == 3 and xmm_reg == xmm_rm:
                        if rex_w or rex_x:
                            raise ElfLiftError(
                                f"{fn_name}+0x{insn_off:x}: unsupported REX.W/REX.X prefix on "
                                f"self-zero {mnem} 0F 57 fail-closed"
                            )
                        mops.append(Microop(MicroopKind.LOAD_IMM, [
                            Operand.reg(_SCRATCH_TMP1), Operand.imm(0),
                        ]))
                        mops.append(Microop(MicroopKind.MOVQ_TO_XMM, [
                            Operand.reg(_XMMS[xmm_reg]), Operand.reg(_SCRATCH_TMP1),
                        ]))
                        continue
                    # A7 bitwise forms are accepted for both x86-64 targets
                    # (SysV/ELF and Win64 PE) with the same low-64 lowering;
                    # non-x86-64 targets remain fail-closed. Existing self-zero
                    # XORPS/XORPD lowering above stays byte-for-byte unchanged.
                    if target not in (Target.X86_64Linux, Target.X86_64Windows):
                        raise ElfLiftError(
                            f"{fn_name}+0x{insn_off:x}: {mnem} 0F {_f64_op2:02x} scalar f64 "
                            f"bitwise form unsupported target {target!r} fail-closed"
                        )
                    if rex_w:
                        raise ElfLiftError(
                            f"{fn_name}+0x{insn_off:x}: unsupported REX.W width variant on "
                            f"{mnem} 0F {_f64_op2:02x}"
                        )
                    if mod == 3 and rex_x:
                        raise ElfLiftError(
                            f"{fn_name}+0x{insn_off:x}: unsupported REX.X prefix on "
                            f"register-direct scalar f64 SSE2 {_f64_op2:02x}"
                        )
                    bit_kind = {
                        0x54: MicroopKind.AND_R,
                        0x56: MicroopKind.OR_R,
                        0x57: MicroopKind.XOR_R,
                    }[_f64_op2]
                    if mod == 3:
                        mops.append(Microop(MicroopKind.MOVQ_FROM_XMM, [
                            Operand.reg(_SCRATCH_TMP1), Operand.reg(_XMMS[xmm_reg]),
                        ]))
                        mops.append(Microop(MicroopKind.MOVQ_FROM_XMM, [
                            Operand.reg(_SCRATCH_TMP2), Operand.reg(_XMMS[xmm_rm]),
                        ]))
                        mops.append(Microop(bit_kind, [
                            Operand.reg(_SCRATCH_TMP1), Operand.reg(_SCRATCH_TMP2),
                        ]))
                        mops.append(Microop(MicroopKind.MOVQ_TO_XMM, [
                            Operand.reg(_XMMS[xmm_reg]), Operand.reg(_SCRATCH_TMP1),
                        ]))
                    else:
                        base, index, scale, disp, pos = _decode_mem(
                            pos, mod, rm, rex_b, rex_x, insn_off,
                        )
                        eff_base, eff_disp = _emit_mem_addr_begin(
                            mops, base, index, scale, disp,
                        )
                        mops.append(Microop(MicroopKind.LOAD_R, [
                            Operand.reg(_SCRATCH_TMP1),
                            Operand.mem(eff_base, eff_disp),
                            Operand.imm(8),
                        ]))
                        mops.append(Microop(MicroopKind.MOVQ_FROM_XMM, [
                            Operand.reg(_SCRATCH_TMP2), Operand.reg(_XMMS[xmm_reg]),
                        ]))
                        mops.append(Microop(bit_kind, [
                            Operand.reg(_SCRATCH_TMP2), Operand.reg(_SCRATCH_TMP1),
                        ]))
                        mops.append(Microop(MicroopKind.MOVQ_TO_XMM, [
                            Operand.reg(_XMMS[xmm_reg]), Operand.reg(_SCRATCH_TMP2),
                        ]))
                    continue

                # Remaining forms are F2-prefixed scalar f64.
                if _f64_op2 in (0x2A, 0x2C):
                    if not rex_w and not (
                        _f64_op2 in (0x2A, 0x2C) and target is Target.X86_64Linux
                    ):
                        raise ElfLiftError(
                            f"{fn_name}+0x{insn_off:x}: F2 0F {_f64_op2:02x} scalar f64 conversion "
                            f"requires REX.W 64-bit width (32-bit unsupported fail-closed)"
                        )
                elif rex_w:
                    raise ElfLiftError(
                        f"{fn_name}+0x{insn_off:x}: unsupported REX.W width variant on "
                        f"scalar f64 opcode F2 0F {_f64_op2:02x}"
                    )

                if _f64_op2 == 0x11:
                    # F2 0F 11 memory store only (MOVSD m64, xmm).
                    if mod == 3:
                        raise ElfLiftError(
                            f"{fn_name}+0x{insn_off:x}: register-form F2 0F 11 MOVSD store "
                            f"unsupported (memory form only)"
                        )
                    base, index, scale, disp, pos = _decode_mem(
                        pos, mod, rm, rex_b, rex_x, insn_off,
                    )
                    eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                    mops.append(Microop(MicroopKind.MOVQ_FROM_XMM, [
                        Operand.reg(_SCRATCH_TMP1), Operand.reg(_XMMS[xmm_reg]),
                    ]))
                    mops.append(Microop(MicroopKind.STORE_R, [
                        Operand.mem(eff_base, eff_disp),
                        Operand.reg(_SCRATCH_TMP1),
                        Operand.imm(8),
                    ]))
                    continue

                if mod == 3 and rex_x:
                    raise ElfLiftError(
                        f"{fn_name}+0x{insn_off:x}: unsupported REX.X prefix on register-direct "
                        f"scalar f64 SSE2 {_f64_op2:02x}"
                    )

                if _f64_op2 == 0x10:
                    # F2 0F 10: reg-direct FMOV or memory MOVSD load.
                    if mod == 3:
                        mops.append(Microop(MicroopKind.FMOV, [
                            Operand.reg(_XMMS[xmm_reg]), Operand.reg(_XMMS[xmm_rm]),
                        ]))
                    else:
                        base, index, scale, disp, pos = _decode_mem(
                            pos, mod, rm, rex_b, rex_x, insn_off,
                        )
                        eff_base, eff_disp = _emit_mem_addr_begin(
                            mops, base, index, scale, disp,
                        )
                        mops.append(Microop(MicroopKind.LOAD_R, [
                            Operand.reg(_SCRATCH_TMP1),
                            Operand.mem(eff_base, eff_disp),
                            Operand.imm(8),
                        ]))
                        mops.append(Microop(MicroopKind.MOVQ_TO_XMM, [
                            Operand.reg(_XMMS[xmm_reg]), Operand.reg(_SCRATCH_TMP1),
                        ]))
                    continue

                if _f64_op2 == 0x51:
                    # SQRTSD xmm, xmm/m64: register-direct FSQRT or memory
                    # LOAD_R(8) -> MOVQ_TO_XMM(dst,scratch) -> FSQRT(dst,dst)
                    # with no XMM temporary (destination is the architectural
                    # load target; no unused-XMM/ABI temp selection needed).
                    if mod == 3:
                        mops.append(Microop(MicroopKind.FSQRT, [
                            Operand.reg(_XMMS[xmm_reg]),
                            Operand.reg(_XMMS[xmm_rm]),
                        ]))
                    else:
                        base, index, scale, disp, pos = _decode_mem(
                            pos, mod, rm, rex_b, rex_x, insn_off,
                        )
                        eff_base, eff_disp = _emit_mem_addr_begin(
                            mops, base, index, scale, disp,
                        )
                        mops.append(Microop(MicroopKind.LOAD_R, [
                            Operand.reg(_SCRATCH_TMP1),
                            Operand.mem(eff_base, eff_disp),
                            Operand.imm(8),
                        ]))
                        mops.append(Microop(MicroopKind.MOVQ_TO_XMM, [
                            Operand.reg(_XMMS[xmm_reg]),
                            Operand.reg(_SCRATCH_TMP1),
                        ]))
                        mops.append(Microop(MicroopKind.FSQRT, [
                            Operand.reg(_XMMS[xmm_reg]),
                            Operand.reg(_XMMS[xmm_reg]),
                        ]))
                    continue

                if _f64_op2 in (0x58, 0x59, 0x5C, 0x5E, 0x5F, 0x5D):
                    kind = {
                        0x58: MicroopKind.FADD,
                        0x59: MicroopKind.FMUL,
                        0x5C: MicroopKind.FSUB,
                        0x5E: MicroopKind.FDIV,
                        0x5F: MicroopKind.FMAX,
                        0x5D: MicroopKind.FMIN,
                    }[_f64_op2]
                    if mod == 3:
                        mops.append(Microop(kind, [
                            Operand.reg(_XMMS[xmm_reg]), Operand.reg(_XMMS[xmm_rm]),
                        ]))
                    else:
                        base, index, scale, disp, pos = _decode_mem(
                            pos, mod, rm, rex_b, rex_x, insn_off,
                        )
                        eff_base, eff_disp = _emit_mem_addr_begin(
                            mops, base, index, scale, disp,
                        )
                        mops.append(Microop(MicroopKind.LOAD_R, [
                            Operand.reg(_SCRATCH_TMP1),
                            Operand.mem(eff_base, eff_disp),
                            Operand.imm(8),
                        ]))
                        mops.append(Microop(MicroopKind.MOVQ_TO_XMM, [
                            Operand.reg(_XMM_TEMP_PLACEHOLDER),
                            Operand.reg(_SCRATCH_TMP1),
                        ]))
                        mops.append(Microop(kind, [
                            Operand.reg(_XMMS[xmm_reg]),
                            Operand.reg(_XMM_TEMP_PLACEHOLDER),
                        ]))
                    continue

                if _f64_op2 == 0x2A:
                    # CVTSI2SD xmm, r64/m64 (REX.W) or signed r32/m32
                    # (SysV/ELF target only; Win64 remains fail-closed above).
                    if rex_w:
                        if mod == 3:
                            mops.append(Microop(MicroopKind.FCVT_I2F, [
                                Operand.reg(_XMMS[xmm_reg]),
                                Operand.reg(_GPRS[rm | (rex_b << 3)]),
                            ]))
                        else:
                            base, index, scale, disp, pos = _decode_mem(
                                pos, mod, rm, rex_b, rex_x, insn_off,
                            )
                            eff_base, eff_disp = _emit_mem_addr_begin(
                                mops, base, index, scale, disp,
                            )
                            mops.append(Microop(MicroopKind.LOAD_R, [
                                Operand.reg(_SCRATCH_TMP1),
                                Operand.mem(eff_base, eff_disp),
                                Operand.imm(8),
                            ]))
                            mops.append(Microop(MicroopKind.FCVT_I2F, [
                                Operand.reg(_XMMS[xmm_reg]),
                                Operand.reg(_SCRATCH_TMP1),
                            ]))
                    elif mod == 3:
                        # Signed 32-bit register source: copy to GPR18 scratch,
                        # sign-extend low 32 bits, convert signed 64-bit value.
                        mops.append(Microop(MicroopKind.MOV_R, [
                            Operand.reg(_SCRATCH_TMP1),
                            Operand.reg(_GPRS[rm | (rex_b << 3)]),
                        ]))
                        _emit_sext32(mops, _SCRATCH_TMP1)
                        mops.append(Microop(MicroopKind.FCVT_I2F, [
                            Operand.reg(_XMMS[xmm_reg]),
                            Operand.reg(_SCRATCH_TMP1),
                        ]))
                    else:
                        # Signed 32-bit memory source: zero-extended width-4 load
                        # into GPR18, sign-extend low 32 bits, convert.
                        base, index, scale, disp, pos = _decode_mem(
                            pos, mod, rm, rex_b, rex_x, insn_off,
                        )
                        eff_base, eff_disp = _emit_mem_addr_begin(
                            mops, base, index, scale, disp,
                        )
                        mops.append(Microop(MicroopKind.LOAD_R, [
                            Operand.reg(_SCRATCH_TMP1),
                            Operand.mem(eff_base, eff_disp),
                            Operand.imm(4),
                        ]))
                        _emit_sext32(mops, _SCRATCH_TMP1)
                        mops.append(Microop(MicroopKind.FCVT_I2F, [
                            Operand.reg(_XMMS[xmm_reg]),
                            Operand.reg(_SCRATCH_TMP1),
                        ]))
                    continue

                # _f64_op2 == 0x2C: CVTTSD2SI r64 (REX.W) or signed r32
                # (SysV/ELF target only; Win64 remains fail-closed above).
                dst_gpr = _GPRS[xmm_reg]
                if mod == 3:
                    mops.append(Microop(MicroopKind.FCVT_F2I, [
                        Operand.reg(dst_gpr),
                        Operand.reg(_XMMS[xmm_rm]),
                    ]))
                else:
                    base, index, scale, disp, pos = _decode_mem(
                        pos, mod, rm, rex_b, rex_x, insn_off,
                    )
                    eff_base, eff_disp = _emit_mem_addr_begin(
                        mops, base, index, scale, disp,
                    )
                    mops.append(Microop(MicroopKind.LOAD_R, [
                        Operand.reg(_SCRATCH_TMP1),
                        Operand.mem(eff_base, eff_disp),
                        Operand.imm(8),
                    ]))
                    mops.append(Microop(MicroopKind.MOVQ_TO_XMM, [
                        Operand.reg(_XMM_TEMP_PLACEHOLDER),
                        Operand.reg(_SCRATCH_TMP1),
                    ]))
                    mops.append(Microop(MicroopKind.FCVT_F2I, [
                        Operand.reg(dst_gpr),
                        Operand.reg(_XMM_TEMP_PLACEHOLDER),
                    ]))
                if not rex_w:
                    _emit_cvttsd2si_r32_post(mops, dst_gpr)
                continue

        # The word decoder precedes the general prefix checks. Keep the
        # newly supported Win64 TEST AX form restricted to its 66 A9 encoding.
        if (target is Target.X86_64Windows and has_66 and op == 0xA9
                and (n_66 != 1 or has_rex or has_f2 or has_f3 or has_lock or has_fs or has_gs)):
            raise ElfLiftError(
                f"{fn_name}+0x{insn_off:x}: unsupported prefix on Win64 66 0xA9 TEST AX fail-closed"
            )

        # Byte memory atomics. High-byte sources are extracted into a
        # virtual GPR and merged back for the two exchange operations.
        byte_atomic = (op == 0x86 or
                       (op == 0x0F and pos < n and code[pos] in (0xB0, 0xC0)))
        if byte_atomic:
            # REX.W is ignored for these byte opcodes. REX presence still
            # selects SPL/BPL/SIL/DIL rather than the high-byte registers.
            if (target is not Target.X86_64Linux or has_66 or has_2e
                    or has_fs or has_gs or has_f2 or has_f3):
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported byte atomic prefix/target fail-closed")
            kind = MicroopKind.ATOMIC_STORE
            if op == 0x0F:
                kind = MicroopKind.ATOMIC_CAS if code[pos] == 0xB0 else MicroopKind.ATOMIC_FADD
                pos += 1
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated byte atomic ModRM")
            modrm = code[pos]
            pos += 1
            mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
            src, high = _decode_byte_reg(reg_f, has_rex, rex_r)
            if mod == 3:
                if op != 0x86 or has_lock:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported register byte atomic fail-closed")
                dst, dst_high = _decode_byte_reg(rm, has_rex, rex_b)
                if dst.idx == 4 or src.idx == 4:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: byte XCHG involving RSP fail-closed")
                if dst != src or dst_high != high:
                    # Capture both bytes before writing, including AH/AL
                    # aliases. The byte helpers use GPR18 as a temporary.
                    _emit_read_byte_reg(mops, _SCRATCH_ADDR, dst, dst_high)
                    _emit_read_byte_reg(mops, _SCRATCH_VAL, src, high)
                    _emit_write_byte_reg(mops, dst, dst_high, _SCRATCH_VAL)
                    _emit_write_byte_reg(mops, src, high, _SCRATCH_ADDR)
                continue
            base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
            eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
            atomic_src = _SCRATCH_TMP1 if high else src
            if high:
                _emit_read_byte_reg(mops, atomic_src, src, True)
            mops.append(Microop(kind, [Operand.mem(eff_base, eff_disp), Operand.reg(atomic_src), Operand.imm(1)]))
            if high and kind is not MicroopKind.ATOMIC_CAS:
                _emit_write_byte_reg(mops, src, True, atomic_src)
            continue

        # Word-sized atomics and register exchange.
        word_atomic = (op == 0x87 or
                       (op == 0x0F and pos < n and code[pos] in (0xB1, 0xC1)))
        if has_66 and word_atomic:
            if (target is not Target.X86_64Linux or n_66 != 1 or rex_w or has_2e
                    or has_fs or has_gs or has_f2 or has_f3):
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported word atomic prefix/target fail-closed")
            kind = MicroopKind.ATOMIC_STORE
            if op == 0x0F:
                kind = MicroopKind.ATOMIC_CAS if code[pos] == 0xB1 else MicroopKind.ATOMIC_FADD
                pos += 1
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated word atomic ModRM")
            modrm = code[pos]
            pos += 1
            mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
            if mod == 3:
                if op != 0x87 or has_lock:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported word register atomic fail-closed")
                dst, src = _GPRS[rm | (rex_b << 3)], _GPRS[reg_f | (rex_r << 3)]
                if dst.idx == 4 or src.idx == 4:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: word XCHG involving RSP fail-closed")
                if dst != src:
                    for tmp, reg in ((_SCRATCH_ADDR, dst), (_SCRATCH_VAL, src)):
                        mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(tmp), Operand.reg(reg)]))
                        mops.append(Microop(MicroopKind.AND_R, [Operand.reg(tmp), Operand.imm(0xFFFF)]))
                    _emit_set_low_word_reg(mops, dst, _SCRATCH_VAL)
                    _emit_set_low_word_reg(mops, src, _SCRATCH_ADDR)
                continue
            base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
            eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
            mops.append(Microop(kind, [
                Operand.mem(eff_base, eff_disp), Operand.reg(_GPRS[reg_f | (rex_r << 3)]), Operand.imm(2),
            ]))
            continue

        # MOVSX r16, r8: preserve destination bits 63:16. Keep this
        # subset register-only and exclude legacy high-byte sources.
        if has_66 and op == 0x0F and pos < n and code[pos] == 0xBE:
            if (target is not Target.X86_64Linux or n_66 != 1 or rex_w or rex_x
                    or has_f2 or has_f3 or has_lock or has_fs or has_gs):
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported MOVSX16 prefix or target")
            pos += 1
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated MOVSX16 ModRM")
            modrm = code[pos]
            pos += 1
            mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
            if mod != 3 or (not has_rex and rm >= 4):
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported MOVSX16 source")
            dst = _GPRS[reg_f | (rex_r << 3)]
            src = _GPRS[rm | (rex_b << 3)]
            tmp = _SCRATCH_VAL
            mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(tmp), Operand.reg(src)]))
            _emit_sext_width(mops, tmp, 8, 64)
            mops.append(Microop(MicroopKind.AND_R, [Operand.reg(tmp), Operand.imm(0xffff)]))
            _emit_set_low_word_reg(mops, dst, tmp)
            continue

        # CBW / CWD: the 16-bit forms preserve the rest of RAX / RDX.
        if has_66 and op in (0x98, 0x99):
            if (target is not Target.X86_64Linux or n_66 != 1 or rex_w
                    or has_f2 or has_f3 or has_lock or has_fs or has_gs):
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported CBW/CWD prefix or target")
            tmp = _SCRATCH_VAL
            mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(tmp), Operand.reg(RAX)]))
            if op == 0x98:
                _emit_sext_width(mops, tmp, 8, 64)
                mops.append(Microop(MicroopKind.AND_R, [Operand.reg(tmp), Operand.imm(0xffff)]))
                _emit_set_low_word_reg(mops, RAX, tmp)
            else:
                mops.append(Microop(MicroopKind.SHR_R, [Operand.reg(tmp), Operand.imm(15)]))
                mops.append(Microop(MicroopKind.AND_R, [Operand.reg(tmp), Operand.imm(1)]))
                mops.append(Microop(MicroopKind.NEG_R, [Operand.reg(tmp)]))
                mops.append(Microop(MicroopKind.AND_R, [Operand.reg(tmp), Operand.imm(0xffff)]))
                _emit_set_low_word_reg(mops, _GPRS[2], tmp)
            continue

        # POPCNT r16, r/m16 (66 F3 0F B8). The destination's upper
        # bits survive; POPCNT_R supplies the architectural flags.
        if has_66 and has_f3 and op == 0x0F and pos < n and code[pos] == 0xB8:
            if (target is not Target.X86_64Linux or n_66 != 1 or rex_w
                    or has_f2 or has_lock or has_fs or has_gs):
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported POPCNT16 prefix")
            pos += 1
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated POPCNT16 ModRM")
            modrm = code[pos]
            pos += 1
            mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
            dst = _GPRS[reg_f | (rex_r << 3)]
            tmp = _SCRATCH_VAL
            if mod == 3:
                mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(tmp), Operand.reg(_GPRS[rm | (rex_b << 3)])]))
            else:
                base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                mops.append(Microop(MicroopKind.LOAD_R, _load_mem_ops(tmp, eff_base, eff_disp, 2)))
            mops.append(Microop(MicroopKind.AND_R, [Operand.reg(tmp), Operand.imm(0xffff)]))
            mops.append(Microop(MicroopKind.POPCNT_R, [Operand.reg(tmp), Operand.reg(tmp), Operand.imm(4)]))
            _emit_set_low_word_reg(mops, dst, tmp)
            continue
        # MOVZX r16, r/m8 writes only the low word. Read into a scratch
        # register first so high-byte sources and destination aliases work.
        if has_66 and op == 0x0F and pos < n and code[pos] == 0xB6:
            if (n_66 != 1 or rex_w or has_f2 or has_f3 or has_lock
                    or has_fs or has_gs or target is not Target.X86_64Linux):
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported MOVZX16 prefix or target")
            pos += 1
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated MOVZX16 ModRM")
            modrm = code[pos]
            pos += 1
            mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
            dst = _GPRS[reg_f | (rex_r << 3)]
            tmp = _SCRATCH_TMP1
            if mod == 3:
                src, high = _decode_byte_reg(rm, has_rex, rex_b)
                _emit_read_byte_reg(mops, tmp, src, high)
                mops.append(Microop(MicroopKind.AND_R, [Operand.reg(tmp), Operand.imm(0xff)]))
            else:
                base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                mops.append(Microop(MicroopKind.LOAD_BYTE_R, [Operand.reg(tmp), Operand.mem(eff_base, eff_disp)]))
            _emit_set_low_word_reg(mops, dst, tmp)
            continue
        if has_66 and op not in _STRING_OPCODES:
            _WORD_ALU_RM_R = {
                0x01: MicroopKind.ADD_R,
                0x09: MicroopKind.OR_R,
                0x21: MicroopKind.AND_R,
                0x29: MicroopKind.SUB_R,
                0x31: MicroopKind.XOR_R,
                0x39: MicroopKind.CMP_R,
            }
            _WORD_ALU_R_RM = {
                0x03: MicroopKind.ADD_R,
                0x0B: MicroopKind.OR_R,
                0x23: MicroopKind.AND_R,
                0x2B: MicroopKind.SUB_R,
                0x33: MicroopKind.XOR_R,
                0x3B: MicroopKind.CMP_R,
            }
            _WORD_ALU_ACC_IMM = {
                0x05: MicroopKind.ADD_R,
                0x0D: MicroopKind.OR_R,
                0x25: MicroopKind.AND_R,
                0x2D: MicroopKind.SUB_R,
                0x35: MicroopKind.XOR_R,
                0x3D: MicroopKind.CMP_R,
                0xA9: MicroopKind.TEST_R,
            }
            if rex_w:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported 0x66+REX.W prefix before opcode 0x{op:02x}")
            if 0xB8 <= op <= 0xBF:
                # 0xB8..0xBF: MOV r16, imm16
                reg = _GPRS[(op - 0xB8) | (rex_b << 3)]
                if pos + 2 > n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated imm16 for 0x66 mov r16")
                imm16 = struct.unpack_from("<H", code, pos)[0]
                pos += 2
                _emit_mov_word_imm_reg(mops, reg, imm16)
                continue
            if op in _WORD_ALU_ACC_IMM:
                if (_WORD_ALU_ACC_IMM[op] is MicroopKind.TEST_R
                        and target not in (Target.X86_64Linux, Target.X86_64Windows)):
                    raise ElfLiftError(
                        f"{fn_name}+0x{insn_off:x}: 66 0xA9 TEST AX,imm16 unsupported "
                        f"target {target!r} fail-closed"
                    )
                if pos + 2 > n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated imm16 for 0x66 0x{op:02x}")
                imm16 = struct.unpack_from("<H", code, pos)[0]
                pos += 2
                _emit_word_alu_imm_reg(mops, _WORD_ALU_ACC_IMM[op], RAX, imm16)
                continue
            if op not in (
                0x89, 0x8B, 0xC7, 0x85, 0xFF, 0x81, 0x83, 0xF7, 0xC1, 0xD1, 0xD3
            ) and op not in _WORD_ALU_RM_R and op not in _WORD_ALU_R_RM:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported 0x66 prefix before opcode 0x{op:02x}")
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated 0x66 instruction")
            modrm = code[pos]
            pos += 1
            mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
            if op in (0xC1, 0xD1, 0xD3):
                base = index = None
                scale = 1
                disp = 0
                if mod != 3:
                    base, index, scale, disp, pos = _decode_mem(
                        pos, mod, rm, rex_b, rex_x, insn_off,
                        1 if op == 0xC1 else 0,
                    )
                count_reg = RCX if op == 0xD3 else None
                count_imm = 1 if op == 0xD1 else None
                if op == 0xC1:
                    if pos >= n:
                        raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated 0x66 shift imm8")
                    count_imm = code[pos]
                    pos += 1
                count_op = Operand.reg(count_reg) if count_reg is not None else Operand.imm(count_imm or 0)
                if mod == 3:
                    dst = _GPRS[rm | (rex_b << 3)]
                    if reg_f in (0, 1):
                        rot_kind = MicroopKind.ROL_R if reg_f == 0 else MicroopKind.ROR_R
                        mops.append(Microop(rot_kind, [Operand.reg(dst), count_op, Operand.imm(2)]))
                        continue
                    shift_map = {4: MicroopKind.SHL_R, 5: MicroopKind.SHR_R, 7: MicroopKind.SAR_R}
                    if reg_f not in shift_map:
                        raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported 0x66 shift 0x{op:02x} /{reg_f}")
                    mops.append(Microop(shift_map[reg_f], [Operand.reg(dst), count_op, Operand.imm(2)]))
                    continue
                if target is not Target.X86_64Linux:
                    raise ElfLiftError(
                        f"{fn_name}+0x{insn_off:x}: 0x66 memory-destination shift/rotate "
                        f"0x{op:02x} unsupported target {target!r} fail-closed"
                    )
                if reg_f in (0, 1):
                    kind = MicroopKind.ROL_R if reg_f == 0 else MicroopKind.ROR_R
                else:
                    shift_map = {4: MicroopKind.SHL_R, 5: MicroopKind.SHR_R, 7: MicroopKind.SAR_R}
                    if reg_f not in shift_map:
                        raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported 0x66 shift 0x{op:02x} /{reg_f}")
                    kind = shift_map[reg_f]
                eff_base, eff_disp = _checked_mem_rmw_addr(
                    mops, base, index, scale, disp, fn_name, insn_off,
                    f"0x66 shift/rotate 0x{op:02x}",
                )
                _emit_mem_shift_rotate(mops, kind, eff_base, eff_disp, count_op, 2)
                continue
            if op == 0x89:
                src = _GPRS[reg_f | (rex_r << 3)]
                if mod == 3:
                    _emit_mov_word_reg(mops, _GPRS[rm | (rex_b << 3)], src)
                else:
                    base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                    eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                    tmp = _SCRATCH_TMP1
                    mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(tmp), Operand.reg(src)]))
                    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(tmp), Operand.imm(0xFFFF)]))
                    mops.append(Microop(MicroopKind.STORE_R, [Operand.mem(eff_base, eff_disp), Operand.reg(tmp), Operand.imm(2)]))
                continue
            if op == 0x8B:
                dst = _GPRS[reg_f | (rex_r << 3)]
                if mod == 3:
                    _emit_mov_word_reg(mops, dst, _GPRS[rm | (rex_b << 3)])
                else:
                    base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                    eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                    tmp = _SCRATCH_TMP1
                    mops.append(Microop(MicroopKind.LOAD_R, [Operand.reg(tmp), Operand.mem(eff_base, eff_disp), Operand.imm(2)]))
                    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(tmp), Operand.imm(0xFFFF)]))
                    _emit_set_low_word_reg(mops, dst, tmp)
                continue
            if op == 0xC7:
                if reg_f != 0:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported 0xC7 /{reg_f} with 0x66")
                base = index = None
                scale = 1
                disp = 0
                if mod != 3:
                    base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off, 2)
                if pos + 2 > n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated imm16 for 0x66 0xC7")
                imm16 = struct.unpack_from("<H", code, pos)[0]
                pos += 2
                if mod == 3:
                    _emit_mov_word_imm_reg(mops, _GPRS[rm | (rex_b << 3)], imm16)
                else:
                    eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                    tmp = _SCRATCH_TMP1
                    mops.append(Microop(MicroopKind.LOAD_IMM, [Operand.reg(tmp), Operand.imm(imm16)]))
                    mops.append(Microop(MicroopKind.STORE_R, [Operand.mem(eff_base, eff_disp), Operand.reg(tmp), Operand.imm(2)]))
                continue
            if op == 0x85:
                src = _GPRS[reg_f | (rex_r << 3)]
                if mod == 3:
                    dst = _GPRS[rm | (rex_b << 3)]
                    mops.append(Microop(MicroopKind.TEST_R, [Operand.reg(dst), Operand.reg(src), Operand.imm(16)]))
                else:
                    base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                    eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                    _emit_word_alu_mem(mops, MicroopKind.TEST_R, eff_base, eff_disp, src, None)
                continue
            if op in _WORD_ALU_RM_R:
                kind = _WORD_ALU_RM_R[op]
                src = _GPRS[reg_f | (rex_r << 3)]
                if mod == 3:
                    _emit_word_alu_reg(mops, kind, _GPRS[rm | (rex_b << 3)], src)
                else:
                    base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                    eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                    _emit_word_alu_mem(mops, kind, eff_base, eff_disp, src, None)
                continue
            if op in _WORD_ALU_R_RM:
                kind = _WORD_ALU_R_RM[op]
                dst = _GPRS[reg_f | (rex_r << 3)]
                if mod == 3:
                    _emit_word_alu_reg(mops, kind, dst, _GPRS[rm | (rex_b << 3)])
                else:
                    base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                    eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                    _emit_word_alu_mem_src(mops, kind, dst, eff_base, eff_disp)
                continue
            if op in (0x81, 0x83):
                _W_SUBOP_MAP = {
                    0: MicroopKind.ADD_R,
                    1: MicroopKind.OR_R,
                    4: MicroopKind.AND_R,
                    5: MicroopKind.SUB_R,
                    6: MicroopKind.XOR_R,
                    7: MicroopKind.CMP_R,
                }
                if reg_f not in _W_SUBOP_MAP:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported 0x66 0x{op:02x} /{reg_f}")
                kind = _W_SUBOP_MAP[reg_f]
                base = index = None
                scale = 1
                disp = 0
                imm_len = 1 if op == 0x83 else 2
                if mod != 3:
                    base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off, imm_len)
                if pos + imm_len > n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated imm for 0x66 0x{op:02x}")
                if op == 0x83:
                    imm16 = _s8(code[pos])
                else:
                    imm16 = struct.unpack_from("<H", code, pos)[0]
                pos += imm_len
                if mod == 3:
                    _emit_word_alu_imm_reg(mops, kind, _GPRS[rm | (rex_b << 3)], imm16)
                else:
                    eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                    _emit_word_alu_mem(mops, kind, eff_base, eff_disp, None, imm16)
                continue
            if op == 0xFF:
                if reg_f not in (0, 1):
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported 0xFF /{reg_f} with 0x66")
                delta = 1 if reg_f == 0 else -1
                if mod == 3:
                    _emit_word_incdec(mops, delta, _GPRS[rm | (rex_b << 3)], None, 0)
                else:
                    base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                    eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                    _emit_word_incdec(mops, delta, None, eff_base, eff_disp)
                continue
            if op == 0xF7:
                if reg_f in (0, 1):
                    base = index = None
                    scale = 1
                    disp = 0
                    if mod != 3:
                        base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off, 2)
                    if pos + 2 > n:
                        raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated imm16 for 0x66 0xF7 /{reg_f}")
                    imm16 = struct.unpack_from("<H", code, pos)[0]
                    pos += 2
                    if mod == 3:
                        dst = _GPRS[rm | (rex_b << 3)]
                        mops.append(Microop(MicroopKind.TEST_R, [Operand.reg(dst), Operand.imm(imm16), Operand.imm(16)]))
                    else:
                        eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                        _emit_word_alu_mem(mops, MicroopKind.TEST_R, eff_base, eff_disp, None, imm16)
                    continue
                if reg_f in (2, 3):
                    base = index = None
                    scale = 1
                    disp = 0
                    if mod != 3:
                        base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                    tmp = _SCRATCH_VAL if reg_f == 3 and target is Target.X86_64Linux else _SCRATCH_TMP1
                    if mod == 3:
                        dst = _GPRS[rm | (rex_b << 3)]
                        if reg_f == 3 and target is Target.X86_64Linux:
                            _emit_neg_flags(mops, dst, 16)
                        mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(tmp), Operand.reg(dst)]))
                        mops.append(Microop(MicroopKind.AND_R, [Operand.reg(tmp), Operand.imm(0xFFFF)]))
                        mops.append(Microop(
                            MicroopKind.NOT_R if reg_f == 2 else MicroopKind.NEG_R,
                            [Operand.reg(tmp)],
                        ))
                        mops.append(Microop(MicroopKind.AND_R, [Operand.reg(tmp), Operand.imm(0xFFFF)]))
                        _emit_set_low_word_reg(mops, dst, tmp)
                        if reg_f == 3 and target is not Target.X86_64Linux:
                            _emit_alu_flags_cmp(mops, tmp, 16)
                    else:
                        eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                        mops.append(Microop(MicroopKind.LOAD_R, [Operand.reg(tmp), Operand.mem(eff_base, eff_disp), Operand.imm(2)]))
                        if reg_f == 3 and target is Target.X86_64Linux:
                            _emit_neg_flags(mops, tmp, 16)
                        mops.append(Microop(
                            MicroopKind.NOT_R if reg_f == 2 else MicroopKind.NEG_R,
                            [Operand.reg(tmp)],
                        ))
                        mops.append(Microop(MicroopKind.AND_R, [Operand.reg(tmp), Operand.imm(0xFFFF)]))
                        mops.append(Microop(MicroopKind.STORE_R, [Operand.mem(eff_base, eff_disp), Operand.reg(tmp), Operand.imm(2)]))
                        if reg_f == 3 and target is not Target.X86_64Linux:
                            _emit_alu_flags_cmp(mops, tmp, 16)
                    continue
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported 0x66 0xF7 /{reg_f}")
        if has_f2 and has_f3:
            raise ElfLiftError(
                f"{fn_name}+0x{insn_off:x}: unsupported combined 0xf2/0xf3 prefixes before opcode 0x{op:02x}"
            )
        # PAUSE (F3 90) is a scheduling hint with no architectural state.
        # Treat it as a MOM NOP so bounded native spin-loop lifts remain
        # executable while preserving fail-closed handling for other F3 forms.
        if has_f3 and op != 0x0F and op not in _STRING_OPCODES and not (
            op == 0x90 and n_f3 == 1 and not has_rex and not has_66
            and not has_2e and not has_fs and not has_gs and not has_lock
        ):
            raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported 0xf3 prefix before opcode 0x{op:02x}")
        if has_f2 and op not in _STRING_OPCODES and not (op == 0x0F and pos < n and code[pos] == 0x38):
            raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported 0xf2 prefix before opcode 0x{op:02x}")
        if has_lock:
            if op == 0x0F:
                if pos >= n or code[pos] not in (0xB1, 0xC1):
                    nxt = code[pos] if pos < n else -1
                    raise ElfLiftError(
                        f"{fn_name}+0x{insn_off:x}: unsupported 0xf0 lock prefix before 0f {nxt:02x}"
                    )
            elif op != 0x87:
                raise ElfLiftError(
                    f"{fn_name}+0x{insn_off:x}: unsupported 0xf0 lock prefix before opcode 0x{op:02x}"
                )

        # String instructions (implicit RSI/RDI/RCX/RAX; DF=0).
        if op in _STRING_OPCODES:
            if current_segment_base != 0:
                raise ElfLiftError(
                    f"{fn_name}+0x{insn_off:x}: FS/GS segment override on string opcode 0x{op:02x} unsupported"
                )
            if has_66 and rex_w:
                raise ElfLiftError(
                    f"{fn_name}+0x{insn_off:x}: unsupported 0x66+REX.W prefix before string opcode 0x{op:02x}"
                )
            if op in (0xA5, 0xA7, 0xAB, 0xAD, 0xAF):
                width = 2 if has_66 else (8 if rex_w else 4)
            else:
                width = 1
            if op in (0xA4, 0xA5):
                kind = MicroopKind.STRING_MOVS
            elif op in (0xAA, 0xAB):
                kind = MicroopKind.STRING_STOS
            elif op in (0xA6, 0xA7):
                kind = MicroopKind.STRING_CMPS
            elif op in (0xAE, 0xAF):
                kind = MicroopKind.STRING_SCAS
            else:
                kind = MicroopKind.STRING_LODS
            if has_f2:
                if kind not in (MicroopKind.STRING_CMPS, MicroopKind.STRING_SCAS):
                    raise ElfLiftError(
                        f"{fn_name}+0x{insn_off:x}: unsupported 0xf2 repne prefix before string opcode 0x{op:02x}"
                    )
                mode = 2
            elif has_f3:
                mode = 1
            else:
                mode = 0
            mops.append(Microop(kind, [Operand.imm(width), Operand.imm(mode)]))
            continue

        # 90+rd is XCHG accumulator, GPR when REX.B selects an extended
        # register. 90 itself remains NOP, including REX.W 90.
        if op == 0x90:
            # What: Operand-size NOP (66 90), a bounded compiler alignment
            # form.  Accept only the standalone 66 prefix; REP/REX/segment
            # combinations remain outside this safe lift and fail closed.
            if has_fs or has_gs:
                raise ElfLiftError(
                    f"{fn_name}+0x{insn_off:x}: unsupported segment prefix on 0x90 NOP"
                )
            if has_66 and (has_f3 or has_f2 or has_rex or has_lock or has_2e):
                raise ElfLiftError(
                    f"{fn_name}+0x{insn_off:x}: unsupported prefixed 0x90 NOP"
                )
            if rex_b:
                if has_lock or has_fs or has_gs:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported prefix on register XCHG")
                _emit_xchg_gpr(mops, RAX, _GPRS[8], 8 if rex_w else 4)
            else:
                mops.append(Microop(MicroopKind.NOP, []))
            continue
        if 0x91 <= op <= 0x97:
            if has_lock or has_fs or has_gs:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported prefix on register XCHG")
            _emit_xchg_gpr(mops, RAX, _GPRS[(op - 0x90) | (rex_b << 3)], 8 if rex_w else 4)
            continue

        # RET
        if op == 0xC3:
            mops.append(Microop(MicroopKind.RET, []))
            continue

        # LEAVE -> MOV RSP, RBP; POP RBP
        if op == 0xC9:
            mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(RSP), Operand.reg(RBP)]))
            mops.append(Microop(MicroopKind.POP_R, [Operand.reg(RBP)]))
            continue

        # CDQE / CLTQ (48 98): sign-extend EAX -> RAX; CWDE (98): AX -> EAX
        if op == 0x98:
            if rex_w:
                _emit_sext32(mops, RAX)
            else:
                _emit_sext_width(mops, RAX, 16, 32)
            continue

        # PUSH r64 (0x50..0x57)
        if 0x50 <= op <= 0x57:
            reg = _GPRS[(op - 0x50) | (rex_b << 3)]
            mops.append(Microop(MicroopKind.PUSH_R, [Operand.reg(reg)]))
            continue

        # POP r64 (0x58..0x5F)
        if 0x58 <= op <= 0x5F:
            reg = _GPRS[(op - 0x58) | (rex_b << 3)]
            mops.append(Microop(MicroopKind.POP_R, [Operand.reg(reg)]))
            continue

        # MOV r8, imm8 (0xB0..0xB7): preserves the other 56/48 bits of the GPR.
        if 0xB0 <= op <= 0xB7:
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated mov r8, imm8")
            reg, reg_high = _decode_byte_reg(op - 0xB0, has_rex, rex_b)
            imm8 = code[pos]
            pos += 1
            _emit_mov_byte_imm_reg(mops, reg, reg_high, imm8)
            continue

        # MOV r, imm32/imm64 (0xB8..0xBF)
        if 0xB8 <= op <= 0xBF:
            reg = _GPRS[(op - 0xB8) | (rex_b << 3)]
            imm_pos = pos
            if rex_w:
                if pos + 8 > n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated mov r64, imm64")
                imm = struct.unpack_from("<q", code, pos)[0]
                pos += 8
            else:
                if pos + 4 > n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated mov r32, imm32")
                imm = struct.unpack_from("<I", code, pos)[0]
                pos += 4
            imm = _abs_imm(imm_pos, imm, insn_off)
            if not rex_w:
                imm &= 0xFFFFFFFF
            mops.append(Microop(MicroopKind.LOAD_IMM, [Operand.reg(reg), Operand.imm(imm)]))
            continue

        # JMP rel8 (0xEB)
        if op == 0xEB:
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated jmp rel8")
            rel = _s8(code[pos])
            pos += 1
            target_off = pos + rel
            mop_idx = len(mops)
            mops.append(Microop(MicroopKind.BR, [Operand.label(0)]))
            branch_fixups.append((mop_idx, 0, target_off, insn_off))
            continue

        # JMP rel32 (0xE9): intra-function branch, or tail call to another lifted function.
        if op == 0xE9:
            if pos + 4 > n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated jmp rel32")
            rel_sec_off = fn_section_offset + pos
            rel = struct.unpack_from("<i", code, pos)[0]
            pos += 4
            target_off = pos + rel
            if rel_sec_off in relocs_by_sec_off:
                rl = relocs_by_sec_off[rel_sec_off]
                if rl.r_type not in (R_X86_64_PC32, R_X86_64_PLT32):
                    raise ElfLiftError(
                        f"{fn_name}+0x{insn_off:x}: unsupported JMP reloc type {rl.r_type}"
                    )
                if rl.sym_name in RUNTIME_SHIM_SYMBOLS:
                    mops.append(Microop(MicroopKind.CALL_DIRECT, [Operand.sym_ref(rl.sym_name)]))
                    mops.append(Microop(MicroopKind.RET, []))
                    continue
                if rl.sym_name not in fn_ids_by_name:
                    raise ElfLiftError(
                        f"{fn_name}+0x{insn_off:x}: unresolved tail JMP target symbol '{rl.sym_name}'"
                    )
                callee_id = fn_ids_by_name[rl.sym_name]
                self_ids = {
                    fid
                    for fid in (
                        fn_ids_by_name.get(fn_name),
                        fn_ids_by_section_off.get(fn_section_offset),
                    )
                    if fid is not None
                }
                if callee_id in self_ids:
                    # Relocated self-entry tail jump is a constant-stack loop:
                    # target the local entry (offset 0), not the unresolved
                    # relocation field's placeholder displacement.
                    mop_idx = len(mops)
                    mops.append(Microop(MicroopKind.BR, [Operand.label(0)]))
                    branch_fixups.append((mop_idx, 0, 0, insn_off))
                    continue
                mops.append(Microop(MicroopKind.CALL_DIRECT, [Operand.fn_ref(callee_id)]))
                mops.append(Microop(MicroopKind.RET, []))
                continue
            target_sec_off = fn_section_offset + target_off
            if code_vaddr_base is not None:
                _raise_if_plt_target(code_vaddr_base + target_off, insn_off, "jmp")
            if target_sec_off != fn_section_offset and target_sec_off in fn_ids_by_section_off:
                callee_id = fn_ids_by_section_off[target_sec_off]
                mops.append(Microop(MicroopKind.CALL_DIRECT, [Operand.fn_ref(callee_id)]))
                mops.append(Microop(MicroopKind.RET, []))
                continue
            mop_idx = len(mops)
            mops.append(Microop(MicroopKind.BR, [Operand.label(0)]))
            branch_fixups.append((mop_idx, 0, target_off, insn_off))
            continue

        # Jcc rel8 (0x70..0x7F)
        if 0x70 <= op <= 0x7F:
            cc_key = op & 0xF
            if cc_key not in _JCC_MAP:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported Jcc 0x{op:02x}")
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated jcc rel8")
            rel = _s8(code[pos])
            pos += 1
            target_off = pos + rel
            mop_idx = len(mops)
            mops.append(Microop(MicroopKind.BR_IF, [Operand.label(0), Operand.cond(_JCC_MAP[cc_key])]))
            branch_fixups.append((mop_idx, 0, target_off, insn_off))
            continue

        # CALL rel32 (0xE8)
        if op == 0xE8:
            if pos + 4 > n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated call rel32")
            rel_sec_off = fn_section_offset + pos
            rel = struct.unpack_from("<i", code, pos)[0]
            pos += 4
            callee_id: Optional[int] = None
            if rel_sec_off in relocs_by_sec_off:
                rl = relocs_by_sec_off[rel_sec_off]
                if rl.r_type not in (R_X86_64_PC32, R_X86_64_PLT32):
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported CALL reloc type {rl.r_type}")
                if rl.sym_name in RUNTIME_SHIM_SYMBOLS:
                    # Keep the symbol name; MicroopInterpreter handles the
                    # runtime shim (heap alloc / OOB trap) for the oracle.
                    mops.append(Microop(MicroopKind.CALL_DIRECT, [Operand.sym_ref(rl.sym_name)]))
                    continue
                if rl.sym_name not in fn_ids_by_name:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unresolved CALL target symbol '{rl.sym_name}'")
                callee_id = fn_ids_by_name[rl.sym_name]
            else:
                target_sec_off = fn_section_offset + pos + rel
                if code_vaddr_base is not None:
                    target_vaddr = code_vaddr_base + pos + rel
                    _raise_if_plt_target(target_vaddr, insn_off, "call")
                if target_sec_off not in fn_ids_by_section_off:
                    if discovered_calls is not None:
                        discovered_calls.add(target_sec_off)
                        mops.append(Microop(MicroopKind.NOP, []))
                        continue
                    raise ElfLiftError(
                        f"{fn_name}+0x{insn_off:x}: unresolved direct CALL target sec+0x{target_sec_off:x}"
                    )
                callee_id = fn_ids_by_section_off[target_sec_off]
            mops.append(Microop(MicroopKind.CALL_DIRECT, [Operand.fn_ref(callee_id)]))
            continue

        # Native FAT source ABI explicitly admits only the unprefixed INT 80.
        # Linux input retains its existing rejection of software interrupts.
        if op == 0xCD and source_abi == "mantleos-fat-v1":
            if (has_66 or has_f2 or has_f3 or has_lock or has_fs or has_gs
                    or has_rex or pos >= n or code[pos] != 0x80):
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported MantleOS interrupt encoding")
            pos += 1
            mops.append(Microop(MicroopKind.MANTLEOS_FAT_READ, []))
            continue

        # Two-byte opcodes (0x0F ...)
        if op == 0x0F:
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated 0x0F opcode")
            op2 = code[pos]
            pos += 1
            # SYSCALL (0F 05): Linux x86-64 syscall; interpreter simulates common calls.
            if op2 == 0x05:
                if source_abi != "auto":
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: Linux syscall in MantleOS source ABI")
                mops.append(Microop(MicroopKind.SYSCALL, []))
                continue
            # CRC32 r32, r/m8 (F0) and r32/r64, r/m32/r/m64 (F1).
            # Keep the source intact until the accumulator is committed (including
            # when the destination participates in the source address).
            if op2 == 0x38 and has_f2:
                if (pos >= n or code[pos] not in (0xF0, 0xF1) or target is not Target.X86_64Linux
                        or n_f2 != 1 or has_66 or has_2e or has_f3 or has_lock or has_fs or has_gs):
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported CRC32 encoding")
                crc_byte = code[pos] == 0xF0
                pos += 1
                if pos >= n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated CRC32 ModRM")
                modrm = code[pos]
                pos += 1
                mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
                dst = _GPRS[reg_f | (rex_r << 3)]
                src, acc, bit = _SCRATCH_VAL, _SCRATCH_TMP1, _SCRATCH_TMP2
                if mod == 3:
                    if crc_byte:
                        src_reg, high = _decode_byte_reg(rm, has_rex, rex_b)
                        _emit_read_byte_reg(mops, src, src_reg, high)
                    else:
                        mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(src), Operand.reg(_GPRS[rm | (rex_b << 3)])]))
                else:
                    base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                    eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                    if crc_byte:
                        mops.append(Microop(MicroopKind.LOAD_BYTE_R, [Operand.reg(src), Operand.mem(eff_base, eff_disp)]))
                    else:
                        mops.append(Microop(MicroopKind.LOAD_R, _load_mem_ops(src, eff_base, eff_disp, 8 if rex_w else 4)))
                mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(acc), Operand.reg(dst)]))
                mops.append(Microop(MicroopKind.AND_R, [Operand.reg(acc), Operand.imm(0xFFFFFFFF)]))
                # Reflected Castagnoli polynomial, least significant bit first.
                for _ in range(8 if crc_byte else 64 if rex_w else 32):
                    mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(bit), Operand.reg(acc)]))
                    mops.append(Microop(MicroopKind.XOR_R, [Operand.reg(bit), Operand.reg(src)]))
                    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(bit), Operand.imm(1)]))
                    mops.append(Microop(MicroopKind.SHR_R, [Operand.reg(acc), Operand.imm(1)]))
                    mops.append(Microop(MicroopKind.MUL_R, [Operand.reg(bit), Operand.imm(0x82F63B78 - (1 << 32))]))
                    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(bit), Operand.imm(0xFFFFFFFF)]))
                    mops.append(Microop(MicroopKind.XOR_R, [Operand.reg(acc), Operand.reg(bit)]))
                    mops.append(Microop(MicroopKind.SHR_R, [Operand.reg(src), Operand.imm(1)]))
                mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(dst), Operand.reg(acc)]))
                continue
            # MOVBE r32/r64, m32/m64 and m32/m64, r32/r64.
            # Only the unprefixed SysV memory forms are in this subset.
            if op2 == 0x38:
                if pos >= n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated 0F 38 opcode")
                op3 = code[pos]
                pos += 1
                if (op3 not in (0xF0, 0xF1) or target is not Target.X86_64Linux
                        or has_66 or has_f2 or has_f3 or has_lock or has_fs or has_gs):
                    raise ElfLiftError(
                        f"{fn_name}+0x{insn_off:x}: unsupported 0F 38 {op3:02x} "
                        "prefix or target fail-closed"
                    )
                if pos >= n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated MOVBE ModRM")
                modrm = code[pos]
                pos += 1
                mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
                if mod == 3:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: MOVBE requires memory operand")
                base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                reg = _GPRS[reg_f | (rex_r << 3)]
                width = 8 if rex_w else 4
                if op3 == 0xF0:
                    mops.append(Microop(MicroopKind.LOAD_R, _load_mem_ops(reg, eff_base, eff_disp, width)))
                    _emit_bswap(mops, reg, width * 8)
                else:
                    tmp = _SCRATCH_VAL
                    mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(tmp), Operand.reg(reg)]))
                    _emit_bswap(mops, tmp, width * 8)
                    operands = [Operand.mem(eff_base, eff_disp), Operand.reg(tmp)]
                    if width == 4:
                        operands.append(Operand.imm(4))
                    mops.append(Microop(MicroopKind.STORE_R, operands))
                continue
            if has_f3 and op2 not in (0xBC, 0xBD, 0xB8):
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported 0xf3 prefix before 0F {op2:02x}")
            # POPCNT r32/r64, r/m32/r/m64 (F3 0F B8 /r)
            if op2 == 0xB8:
                if not has_f3:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unprefixed 0F B8 POPCNT unsupported")
                if pos >= n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated POPCNT ModRM")
                modrm = code[pos]
                pos += 1
                mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
                dst = _GPRS[reg_f | (rex_r << 3)]
                if mod == 3:
                    src = _GPRS[rm | (rex_b << 3)]
                else:
                    base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                    eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                    src = _SCRATCH_VAL
                    mops.append(Microop(MicroopKind.LOAD_R, _load_mem_ops(
                        src, eff_base, eff_disp, 8 if rex_w else 4,
                    )))
                mops.append(Microop(MicroopKind.POPCNT_R, [
                    Operand.reg(dst), Operand.reg(src), Operand.imm(8 if rex_w else 4),
                ]))
                continue
            # BSF/BSR/TZCNT/LZCNT (0F BC/BD, with optional F3 prefix)
            if op2 in (0xBC, 0xBD):
                if pos >= n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated bit-scan ModRM")
                modrm = code[pos]
                pos += 1
                mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
                dst = _GPRS[reg_f | (rex_r << 3)]
                width = 64 if rex_w else 32
                t1 = _SCRATCH_TMP1
                if mod == 3:
                    src = _GPRS[rm | (rex_b << 3)]
                    mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(t1), Operand.reg(src)]))
                else:
                    base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                    eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                    mops.append(Microop(MicroopKind.LOAD_R, _load_mem_ops(t1, eff_base, eff_disp, 8 if rex_w else 4)))
                if width == 32:
                    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(t1), Operand.imm(0xFFFFFFFF)]))
                if op2 == 0xBC:
                    _emit_bit_scan(mops, dst, t1, width, trailing=True, bsr_style=False, count_flags=has_f3)
                else:
                    if has_f3:
                        _emit_bit_scan(mops, dst, t1, width, trailing=False, bsr_style=False, count_flags=True)
                    else:
                        _emit_bit_scan(mops, dst, t1, width, trailing=False, bsr_style=True, count_flags=False)
                continue
            # Bit test/modify: BT/BTS/BTR/BTC r/m, r (0F A3/AB/B3/BB) and imm8 forms (0F BA /4../7).
            if op2 in (0xA3, 0xAB, 0xB3, 0xBB):
                if pos >= n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated bit-test ModRM")
                modrm = code[pos]
                pos += 1
                mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
                kind = {
                    0xA3: MicroopKind.BT_R, 0xAB: MicroopKind.BTS_R,
                    0xB3: MicroopKind.BTR_R, 0xBB: MicroopKind.BTC_R,
                }[op2]
                bit_reg = _GPRS[reg_f | (rex_r << 3)]
                width = 8 if rex_w else 4
                if mod == 3:
                    dst = _GPRS[rm | (rex_b << 3)]
                    mops.append(Microop(
                        kind, [Operand.reg(dst), Operand.reg(bit_reg), Operand.imm(width)],
                    ))
                    continue
                base, index, scale, disp, pos = _decode_mem(
                    pos, mod, rm, rex_b, rex_x, insn_off,
                )
                if target is not Target.X86_64Linux:
                    raise ElfLiftError(
                        f"{fn_name}+0x{insn_off:x}: memory-destination bit test/op "
                        f"0F {op2:02x} unsupported target {target!r} fail-closed"
                    )
                eff_base, eff_disp = _checked_mem_rmw_addr(
                    mops, base, index, scale, disp, fn_name, insn_off,
                    f"bit test/op 0F {op2:02x}",
                )
                _emit_mem_bit_test(
                    mops, kind, eff_base, eff_disp, Operand.reg(bit_reg), width,
                )
                continue
            if op2 == 0xBA:
                if pos >= n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated bit-test imm ModRM")
                modrm = code[pos]
                pos += 1
                mod, subop, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
                if subop not in (4, 5, 6, 7):
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported 0F BA /{subop}")
                kind = {
                    4: MicroopKind.BT_R, 5: MicroopKind.BTS_R,
                    6: MicroopKind.BTR_R, 7: MicroopKind.BTC_R,
                }[subop]
                width = 8 if rex_w else 4
                if mod == 3:
                    if pos >= n:
                        raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated 0F BA imm8")
                    bit_imm = code[pos]
                    pos += 1
                    dst = _GPRS[rm | (rex_b << 3)]
                    mops.append(Microop(
                        kind, [Operand.reg(dst), Operand.imm(bit_imm), Operand.imm(width)],
                    ))
                    continue
                base, index, scale, disp, pos = _decode_mem(
                    pos, mod, rm, rex_b, rex_x, insn_off, 1,
                )
                if pos >= n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated 0F BA imm8")
                bit_imm = code[pos]
                pos += 1
                if target is not Target.X86_64Linux:
                    raise ElfLiftError(
                        f"{fn_name}+0x{insn_off:x}: memory-destination bit test/op "
                        f"0F BA /{subop} unsupported target {target!r} fail-closed"
                    )
                eff_base, eff_disp = _checked_mem_rmw_addr(
                    mops, base, index, scale, disp, fn_name, insn_off,
                    f"bit test/op 0F BA /{subop}",
                )
                _emit_mem_bit_test(
                    mops, kind, eff_base, eff_disp, Operand.imm(bit_imm), width,
                )
                continue
            # CMOVcc r, r/m (0F 40..4F)
            if 0x40 <= op2 <= 0x4F:
                cc_key = op2 & 0xF
                if cc_key not in _JCC_MAP:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported CMOVcc 0F {op2:02x}")
                if pos >= n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated CMOVcc ModRM")
                modrm = code[pos]
                pos += 1
                mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
                dst = _GPRS[reg_f | (rex_r << 3)]
                inv_cc = _INV_CC[_JCC_MAP[cc_key]]
                if mod == 3:
                    src = _GPRS[rm | (rex_b << 3)]
                    cond_mops = 1 + (0 if rex_w else 1)
                    skip_target = len(mops) + 1 + cond_mops
                    mops.append(Microop(MicroopKind.BR_IF, [Operand.label(skip_target), Operand.cond(inv_cc)]))
                    mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(dst), Operand.reg(src)]))
                else:
                    base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                    eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                    cond_mops = 1 + (0 if rex_w else 1)
                    skip_target = len(mops) + 1 + cond_mops
                    mops.append(Microop(MicroopKind.BR_IF, [Operand.label(skip_target), Operand.cond(inv_cc)]))
                    mops.append(Microop(MicroopKind.LOAD_R, _load_mem_ops(dst, eff_base, eff_disp, 8 if rex_w else 4)))
                if not rex_w:
                    _emit_zext32(mops, dst)
                continue
            # SETcc r/m8 (0F 90..9F)
            if 0x90 <= op2 <= 0x9F:
                cc_key = op2 & 0xF
                if cc_key not in _JCC_MAP:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported SETcc 0F {op2:02x}")
                if pos >= n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated SETcc ModRM")
                modrm = code[pos]
                pos += 1
                mod, _reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
                inv_cc = _INV_CC[_JCC_MAP[cc_key]]
                if mod == 3:
                    dst, dst_high = _decode_byte_reg(rm, has_rex, rex_b)
                    tmp = _SCRATCH_TMP1
                    mops.append(Microop(MicroopKind.LOAD_IMM, [Operand.reg(tmp), Operand.imm(0)]))
                    br_idx = len(mops)
                    mops.append(Microop(MicroopKind.BR_IF, [Operand.label(0), Operand.cond(inv_cc)]))
                    mops.append(Microop(MicroopKind.LOAD_IMM, [Operand.reg(tmp), Operand.imm(1)]))
                    mops[br_idx].operands[0] = Operand.label(len(mops))
                    _emit_write_byte_reg(mops, dst, dst_high, tmp)
                else:
                    base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                    tmp = _SCRATCH_TMP1
                    mops.append(Microop(MicroopKind.LOAD_IMM, [Operand.reg(tmp), Operand.imm(0)]))
                    skip_target = len(mops) + 2
                    mops.append(Microop(MicroopKind.BR_IF, [Operand.label(skip_target), Operand.cond(inv_cc)]))
                    mops.append(Microop(MicroopKind.LOAD_IMM, [Operand.reg(tmp), Operand.imm(1)]))
                    eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                    mops.append(Microop(MicroopKind.STORE_BYTE_R, [Operand.mem(eff_base, eff_disp), Operand.reg(tmp)]))
                continue
            # Jcc rel32 (0F 80..8F)
            if 0x80 <= op2 <= 0x8F:
                cc_key = op2 & 0xF
                if cc_key not in _JCC_MAP:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported Jcc 0F {op2:02x}")
                if pos + 4 > n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated jcc rel32")
                rel = struct.unpack_from("<i", code, pos)[0]
                pos += 4
                target_off = pos + rel
                mop_idx = len(mops)
                mops.append(Microop(MicroopKind.BR_IF, [Operand.label(0), Operand.cond(_JCC_MAP[cc_key])]))
                branch_fixups.append((mop_idx, 0, target_off, insn_off))
                continue
            # MOVZX r, r8/r16 (0F B6 / 0F B7)
            if op2 in (0xB6, 0xB7):
                if pos >= n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated MOVZX ModRM")
                modrm = code[pos]
                pos += 1
                mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
                dst = _GPRS[reg_f | (rex_r << 3)]
                mask = 0xFF if op2 == 0xB6 else 0xFFFF
                if mod == 3:
                    if op2 == 0xB6:
                        src, src_high = _decode_byte_reg(rm, has_rex, rex_b)
                    else:
                        src, src_high = _GPRS[rm | (rex_b << 3)], False
                    if dst != src:
                        mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(dst), Operand.reg(src)]))
                    if src_high:
                        mops.append(Microop(MicroopKind.SHR_R, [Operand.reg(dst), Operand.imm(8)]))
                else:
                    base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                    eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                    if op2 == 0xB6:
                        mops.append(Microop(MicroopKind.LOAD_BYTE_R, [Operand.reg(dst), Operand.mem(eff_base, eff_disp)]))
                    else:
                        mops.append(Microop(MicroopKind.LOAD_R, _load_mem_ops(dst, eff_base, eff_disp, 2)))
                mops.append(Microop(MicroopKind.AND_R, [Operand.reg(dst), Operand.imm(mask)]))
                continue
            # MOVSX r, r/m8/r/m16 (0F BE / 0F BF)
            if op2 in (0xBE, 0xBF):
                if pos >= n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated MOVSX ModRM")
                modrm = code[pos]
                pos += 1
                mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
                dst = _GPRS[reg_f | (rex_r << 3)]
                bits = 8 if op2 == 0xBE else 16
                if mod == 3:
                    if op2 == 0xBE:
                        src, src_high = _decode_byte_reg(rm, has_rex, rex_b)
                    else:
                        src, src_high = _GPRS[rm | (rex_b << 3)], False
                    if dst != src:
                        mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(dst), Operand.reg(src)]))
                    if src_high:
                        mops.append(Microop(MicroopKind.SHR_R, [Operand.reg(dst), Operand.imm(8)]))
                else:
                    base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                    eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                    if bits == 8:
                        mops.append(Microop(MicroopKind.LOAD_BYTE_R, [Operand.reg(dst), Operand.mem(eff_base, eff_disp)]))
                    else:
                        mops.append(Microop(MicroopKind.LOAD_R, _load_mem_ops(dst, eff_base, eff_disp, 2)))
                _emit_sext_width(mops, dst, bits, 64 if rex_w else 32)
                continue
            # BSWAP r32/r64 (0F C8..CF)
            if 0xC8 <= op2 <= 0xCF:
                dst = _GPRS[(op2 - 0xC8) | (rex_b << 3)]
                _emit_bswap(mops, dst, 64 if rex_w else 32)
                continue
            # Double-precision shifts: SHLD (0F A4 imm8 / 0F A5 CL) and
            # SHRD (0F AC imm8 / 0F AD CL). Register destination only; the
            # 0x66 word form is rejected by the earlier has_66 guard.
            if op2 in (0xA4, 0xA5, 0xAC, 0xAD):
                if pos >= n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated double-shift ModRM")
                modrm = code[pos]
                pos += 1
                mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
                base = index = None
                scale = 1
                disp = 0
                if mod != 3:
                    base, index, scale, disp, pos = _decode_mem(
                        pos, mod, rm, rex_b, rex_x, insn_off,
                        1 if op2 in (0xA4, 0xAC) else 0,
                    )
                src = _GPRS[reg_f | (rex_r << 3)]
                kind = MicroopKind.SHLD_R if op2 in (0xA4, 0xA5) else MicroopKind.SHRD_R
                width = 8 if rex_w else 4
                if op2 in (0xA4, 0xAC):
                    if pos >= n:
                        raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated double-shift imm8")
                    count_op = Operand.imm(code[pos])
                    pos += 1
                else:
                    count_op = Operand.reg(RCX)
                if mod == 3:
                    dst = _GPRS[rm | (rex_b << 3)]
                    mops.append(Microop(kind, [
                        Operand.reg(dst), Operand.reg(src), count_op, Operand.imm(width),
                    ]))
                    continue
                if target is not Target.X86_64Linux:
                    raise ElfLiftError(
                        f"{fn_name}+0x{insn_off:x}: memory-destination double shift "
                        f"0F {op2:02x} unsupported target {target!r} fail-closed"
                    )
                eff_base, eff_disp = _checked_mem_rmw_addr(
                    mops, base, index, scale, disp, fn_name, insn_off,
                    f"double shift 0F {op2:02x}",
                )
                _emit_mem_double_shift(
                    mops, kind, eff_base, eff_disp, src, count_op, width,
                )
                continue
            # XADD r/m, r (0F C1): memory += reg, reg = old memory.
            if op2 == 0xC1:
                if pos >= n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated XADD ModRM")
                modrm = code[pos]
                pos += 1
                mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
                src = _GPRS[reg_f | (rex_r << 3)]
                if mod == 3:
                    dst = _GPRS[rm | (rex_b << 3)]
                    # Restrict to ordinary Linux GPRs. LOCK is invalid on
                    # register operands and RSP cannot be used as a scratch.
                    if (target is not Target.X86_64Linux or not rex_w or rex_x
                            or has_66 or has_2e or has_fs or has_gs
                            or has_f2 or has_f3 or has_lock
                            or src == RSP or dst == RSP):
                        raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported register-form XADD prefix/target")
                    # XADD writes the sum to dst and the old dst to src.
                    # When both operands name the same register the sum wins.
                    if src != dst:
                        mops.append(Microop(MicroopKind.MOV_R, [
                            Operand.reg(_SCRATCH_TMP1), Operand.reg(dst)]))
                    # Explicit width marks this ADD as an architectural flag setter.
                    mops.append(Microop(MicroopKind.ADD_R, [
                        Operand.reg(dst), Operand.reg(src), Operand.imm(8)]))
                    if src != dst:
                        mops.append(Microop(MicroopKind.MOV_R, [
                            Operand.reg(src), Operand.reg(_SCRATCH_TMP1)]))
                    continue
                base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                width = 8 if rex_w else 4
                mops.append(Microop(MicroopKind.ATOMIC_FADD, [
                    Operand.mem(eff_base, eff_disp), Operand.reg(src), Operand.imm(width),
                ]))
                continue
            # CMPXCHG r/m, r (0F B1): compare RAX with destination.
            if op2 == 0xB1:
                if pos >= n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated CMPXCHG ModRM")
                modrm = code[pos]
                pos += 1
                mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
                src = _GPRS[reg_f | (rex_r << 3)]
                if mod == 3:
                    # Closed subset: unprefixed (apart from REX.W/R/B) Linux
                    # 64-bit register form. LOCK requires a memory operand.
                    if (target is not Target.X86_64Linux or not rex_w or rex_x
                            or has_66 or has_2e or has_fs or has_gs
                            or has_f2 or has_f3 or has_lock
                            or src == RSP or _GPRS[rm | (rex_b << 3)] == RSP):
                        raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported register-form CMPXCHG prefix/target")
                    dst = _GPRS[rm | (rex_b << 3)]
                    mops.append(Microop(MicroopKind.CMP_R, [Operand.reg(RAX), Operand.reg(dst), Operand.imm(64)]))
                    # MOV_R does not alter MOM flags. Branch before either
                    # write so all register aliases read their original values.
                    equal = len(mops) + 3
                    end = len(mops) + 4
                    mops.append(Microop(MicroopKind.BR_IF, [Operand.label(equal), Operand.cond(CC_EQ)]))
                    mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(RAX), Operand.reg(dst)]))
                    mops.append(Microop(MicroopKind.BR, [Operand.label(end)]))
                    mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(dst), Operand.reg(src)]))
                    continue
                base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                width = 8 if rex_w else 4
                mops.append(Microop(MicroopKind.ATOMIC_CAS, [
                    Operand.mem(eff_base, eff_disp), Operand.reg(src), Operand.imm(width),
                ]))
                continue
            # IMUL r, r/m (0F AF)
            if op2 == 0xAF:
                if pos >= n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated IMUL ModRM")
                modrm = code[pos]
                pos += 1
                mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
                dst = _GPRS[reg_f | (rex_r << 3)]
                if mod == 3:
                    src = _GPRS[rm | (rex_b << 3)]
                    mops.append(Microop(MicroopKind.MUL_R, [Operand.reg(dst), Operand.reg(src)]))
                else:
                    base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                    eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                    scratch = _SCRATCH_VAL
                    mops.append(Microop(MicroopKind.LOAD_R, _load_mem_ops(scratch, eff_base, eff_disp, 8 if rex_w else 4)))
                    mops.append(Microop(MicroopKind.MUL_R, [Operand.reg(dst), Operand.reg(scratch)]))
                if not rex_w:
                    _emit_zext32(mops, dst)
                continue
            raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported two-byte opcode 0F {op2:02x}")

        # Byte ALU r/m8, r8 and r8, r/m8 (ADD/OR/AND/SUB/XOR/CMP)
        _BYTE_ALU_RM_R = {
            0x00: MicroopKind.ADD_R,
            0x08: MicroopKind.OR_R,
            0x20: MicroopKind.AND_R,
            0x28: MicroopKind.SUB_R,
            0x30: MicroopKind.XOR_R,
            0x38: MicroopKind.CMP_R,
        }
        _BYTE_ALU_R_RM = {
            0x02: MicroopKind.ADD_R,
            0x0A: MicroopKind.OR_R,
            0x22: MicroopKind.AND_R,
            0x2A: MicroopKind.SUB_R,
            0x32: MicroopKind.XOR_R,
            0x3A: MicroopKind.CMP_R,
        }
        if op in _BYTE_ALU_RM_R or op in _BYTE_ALU_R_RM:
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated ModRM for byte ALU 0x{op:02x}")
            modrm = code[pos]
            pos += 1
            mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
            if op in _BYTE_ALU_RM_R:
                kind = _BYTE_ALU_RM_R[op]
                src_reg, src_high = _decode_byte_reg(reg_f, has_rex, rex_r)
                if mod == 3:
                    dst, dst_high = _decode_byte_reg(rm, has_rex, rex_b)
                    _emit_byte_alu_reg(mops, kind, dst, dst_high, src_reg, src_high)
                else:
                    base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                    eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                    _emit_byte_alu_mem(
                        mops, kind, eff_base, eff_disp, src_reg, None, src_high=src_high,
                    )
            else:
                kind = _BYTE_ALU_R_RM[op]
                dst, dst_high = _decode_byte_reg(reg_f, has_rex, rex_r)
                if mod == 3:
                    src, src_high = _decode_byte_reg(rm, has_rex, rex_b)
                    _emit_byte_alu_reg(mops, kind, dst, dst_high, src, src_high)
                else:
                    base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                    eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                    _emit_byte_alu_mem_src(mops, kind, dst, dst_high, eff_base, eff_disp)
            continue

        # XCHG r/m, r (0x87): memory form lifts to AtomicStore (xchg is implicitly locked).
        if op == 0x87:
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated XCHG ModRM")
            modrm = code[pos]
            pos += 1
            mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
            src = _GPRS[reg_f | (rex_r << 3)]
            if mod == 3:
                if has_lock or has_fs or has_gs:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported prefix on register XCHG")
                _emit_xchg_gpr(mops, _GPRS[rm | (rex_b << 3)], src, 8 if rex_w else 4)
                continue
            base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
            eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
            width = 8 if rex_w else 4
            mops.append(Microop(MicroopKind.ATOMIC_STORE, [
                Operand.mem(eff_base, eff_disp), Operand.reg(src), Operand.imm(width),
            ]))
            continue

        # Byte MOV r/m8, r8 (0x88) and r8, r/m8 (0x8A)
        if op in (0x88, 0x8A):
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated ModRM for byte MOV 0x{op:02x}")
            modrm = code[pos]
            pos += 1
            mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
            reg, reg_high = _decode_byte_reg(reg_f, has_rex, rex_r)
            if op == 0x88:
                if mod == 3:
                    dst, dst_high = _decode_byte_reg(rm, has_rex, rex_b)
                    _emit_mov_byte_reg(mops, dst, dst_high, reg, reg_high)
                else:
                    base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                    eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                    if reg_high:
                        tmp = _SCRATCH_TMP1
                        _emit_read_byte_reg(mops, tmp, reg, True)
                        mops.append(Microop(MicroopKind.STORE_BYTE_R, [Operand.mem(eff_base, eff_disp), Operand.reg(tmp)]))
                    else:
                        mops.append(Microop(MicroopKind.STORE_BYTE_R, [Operand.mem(eff_base, eff_disp), Operand.reg(reg)]))
            else:
                if mod == 3:
                    src, src_high = _decode_byte_reg(rm, has_rex, rex_b)
                    _emit_mov_byte_reg(mops, reg, reg_high, src, src_high)
                else:
                    base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                    eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                    tmp = _SCRATCH_TMP1
                    mops.append(Microop(MicroopKind.LOAD_BYTE_R, [Operand.reg(tmp), Operand.mem(eff_base, eff_disp)]))
                    _emit_write_byte_reg(mops, reg, reg_high, tmp)
            continue

        # TEST r/m8, r8 (0x84)
        if op == 0x84:
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated ModRM for TEST 0x84")
            modrm = code[pos]
            pos += 1
            mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
            src, src_high = _decode_byte_reg(reg_f, has_rex, rex_r)
            if mod == 3:
                dst, dst_high = _decode_byte_reg(rm, has_rex, rex_b)
                t1, t2 = _SCRATCH_TMP1, _SCRATCH_TMP2
                _emit_read_byte_reg(mops, t1, dst, dst_high)
                _emit_read_byte_reg(mops, t2, src, src_high)
                mops.append(Microop(MicroopKind.TEST_R, [Operand.reg(t1), Operand.reg(t2), Operand.imm(8)]))
            else:
                base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                tmp = _SCRATCH_TMP1
                mops.append(Microop(MicroopKind.LOAD_BYTE_R, [Operand.reg(tmp), Operand.mem(eff_base, eff_disp)]))
                src_val = src
                if src_high:
                    src_val = _SCRATCH_TMP2
                    _emit_read_byte_reg(mops, src_val, src, True)
                mops.append(Microop(MicroopKind.TEST_R, [Operand.reg(tmp), Operand.reg(src_val), Operand.imm(8)]))
            continue

        # Group 1 byte ALU r/m8, imm8 (0x80)
        if op == 0x80:
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated ModRM for 0x80")
            modrm = code[pos]
            pos += 1
            mod, subop, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
            _BYTE_SUBOP_MAP = {
                0: MicroopKind.ADD_R,
                1: MicroopKind.OR_R,
                4: MicroopKind.AND_R,
                5: MicroopKind.SUB_R,
                6: MicroopKind.XOR_R,
                7: MicroopKind.CMP_R,
            }
            if subop not in _BYTE_SUBOP_MAP:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported 0x80 /{subop}")
            base = index = None
            scale = 1
            disp = 0
            if mod != 3:
                base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off, 1)
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated imm8 for 0x80")
            imm8 = code[pos]
            pos += 1
            kind = _BYTE_SUBOP_MAP[subop]
            if mod == 3:
                dst, dst_high = _decode_byte_reg(rm, has_rex, rex_b)
                _emit_byte_alu_imm_reg(mops, kind, dst, dst_high, imm8)
            else:
                eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                _emit_byte_alu_mem(mops, kind, eff_base, eff_disp, None, imm8)
            continue

        # Byte ALU AL, imm8 (0x04/0C/24/2C/34/3C)
        if op in (0x04, 0x0C, 0x24, 0x2C, 0x34, 0x3C):
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated imm8 for 0x{op:02x}")
            imm8 = code[pos]
            pos += 1
            kind = {
                0x04: MicroopKind.ADD_R,
                0x0C: MicroopKind.OR_R,
                0x24: MicroopKind.AND_R,
                0x2C: MicroopKind.SUB_R,
                0x34: MicroopKind.XOR_R,
                0x3C: MicroopKind.CMP_R,
            }[op]
            _emit_byte_alu_imm_reg(mops, kind, RAX, False, imm8)
            continue

        # TEST AL, imm8 (0xA8) and TEST AX/EAX/RAX, imm (0xA9).
        # Flags-only TEST_R does not write RAX. The 0x66 form (TEST AX, imm16)
        # is handled in the 0x66 block above. With REX.W, 0xA9 consumes a
        # sign-extended imm32 (never an imm64) and tests the 64-bit RAX value.
        if op == 0xA8:
            if target not in (Target.X86_64Linux, Target.X86_64Windows):
                raise ElfLiftError(
                    f"{fn_name}+0x{insn_off:x}: 0xA8 TEST AL,imm8 unsupported "
                    f"target {target!r} fail-closed"
                )
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated imm8 for 0xA8")
            imm8 = code[pos]
            pos += 1
            mops.append(Microop(
                MicroopKind.TEST_R,
                [Operand.reg(RAX), Operand.imm(imm8), Operand.imm(8)],
            ))
            continue
        if op == 0xA9:
            if target not in (Target.X86_64Linux, Target.X86_64Windows):
                raise ElfLiftError(
                    f"{fn_name}+0x{insn_off:x}: 0xA9 TEST rAX,imm unsupported "
                    f"target {target!r} fail-closed"
                )
            if pos + 4 > n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated imm32 for 0xA9")
            imm_pos = pos
            imm32 = struct.unpack_from("<i", code, pos)[0]
            pos += 4
            imm = _abs_imm(imm_pos, imm32, insn_off)
            mops.append(Microop(
                MicroopKind.TEST_R,
                [Operand.reg(RAX), Operand.imm(imm), Operand.imm(64 if rex_w else 32)],
            ))
            continue

        # ALU r/m, r and r, r/m (ADD/OR/AND/SUB/XOR/CMP/MOV/TEST)
        _ALU_RM_R = {
            0x01: MicroopKind.ADD_R,
            0x09: MicroopKind.OR_R,
            0x21: MicroopKind.AND_R,
            0x29: MicroopKind.SUB_R,
            0x31: MicroopKind.XOR_R,
            0x39: MicroopKind.CMP_R,
            0x85: MicroopKind.TEST_R,
            0x89: MicroopKind.MOV_R,
        }
        _ALU_R_RM = {
            0x03: MicroopKind.ADD_R,
            0x0B: MicroopKind.OR_R,
            0x23: MicroopKind.AND_R,
            0x2B: MicroopKind.SUB_R,
            0x33: MicroopKind.XOR_R,
            0x3B: MicroopKind.CMP_R,
            0x63: MicroopKind.MOV_R,  # MOVSXD
            0x8B: MicroopKind.MOV_R,
        }

        if op in _ALU_RM_R:
            kind = _ALU_RM_R[op]
            width_bits = 64 if rex_w else 32
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated ModRM for 0x{op:02x}")
            modrm = code[pos]
            pos += 1
            mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
            src = _GPRS[reg_f | (rex_r << 3)]
            if mod == 3:
                dst = _GPRS[rm | (rex_b << 3)]
                if kind in (MicroopKind.CMP_R, MicroopKind.TEST_R):
                    mops.append(Microop(kind, [Operand.reg(dst), Operand.reg(src), Operand.imm(width_bits)]))
                else:
                    mops.append(Microop(kind, [Operand.reg(dst), Operand.reg(src)]))
                if not rex_w and kind not in (MicroopKind.CMP_R, MicroopKind.TEST_R):
                    _emit_zext32(mops, dst)
                if kind in (MicroopKind.ADD_R, MicroopKind.SUB_R, MicroopKind.AND_R, MicroopKind.OR_R, MicroopKind.XOR_R):
                    _emit_alu_flags_cmp(mops, dst, width_bits)
            else:
                base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                if kind == MicroopKind.MOV_R:
                    store_ops = [Operand.mem(eff_base, eff_disp), Operand.reg(src)]
                    if not rex_w:
                        store_ops.append(Operand.imm(4))
                    mops.append(Microop(MicroopKind.STORE_R, store_ops))
                else:
                    scratch = _SCRATCH_VAL
                    mops.append(Microop(MicroopKind.LOAD_R, _load_mem_ops(scratch, eff_base, eff_disp, 8 if rex_w else 4)))
                    if kind in (MicroopKind.CMP_R, MicroopKind.TEST_R):
                        mops.append(Microop(kind, [Operand.reg(scratch), Operand.reg(src), Operand.imm(width_bits)]))
                    else:
                        mops.append(Microop(kind, [Operand.reg(scratch), Operand.reg(src)]))
                        store_ops = [Operand.mem(eff_base, eff_disp), Operand.reg(scratch)]
                        if not rex_w:
                            _emit_zext32(mops, scratch)
                            store_ops.append(Operand.imm(4))
                        mops.append(Microop(MicroopKind.STORE_R, store_ops))
                        _emit_alu_flags_cmp(mops, scratch, width_bits)
            continue

        if op in _ALU_R_RM:
            kind = _ALU_R_RM[op]
            width_bits = 64 if rex_w else 32
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated ModRM for 0x{op:02x}")
            modrm = code[pos]
            pos += 1
            mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
            dst = _GPRS[reg_f | (rex_r << 3)]
            if mod == 3:
                src = _GPRS[rm | (rex_b << 3)]
                if kind == MicroopKind.CMP_R:
                    mops.append(Microop(kind, [Operand.reg(dst), Operand.reg(src), Operand.imm(width_bits)]))
                else:
                    mops.append(Microop(kind, [Operand.reg(dst), Operand.reg(src)]))
                if op == 0x63:
                    if rex_w:
                        _emit_sext32(mops, dst)
                    else:
                        _emit_zext32(mops, dst)
                elif not rex_w and kind != MicroopKind.CMP_R:
                    _emit_zext32(mops, dst)
                if kind in (MicroopKind.ADD_R, MicroopKind.SUB_R, MicroopKind.AND_R, MicroopKind.OR_R, MicroopKind.XOR_R):
                    _emit_alu_flags_cmp(mops, dst, width_bits)
            else:
                base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                load_bytes = 4 if (op == 0x63 or not rex_w) else 8
                if kind == MicroopKind.MOV_R:
                    mops.append(Microop(MicroopKind.LOAD_R, _load_mem_ops(dst, eff_base, eff_disp, load_bytes)))
                    if op == 0x63:
                        if rex_w:
                            _emit_sext32(mops, dst)
                        else:
                            _emit_zext32(mops, dst)
                    elif not rex_w:
                        _emit_zext32(mops, dst)
                else:
                    scratch = _SCRATCH_VAL
                    mops.append(Microop(MicroopKind.LOAD_R, _load_mem_ops(scratch, eff_base, eff_disp, load_bytes)))
                    if kind == MicroopKind.CMP_R:
                        mops.append(Microop(kind, [Operand.reg(dst), Operand.reg(scratch), Operand.imm(width_bits)]))
                    else:
                        mops.append(Microop(kind, [Operand.reg(dst), Operand.reg(scratch)]))
                    if not rex_w and kind != MicroopKind.CMP_R:
                        _emit_zext32(mops, dst)
                    if kind in (MicroopKind.ADD_R, MicroopKind.SUB_R, MicroopKind.AND_R, MicroopKind.OR_R, MicroopKind.XOR_R):
                        _emit_alu_flags_cmp(mops, dst, width_bits)
            continue

        # LEA r32/r64, [mem] (0x8D)
        if op == 0x8D:
            if span_tracker is not None:
                _sw = _parse_switch_lea_suffix(code, insn_off)
                if _sw is not None:
                    spans = span_tracker.spans
                    k = len(spans) - 1
                    skipped = 0
                    while (
                        k >= 0
                        and skipped < _SWITCH_MAX_INTERVENING_INSNS
                        and _switch_intervening_span_ok(
                            code, spans[k][0], spans[k][1], _sw.index_reg_idx
                        )
                    ):
                        k -= 1
                        skipped += 1
                    ja_target: Optional[int] = None
                    bound: Optional[int] = None
                    if k >= 1:
                        ja_target = _parse_switch_ja_span(
                            code, spans[k][0], spans[k][1]
                        )
                        if ja_target is not None:
                            bound = _parse_switch_cmp_imm_span(
                                code,
                                spans[k - 1][0],
                                spans[k - 1][1],
                                _sw.index_reg_idx,
                            )
                    if ja_target is not None and bound is not None and bound >= 0:
                        entries = bound + 1
                        if entries > _MAX_SWITCH_TABLE_ENTRIES:
                            raise ElfLiftError(
                                f"{fn_name}+0x{insn_off:x}: switch jump table has {entries} entries "
                                f"(limit {_MAX_SWITCH_TABLE_ENTRIES})"
                            )
                        if switch_entries_used + entries > _MAX_SWITCH_ENTRIES_PER_FUNCTION:
                            raise ElfLiftError(
                                f"{fn_name}+0x{insn_off:x}: Excessive cumulative switch jump-table "
                                f"expansion per-function budget "
                                f"({switch_entries_used + entries} > "
                                f"{_MAX_SWITCH_ENTRIES_PER_FUNCTION})"
                            )
                        pending_entries = switch_entries_used + entries
                        if switch_expansion_budget is not None:
                            switch_expansion_budget.reserve(entries)
                        switch_entries_used = pending_entries
                        # Preserve the architectural LEA base value in the lift's
                        # relocated data-address space (same value normal LEA decoding
                        # would compute) and the MOVSXD/ADD destination value per case.
                        disp_field_off = _sw.lea_end - 4
                        rel = reloc_targets.get(disp_field_off)
                        if relocatable_switch_tables:
                            if rel is None:
                                raise ElfLiftError(
                                    f"{fn_name}+0x{insn_off:x}: switch jump table LEA has no "
                                    f"resolved data relocation"
                                )
                            rel_type, rel_sym_addr, rel_addend = rel
                            if rel_type not in (R_X86_64_PC32, R_X86_64_PLT32):
                                raise ElfLiftError(
                                    f"{fn_name}+0x{insn_off:x}: unsupported switch jump table "
                                    f"LEA relocation type {rel_type}"
                                )
                            table_va = (
                                rel_sym_addr + rel_addend + 4
                            ) & 0xFFFFFFFFFFFFFFFF
                            lea_value = table_va
                        else:
                            table_va = (
                                switch_code_base + _sw.lea_end + _sw.disp32
                            ) & 0xFFFFFFFFFFFFFFFF
                            if rel is not None and rel[0] in (R_X86_64_PC32, R_X86_64_PLT32):
                                lea_value = (rel[1] + rel[2] + 4) & 0xFFFFFFFFFFFFFFFF
                            elif vaddr_resolver is not None:
                                resolved_table = vaddr_resolver(table_va)
                                if resolved_table is None:
                                    raise ElfLiftError(
                                        f"{fn_name}+0x{insn_off:x}: switch jump table LEA target "
                                        f"0x{table_va:x} not mapped for register effects"
                                    )
                                lea_value = resolved_table & 0xFFFFFFFFFFFFFFFF
                            else:
                                # Direct synthetic lift_function_bytes use without a data
                                # relocation/resolver: keep the link-time table address.
                                lea_value = table_va
                        table_bytes = _lookup_readonly_range(
                            readonly_data_ranges, table_va, entries * 4
                        )
                        if table_bytes is None:
                            raise ElfLiftError(
                                f"{fn_name}+0x{insn_off:x}: switch jump table at 0x{table_va:x} "
                                f"({entries * 4} bytes) is outside supplied read-only data ranges"
                            )
                        targets: List[Tuple[int, int, int, int]] = []
                        for i in range(entries):
                            (raw_rel,) = struct.unpack_from("<i", table_bytes, i * 4)
                            rel_s = _s32(raw_rel)
                            target_va = (table_va + rel_s) & 0xFFFFFFFFFFFFFFFF
                            target_off = target_va - switch_code_base
                            if target_off < 0 or target_off >= n:
                                raise ElfLiftError(
                                    f"{fn_name}+0x{insn_off:x}: switch jump table entry {i} "
                                    f"target 0x{target_va:x} is outside the function"
                                )
                            dst_value = (lea_value + rel_s) & 0xFFFFFFFFFFFFFFFF
                            flag_ops = _switch_add_flag_cmp_operands(lea_value, rel_s)
                            if flag_ops is None:
                                raise ElfLiftError(
                                    f"{fn_name}+0x{insn_off:x}: switch jump table entry {i} "
                                    f"ADD target-entry flags (base=0x{lea_value:x}, "
                                    f"rel32={rel_s}) cannot be modeled fail-closed"
                                )
                            targets.append((target_off, dst_value, flag_ops[0], flag_ops[1]))
                        base_reg = _GPRS[_sw.base_reg_idx]
                        dst_reg = _GPRS[_sw.dst_reg_idx]
                        mops.append(Microop(
                            MicroopKind.LOAD_IMM,
                            [Operand.reg(base_reg), Operand.imm(lea_value)],
                        ))
                        dispatch_br_indices: List[int] = []
                        for i, _target in enumerate(targets):
                            mops.append(Microop(
                                MicroopKind.CMP_R,
                                [
                                    Operand.reg(_GPRS[_sw.index_reg_idx]),
                                    Operand.imm(i),
                                    Operand.imm(64),
                                ],
                            ))
                            mop_idx = len(mops)
                            mops.append(Microop(
                                MicroopKind.BR_IF,
                                [Operand.label(0), Operand.cond(CC_EQ)],
                            ))
                            dispatch_br_indices.append(mop_idx)
                        # Fallback for totality; values 0..N are covered by the ladder.
                        mop_idx = len(mops)
                        mops.append(Microop(MicroopKind.BR, [Operand.label(0)]))
                        branch_fixups.append((mop_idx, 0, ja_target, insn_off))
                        for (target_off, dst_value, cmp_x, cmp_y), br_idx in zip(
                            targets, dispatch_br_indices
                        ):
                            stub_idx = len(mops)
                            mops[br_idx].operands[0] = Operand.label(stub_idx)
                            mops.append(Microop(
                                MicroopKind.LOAD_IMM,
                                [Operand.reg(dst_reg), Operand.imm(dst_value)],
                            ))
                            # Original ADD dst,base sets result flags before JMP; use
                            # statically chosen CMP operands that reproduce CF/ZF/SF/LT
                            # (including CF=1 for negative sign-extended rel32 offsets).
                            mops.append(Microop(
                                MicroopKind.LOAD_IMM,
                                [Operand.reg(_SCRATCH_TMP1), Operand.imm(cmp_x)],
                            ))
                            mops.append(Microop(
                                MicroopKind.LOAD_IMM,
                                [Operand.reg(_SCRATCH_TMP2), Operand.imm(cmp_y)],
                            ))
                            mops.append(Microop(
                                MicroopKind.CMP_R,
                                [
                                    Operand.reg(_SCRATCH_TMP1),
                                    Operand.reg(_SCRATCH_TMP2),
                                    Operand.imm(64),
                                ],
                            ))
                            mop_idx = len(mops)
                            mops.append(Microop(MicroopKind.BR, [Operand.label(0)]))
                            branch_fixups.append((mop_idx, 0, target_off, insn_off))
                        pos = _sw.end_pos
                        continue
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated LEA ModRM")
            modrm = code[pos]
            pos += 1
            mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
            if mod == 3:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: invalid register operand in LEA")
            dst = _GPRS[reg_f | (rex_r << 3)]
            base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
            _emit_addr_calc(mops, dst, base, index, scale, disp)
            if not rex_w:
                _emit_zext32(mops, dst)
            continue

        # ALU r/m, imm32 (0x81) or imm8 (0x83)
        if op in (0x81, 0x83):
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated ModRM for 0x{op:02x}")
            modrm = code[pos]
            pos += 1
            mod, subop, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
            _SUBOP_MAP = {
                0: MicroopKind.ADD_R,
                1: MicroopKind.OR_R,
                4: MicroopKind.AND_R,
                5: MicroopKind.SUB_R,
                6: MicroopKind.XOR_R,
                7: MicroopKind.CMP_R,
            }
            if subop not in _SUBOP_MAP:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported 0x{op:02x} /{subop}")
            kind = _SUBOP_MAP[subop]
            base = index = None
            scale = 1
            disp = 0
            if mod != 3:
                base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off, 1 if op == 0x83 else 4)
            if op == 0x83:
                if pos >= n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated imm8 for 0x83")
                imm = _s8(code[pos])
                pos += 1
            else:
                if pos + 4 > n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated imm32 for 0x81")
                imm_pos = pos
                imm = struct.unpack_from("<i", code, pos)[0]
                pos += 4
                imm = _abs_imm(imm_pos, imm, insn_off)
            width_bits = 64 if rex_w else 32
            if mod == 3:
                dst = _GPRS[rm | (rex_b << 3)]
                if kind == MicroopKind.CMP_R:
                    mops.append(Microop(kind, [Operand.reg(dst), Operand.imm(imm), Operand.imm(width_bits)]))
                else:
                    mops.append(Microop(kind, [Operand.reg(dst), Operand.imm(imm)]))
                if not rex_w and kind != MicroopKind.CMP_R:
                    _emit_zext32(mops, dst)
                if kind != MicroopKind.CMP_R:
                    _emit_alu_flags_cmp(mops, dst, width_bits)
            else:
                eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                scratch = _SCRATCH_VAL
                mops.append(Microop(MicroopKind.LOAD_R, _load_mem_ops(scratch, eff_base, eff_disp, 8 if rex_w else 4)))
                if kind == MicroopKind.CMP_R:
                    mops.append(Microop(kind, [Operand.reg(scratch), Operand.imm(imm), Operand.imm(width_bits)]))
                else:
                    mops.append(Microop(kind, [Operand.reg(scratch), Operand.imm(imm)]))
                    store_ops = [Operand.mem(eff_base, eff_disp), Operand.reg(scratch)]
                    if not rex_w:
                        _emit_zext32(mops, scratch)
                        store_ops.append(Operand.imm(4))
                    mops.append(Microop(MicroopKind.STORE_R, store_ops))
                    _emit_alu_flags_cmp(mops, scratch, width_bits)
            continue

        # MOV r/m8, imm8 (0xC6 /0)
        if op == 0xC6:
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated ModRM for 0xC6")
            modrm = code[pos]
            pos += 1
            mod, subop, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
            if subop != 0:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported 0xC6 /{subop}")
            base = index = None
            scale = 1
            disp = 0
            if mod != 3:
                base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off, 1)
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated imm8 for 0xC6")
            imm8 = code[pos]
            pos += 1
            if mod == 3:
                dst, dst_high = _decode_byte_reg(rm, has_rex, rex_b)
                _emit_mov_byte_imm_reg(mops, dst, dst_high, imm8)
            else:
                eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                tmp = _SCRATCH_TMP1
                mops.append(Microop(MicroopKind.LOAD_IMM, [Operand.reg(tmp), Operand.imm(imm8)]))
                mops.append(Microop(MicroopKind.STORE_BYTE_R, [Operand.mem(eff_base, eff_disp), Operand.reg(tmp)]))
            continue

        # MOV r/m, imm32 (0xC7 /0)
        if op == 0xC7:
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated ModRM for 0xC7")
            modrm = code[pos]
            pos += 1
            mod, subop, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
            if subop != 0:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported 0xC7 /{subop}")
            base = index = None
            scale = 1
            disp = 0
            if mod != 3:
                base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off, 4)
            if pos + 4 > n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated imm32 for 0xC7")
            imm_pos = pos
            imm = struct.unpack_from("<i", code, pos)[0]
            pos += 4
            imm = _abs_imm(imm_pos, imm, insn_off)
            if mod == 3:
                dst = _GPRS[rm | (rex_b << 3)]
                val = imm if rex_w else (imm & 0xFFFFFFFF)
                mops.append(Microop(MicroopKind.LOAD_IMM, [Operand.reg(dst), Operand.imm(val)]))
            else:
                eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                scratch = _SCRATCH_VAL
                mops.append(Microop(MicroopKind.LOAD_IMM, [Operand.reg(scratch), Operand.imm(imm)]))
                store_ops = [Operand.mem(eff_base, eff_disp), Operand.reg(scratch)]
                if not rex_w:
                    store_ops.append(Operand.imm(4))
                mops.append(Microop(MicroopKind.STORE_R, store_ops))
            continue

        # IMUL r, r/m, imm8 (0x6B) or imm32 (0x69)
        if op in (0x69, 0x6B):
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated ModRM for IMUL 0x{op:02x}")
            modrm = code[pos]
            pos += 1
            mod, reg_f, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
            dst = _GPRS[reg_f | (rex_r << 3)]
            base = index = None
            scale = 1
            disp = 0
            if mod != 3:
                base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off, 1 if op == 0x6B else 4)
            if op == 0x6B:
                if pos >= n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated imm8 for 0x6B")
                imm = _s8(code[pos])
                pos += 1
            else:
                if pos + 4 > n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated imm32 for 0x69")
                imm_pos = pos
                imm = struct.unpack_from("<i", code, pos)[0]
                pos += 4
                imm = _abs_imm(imm_pos, imm, insn_off)
            if mod == 3:
                src = _GPRS[rm | (rex_b << 3)]
                if dst != src:
                    mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(dst), Operand.reg(src)]))
            else:
                eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                mops.append(Microop(MicroopKind.LOAD_R, _load_mem_ops(dst, eff_base, eff_disp, 8 if rex_w else 4)))
            mops.append(Microop(MicroopKind.MUL_R, [Operand.reg(dst), Operand.imm(imm)]))
            if not rex_w:
                _emit_zext32(mops, dst)
            continue

        # Byte shifts: 0xC0 (imm8), 0xD0 (by 1), 0xD2 (by CL)
        if op in (0xC0, 0xD0, 0xD2):
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated ModRM for byte shift 0x{op:02x}")
            modrm = code[pos]
            pos += 1
            mod, subop, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
            base = index = None
            scale = 1
            disp = 0
            if mod != 3:
                base, index, scale, disp, pos = _decode_mem(
                    pos, mod, rm, rex_b, rex_x, insn_off, 1 if op == 0xC0 else 0,
                )
            count_reg = RCX if op == 0xD2 else None
            count_imm = 1 if op == 0xD0 else None
            if op == 0xC0:
                if pos >= n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated byte shift imm8")
                count_imm = code[pos]
                pos += 1
            count_op = Operand.reg(count_reg) if count_reg is not None else Operand.imm(count_imm or 0)
            if mod == 3:
                if not has_rex and rm >= 4:
                    shift_map = {4: MicroopKind.SHL_R, 5: MicroopKind.SHR_R, 7: MicroopKind.SAR_R}
                    if target is not Target.X86_64Linux or subop not in shift_map:
                        raise ElfLiftError(
                            f"{fn_name}+0x{insn_off:x}: unsupported high-byte shift/rotate fail-closed"
                        )
                    dst, high = _decode_byte_reg(rm, has_rex, rex_b)
                    tmp = _SCRATCH_TMP1
                    # Extraction and merge use flag-inert MOM operations. The
                    # width-aware shift alone supplies the architectural flags,
                    # including preservation when the masked count is zero.
                    _emit_read_byte_reg(mops, tmp, dst, high)
                    mops.append(Microop(shift_map[subop], [Operand.reg(tmp), count_op, Operand.imm(1)]))
                    _emit_write_byte_reg(mops, dst, high, tmp)
                    continue
                dst = _GPRS[rm | (rex_b << 3)]
                if subop in (0, 1):
                    rot_kind = MicroopKind.ROL_R if subop == 0 else MicroopKind.ROR_R
                    mops.append(Microop(rot_kind, [Operand.reg(dst), count_op, Operand.imm(1)]))
                    continue
                shift_map = {4: MicroopKind.SHL_R, 5: MicroopKind.SHR_R, 7: MicroopKind.SAR_R}
                if subop not in shift_map:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported byte shift 0x{op:02x} /{subop}")
                mops.append(Microop(shift_map[subop], [Operand.reg(dst), count_op, Operand.imm(1)]))
                continue
            if target is not Target.X86_64Linux:
                raise ElfLiftError(
                    f"{fn_name}+0x{insn_off:x}: byte memory-destination shift/rotate "
                    f"0x{op:02x} unsupported target {target!r} fail-closed"
                )
            if subop in (0, 1):
                kind = MicroopKind.ROL_R if subop == 0 else MicroopKind.ROR_R
            else:
                shift_map = {4: MicroopKind.SHL_R, 5: MicroopKind.SHR_R, 7: MicroopKind.SAR_R}
                if subop not in shift_map:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported byte shift 0x{op:02x} /{subop}")
                kind = shift_map[subop]
            eff_base, eff_disp = _checked_mem_rmw_addr(
                mops, base, index, scale, disp, fn_name, insn_off,
                f"byte shift/rotate 0x{op:02x}",
            )
            _emit_mem_shift_rotate(mops, kind, eff_base, eff_disp, count_op, 1)
            continue

        # Shifts: 0xC1 (imm8), 0xD1 (by 1), 0xD3 (by CL)
        if op in (0xC1, 0xD1, 0xD3):
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated ModRM for shift 0x{op:02x}")
            modrm = code[pos]
            pos += 1
            mod, subop, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
            base = index = None
            scale = 1
            disp = 0
            if mod != 3:
                base, index, scale, disp, pos = _decode_mem(
                    pos, mod, rm, rex_b, rex_x, insn_off, 1 if op == 0xC1 else 0,
                )
            if op == 0xC1:
                if pos >= n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated shift imm8")
                sh = code[pos]
                pos += 1
                count_op = Operand.imm(sh)
            elif op == 0xD1:
                count_op = Operand.imm(1)
            else:
                count_op = Operand.reg(RCX)
            width = 8 if rex_w else 4
            if mod == 3:
                dst = _GPRS[rm | (rex_b << 3)]
                if subop in (0, 1):
                    rot_kind = MicroopKind.ROL_R if subop == 0 else MicroopKind.ROR_R
                    mops.append(Microop(
                        rot_kind, [Operand.reg(dst), count_op, Operand.imm(width)],
                    ))
                    continue
                _SHIFT_MAP = {4: MicroopKind.SHL_R, 5: MicroopKind.SHR_R, 7: MicroopKind.SAR_R}
                if subop not in _SHIFT_MAP:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported shift 0x{op:02x} /{subop}")
                kind = _SHIFT_MAP[subop]
                mops.append(Microop(
                    kind, [Operand.reg(dst), count_op, Operand.imm(width)],
                ))
                continue
            if target is not Target.X86_64Linux:
                raise ElfLiftError(
                    f"{fn_name}+0x{insn_off:x}: memory-destination shift/rotate "
                    f"0x{op:02x} unsupported target {target!r} fail-closed"
                )
            if subop in (0, 1):
                kind = MicroopKind.ROL_R if subop == 0 else MicroopKind.ROR_R
            else:
                _SHIFT_MAP = {4: MicroopKind.SHL_R, 5: MicroopKind.SHR_R, 7: MicroopKind.SAR_R}
                if subop not in _SHIFT_MAP:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported shift 0x{op:02x} /{subop}")
                kind = _SHIFT_MAP[subop]
            eff_base, eff_disp = _checked_mem_rmw_addr(
                mops, base, index, scale, disp, fn_name, insn_off,
                f"shift/rotate 0x{op:02x}",
            )
            _emit_mem_shift_rotate(mops, kind, eff_base, eff_disp, count_op, width)
            continue

        # Group 3 byte (0xF6): /0,/1 TEST imm8, /2 NOT, /3 NEG (reg or mem)
        if op == 0xF6:
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated ModRM for 0xF6")
            modrm = code[pos]
            pos += 1
            mod, subop, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
            base = index = None
            scale = 1
            disp = 0
            if mod != 3:
                base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off, 1 if subop in (0, 1) else 0)
            if subop in (0, 1):
                if pos >= n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated imm8 for 0xF6 /{subop}")
                imm8 = code[pos]
                pos += 1
                if mod == 3:
                    dst, dst_high = _decode_byte_reg(rm, has_rex, rex_b)
                    t1 = _SCRATCH_TMP1
                    _emit_read_byte_reg(mops, t1, dst, dst_high)
                    mops.append(Microop(MicroopKind.TEST_R, [Operand.reg(t1), Operand.imm(imm8), Operand.imm(8)]))
                else:
                    eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                    t1 = _SCRATCH_TMP1
                    mops.append(Microop(MicroopKind.LOAD_BYTE_R, [Operand.reg(t1), Operand.mem(eff_base, eff_disp)]))
                    mops.append(Microop(MicroopKind.TEST_R, [Operand.reg(t1), Operand.imm(imm8), Operand.imm(8)]))
            elif subop in (2, 3):
                t1 = _SCRATCH_TMP1
                if mod == 3:
                    dst, dst_high = _decode_byte_reg(rm, has_rex, rex_b)
                    _emit_read_byte_reg(mops, t1, dst, dst_high)
                    if subop == 2:
                        mops.append(Microop(MicroopKind.NOT_R, [Operand.reg(t1)]))
                    else:
                        mops.append(Microop(MicroopKind.NEG_R, [Operand.reg(t1)]))
                    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(t1), Operand.imm(0xFF)]))
                    _emit_write_byte_reg(mops, dst, dst_high, t1)
                    if subop == 3:
                        _emit_alu_flags_cmp(mops, t1, 8)
                else:
                    eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                    mops.append(Microop(MicroopKind.LOAD_BYTE_R, [Operand.reg(t1), Operand.mem(eff_base, eff_disp)]))
                    if subop == 2:
                        mops.append(Microop(MicroopKind.NOT_R, [Operand.reg(t1)]))
                    else:
                        mops.append(Microop(MicroopKind.NEG_R, [Operand.reg(t1)]))
                    mops.append(Microop(MicroopKind.AND_R, [Operand.reg(t1), Operand.imm(0xFF)]))
                    mops.append(Microop(MicroopKind.STORE_BYTE_R, [Operand.mem(eff_base, eff_disp), Operand.reg(t1)]))
                    if subop == 3:
                        _emit_alu_flags_cmp(mops, t1, 8)
            else:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported 0xF6 /{subop}")
            continue

        # CQO / CDQ (0x99): sign-extend RAX -> RDX:RAX (or EAX -> EDX:EAX)
        if op == 0x99:
            rdx_reg = _GPRS[2]
            mops.append(Microop(MicroopKind.MOV_R, [Operand.reg(rdx_reg), Operand.reg(RAX)]))
            if rex_w:
                # Extract bit 63 -> -1 if set else 0 (exact for signed or unsigned Python ints)
                mops.append(Microop(MicroopKind.AND_R, [Operand.reg(rdx_reg), Operand.imm(1 << 63)]))
                mops.append(Microop(MicroopKind.SHR_R, [Operand.reg(rdx_reg), Operand.imm(63)]))
                mops.append(Microop(MicroopKind.NEG_R, [Operand.reg(rdx_reg)]))
            else:
                # Extract bit 31 -> 0xFFFFFFFF if set else 0 (zero-extended into RDX)
                mops.append(Microop(MicroopKind.AND_R, [Operand.reg(rdx_reg), Operand.imm(1 << 31)]))
                mops.append(Microop(MicroopKind.SHR_R, [Operand.reg(rdx_reg), Operand.imm(31)]))
                mops.append(Microop(MicroopKind.NEG_R, [Operand.reg(rdx_reg)]))
                mops.append(Microop(MicroopKind.AND_R, [Operand.reg(rdx_reg), Operand.imm(0xFFFFFFFF)]))
            continue

        # Unary / Test / Div 0xF7: /0 TEST r/m, imm32, /2 NOT, /3 NEG, /6 DIV, /7 IDIV
        if op == 0xF7:
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated ModRM for 0xF7")
            modrm = code[pos]
            pos += 1
            mod, subop, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
            if subop in (6, 7):
                if mod == 3:
                    divisor = _GPRS[rm | (rex_b << 3)]
                else:
                    base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                    eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                    divisor = _SCRATCH_VAL
                    mops.append(Microop(MicroopKind.LOAD_R, _load_mem_ops(divisor, eff_base, eff_disp, 8 if rex_w else 4)))
                div_kind = MicroopKind.UDIV_R if subop == 6 else MicroopKind.DIV_R
                width = 64 if rex_w else 32
                mops.append(Microop(
                    div_kind,
                    [Operand.reg(RAX), Operand.reg(divisor), Operand.reg(_GPRS[2]), Operand.imm(width)],
                ))
                continue
            if subop in (4, 5):
                if mod == 3:
                    operand = _GPRS[rm | (rex_b << 3)]
                else:
                    base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                    eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                    operand = _SCRATCH_VAL
                    mops.append(Microop(MicroopKind.LOAD_R, _load_mem_ops(operand, eff_base, eff_disp, 8 if rex_w else 4)))
                mul_kind = MicroopKind.MUL_WIDE if subop == 4 else MicroopKind.IMUL_WIDE
                mops.append(Microop(mul_kind, [Operand.reg(operand), Operand.imm(8 if rex_w else 4)]))
                continue
            width_bits = 64 if rex_w else 32
            if subop in (0, 1):
                base = index = None
                scale = 1
                disp = 0
                if mod != 3:
                    base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off, 4)
                if pos + 4 > n:
                    raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated imm32 for 0xF7 /{subop}")
                imm_pos = pos
                imm32 = struct.unpack_from("<i", code, pos)[0]
                pos += 4
                imm32 = _abs_imm(imm_pos, imm32, insn_off)
                if mod == 3:
                    dst = _GPRS[rm | (rex_b << 3)]
                    mops.append(Microop(MicroopKind.TEST_R, [Operand.reg(dst), Operand.imm(imm32), Operand.imm(width_bits)]))
                else:
                    eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                    scr = _SCRATCH_VAL
                    mops.append(Microop(MicroopKind.LOAD_R, _load_mem_ops(scr, eff_base, eff_disp, 8 if rex_w else 4)))
                    mops.append(Microop(MicroopKind.TEST_R, [Operand.reg(scr), Operand.imm(imm32), Operand.imm(width_bits)]))
            elif subop in (2, 3):
                if mod == 3:
                    dst = _GPRS[rm | (rex_b << 3)]
                    if subop == 2:
                        mops.append(Microop(MicroopKind.NOT_R, [Operand.reg(dst)]))
                    else:
                        _emit_neg_flags(mops, dst, width_bits)
                        mops.append(Microop(MicroopKind.NEG_R, [Operand.reg(dst)]))
                    if not rex_w:
                        _emit_zext32(mops, dst)
                else:
                    base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                    eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                    scr = _SCRATCH_VAL
                    mops.append(Microop(MicroopKind.LOAD_R, _load_mem_ops(scr, eff_base, eff_disp, 8 if rex_w else 4)))
                    if subop == 2:
                        mops.append(Microop(MicroopKind.NOT_R, [Operand.reg(scr)]))
                    else:
                        _emit_neg_flags(mops, scr, width_bits)
                        mops.append(Microop(MicroopKind.NEG_R, [Operand.reg(scr)]))
                    store_ops = [Operand.mem(eff_base, eff_disp), Operand.reg(scr)]
                    if not rex_w:
                        _emit_zext32(mops, scr)
                        store_ops.append(Operand.imm(4))
                    mops.append(Microop(MicroopKind.STORE_R, store_ops))
            else:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported 0xF7 /{subop}")
            continue

        # Short RAX-imm32 forms: ADD (0x05), OR (0x0D), AND (0x25), SUB (0x2D), XOR (0x35), CMP (0x3D)
        if op in (0x05, 0x0D, 0x25, 0x2D, 0x35, 0x3D):
            if pos + 4 > n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated imm32 for 0x{op:02x}")
            imm_pos = pos
            imm = struct.unpack_from("<i", code, pos)[0]
            pos += 4
            imm = _abs_imm(imm_pos, imm, insn_off)
            kind = {
                0x05: MicroopKind.ADD_R,
                0x0D: MicroopKind.OR_R,
                0x25: MicroopKind.AND_R,
                0x2D: MicroopKind.SUB_R,
                0x35: MicroopKind.XOR_R,
                0x3D: MicroopKind.CMP_R,
            }[op]
            if kind == MicroopKind.CMP_R:
                mops.append(Microop(kind, [Operand.reg(RAX), Operand.imm(imm), Operand.imm(64 if rex_w else 32)]))
            else:
                mops.append(Microop(kind, [Operand.reg(RAX), Operand.imm(imm)]))
                if not rex_w:
                    _emit_zext32(mops, RAX)
            continue

        # Group 5 (0xFF): /0 INC r/m, /1 DEC r/m; /2,/4 indirect call/jmp fail closed with diagnostics.
        if op == 0xFF:
            if pos >= n:
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: truncated ModRM for 0xFF")
            modrm = code[pos]
            pos += 1
            mod, subop, rm = (modrm >> 6) & 3, (modrm >> 3) & 7, modrm & 7
            if subop in (2, 4):
                mnemonic = "call" if subop == 2 else "jmp"
                if mod == 3:
                    reg = _GPRS[rm | (rex_b << 3)]
                    raise ElfLiftError(
                        f"{fn_name}+0x{insn_off:x}: unsupported indirect register {mnemonic} "
                        f"(0xFF /{subop} via {reg})"
                    )
                _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                raise ElfLiftError(
                    f"{fn_name}+0x{insn_off:x}: unsupported indirect memory {mnemonic} (0xFF /{subop})"
                )
            if subop not in (0, 1):
                raise ElfLiftError(f"{fn_name}+0x{insn_off:x}: unsupported 0xFF /{subop}")
            inc_kind = MicroopKind.ADD_R if subop == 0 else MicroopKind.SUB_R
            width_bits = 64 if rex_w else 32
            if mod == 3:
                dst = _GPRS[rm | (rex_b << 3)]
                mops.append(Microop(inc_kind, [Operand.reg(dst), Operand.imm(1)]))
                if not rex_w:
                    _emit_zext32(mops, dst)
                _emit_alu_flags_cmp(mops, dst, width_bits)
            else:
                base, index, scale, disp, pos = _decode_mem(pos, mod, rm, rex_b, rex_x, insn_off)
                eff_base, eff_disp = _emit_mem_addr_begin(mops, base, index, scale, disp)
                scratch = _SCRATCH_VAL
                mops.append(Microop(MicroopKind.LOAD_R, _load_mem_ops(scratch, eff_base, eff_disp, 8 if rex_w else 4)))
                mops.append(Microop(inc_kind, [Operand.reg(scratch), Operand.imm(1)]))
                store_ops = [Operand.mem(eff_base, eff_disp), Operand.reg(scratch)]
                if not rex_w:
                    _emit_zext32(mops, scratch)
                    store_ops.append(Operand.imm(4))
                mops.append(Microop(MicroopKind.STORE_R, store_ops))
                _emit_alu_flags_cmp(mops, scratch, width_bits)
            continue

        raise ElfLiftError(
            f"{fn_name}+0x{insn_off:x}: unsupported x86-64 opcode 0x{op:02x} "
            f"(bytes={code[insn_off:min(n, insn_off + 8)].hex()})"
        )

    _stamp_pending_segment()
    if span_tracker is not None and prev_insn_off is not None:
        span_tracker.record(prev_insn_off, n)

    # Resolve XMM temp placeholders (and Win64 GPR20 spill insertions) before
    # branch labels/off_to_mop are fixed so inserted mops shift targets safely.
    mops, off_to_mop, branch_fixups = _resolve_xmm_temp_placeholders(
        mops, fn_name, target, off_to_mop, branch_fixups,
    )

    # Resolve all intra-function branch targets (fail-closed if target is out of range or mid-instruction)
    for mop_idx, op_idx, target_off, src_off in branch_fixups:
        if target_off not in off_to_mop:
            raise ElfLiftError(
                f"{fn_name}+0x{src_off:x}: branch target 0x{target_off:x} does not land on an instruction boundary"
            )
        mops[mop_idx].operands[op_idx] = Operand.label(off_to_mop[target_off])

    mops = _prune_dead_alu_flag_cmps(mops)

    return MicroopFn(name=fn_name, microops=mops)


def lift_elf64_to_mom(
    data: bytes,
    module_name: str = "lifted_elf",
    fn_filter: Optional[List[str]] = None,
    *,
    data_base: Optional[int] = None,
    source_abi: str = "auto",
) -> MicroopCrate:
    """Parse an x86-64 ELF64 object/executable and lift its functions into a MOM MicroopCrate."""
    if source_abi not in ("auto", "mantleos-fat-v1"):
        raise ElfLiftError("unsupported source ABI")
    if data_base is not None:
        if isinstance(data_base, bool) or not isinstance(data_base, int):
            raise ElfLiftError(f"Explicit data_base must be an int (got {type(data_base).__name__})")
        if data_base < 0x10000 or data_base > 0x7FFF00000000 or (data_base & 0xFFF) != 0:
            raise ElfLiftError(
                f"Explicit data_base 0x{data_base:x} must be page-aligned within [0x10000, 0x7fff00000000]"
            )
    synth_data_base = GLOBAL_DATA_BASE if data_base is None else data_base
    obj = parse_elf64(data)
    text_sec = obj.sections_by_name.get(".text")
    if text_sec is None:
        raise ElfLiftError("ELF contains no .text section")
    linked = obj.e_type in (ET_EXEC, ET_DYN)
    text_vaddr_base = text_sec.sh_addr

    relocs_by_sec_off: Dict[int, ElfReloc] = {}
    for rl in obj.relocs_by_section.get(text_sec.index, []):
        relocs_by_sec_off[rl.r_offset] = rl

    # Materialize allocated non-executable data sections into a synthetic data
    # blob mapped at GLOBAL_DATA_BASE by MicroopInterpreter. For linked
    # ET_EXEC/ET_DYN, vaddr_ranges maps link-time section virtual addresses to
    # that blob so RIP-relative/absolute memory references resolve. Dynamic
    # R_X86_64_RELATIVE relocations (e.g. static-PIE data pointers) are applied
    # to the synthetic blob; all other dynamic relocation types (GOT/PLT
    # imports, GLOB_DAT/JUMP_SLOT, TLS, link-time pointer initializers in
    # ET_EXEC) remain unsupported/fail-closed. Unrelocated pointer immediates
    # are left raw.
    data_blob = bytearray()
    section_bases: Dict[int, int] = {}
    vaddr_ranges: List[Tuple[int, int, int]] = []
    mapped_sections: List[Tuple[int, int, int]] = []
    out_data_base: Optional[int] = None
    data_sections = [
        sec for sec in obj.sections
        if sec.index != 0 and sec.sh_size > 0
        and (sec.sh_flags & 0x2) and not (sec.sh_flags & 0x4)
        and sec.sh_type in (1, 8)  # PROGBITS or NOBITS
        and not sec.name.startswith((".note", ".eh_frame", ".gcc_except_table", ".tdata", ".tbss"))
    ]
    if obj.e_type == ET_EXEC and data_sections:
        # Map linked ET_EXEC data at its original virtual addresses so pointer
        # initializers already in the image stay valid without heuristic rewriting.
        min_vaddr = min(sec.sh_addr for sec in data_sections)
        max_end = max(sec.sh_addr + sec.sh_size for sec in data_sections)
        if data_base is not None and min_vaddr != data_base:
            raise ElfLiftError(
                f"Cannot relocate fixed-address linked ET_EXEC data (0x{min_vaddr:x}) "
                f"to explicit data_base 0x{data_base:x}"
            )
        if min_vaddr < 0x10000 or max_end - min_vaddr > 64 * 1024 * 1024:
            raise ElfLiftError(
                f"Linked ET_EXEC data range 0x{min_vaddr:x}..0x{max_end:x} cannot be mapped safely"
            )
        out_data_base = min_vaddr
        data_blob = bytearray(max_end - min_vaddr)
        for sec in data_sections:
            off = sec.sh_addr - min_vaddr
            section_bases[sec.index] = off
            mapped_sections.append((sec.sh_addr, sec.sh_addr + sec.sh_size, off))
            vaddr_ranges.append((sec.sh_addr, sec.sh_addr + sec.sh_size, sec.sh_addr))
            if sec.sh_type == 8:
                continue
            data_blob[off:off + sec.sh_size] = sec.data[:sec.sh_size].ljust(sec.sh_size, b"\x00")
    else:
        for sec in data_sections:
            aligned = (len(data_blob) + 15) & ~15
            if aligned > len(data_blob):
                data_blob.extend(b"\x00" * (aligned - len(data_blob)))
            section_bases[sec.index] = aligned
            mapped_sections.append((sec.sh_addr, sec.sh_addr + sec.sh_size, aligned))
            if linked:
                vaddr_ranges.append((sec.sh_addr, sec.sh_addr + sec.sh_size, synth_data_base + aligned))
            if sec.sh_type == 8:
                data_blob.extend(b"\x00" * sec.sh_size)
            else:
                data_blob.extend(sec.data[:sec.sh_size].ljust(sec.sh_size, b"\x00"))
        if data_base is not None and len(data_blob) > 0:
            out_data_base = data_base

    def _resolve_vaddr(vaddr: int) -> Optional[int]:
        for start, end, synth_base in vaddr_ranges:
            if start <= vaddr < end:
                return synth_base + (vaddr - start)
        return None

    def _blob_offset_for_vaddr(vaddr: int) -> Optional[int]:
        for start, end, blob_off in mapped_sections:
            if start <= vaddr < end:
                return blob_off + (vaddr - start)
        return None

    # Synthetic code base for ET_REL switch lowering (linked ELF uses its real
    # text VA). Keeping ET_REL text below the synthetic data blob matches the
    # usual .text-before-.rodata link relative-offset sign for ADD flags; the
    # relocatable switch path resolves tables by relocation, not raw disp.
    synth_text_base = text_vaddr_base if linked else 0

    # Read-only file-backed section byte ranges for lift-time switch table reads.
    # Linked ELF uses real VAs directly. ET_REL uses synthetic data addresses
    # and pre-resolves 4-byte PC32/PLT32 text relocations into table offsets so
    # the generic switch lowering can read .rodata tables in relocatable objects.
    readonly_data_ranges: List[Tuple[int, int, bytes]] = []
    if linked:
        for sec in data_sections:
            if sec.sh_type != 1 or (sec.sh_flags & 0x1):
                continue
            sec_bytes = bytes(sec.data[:sec.sh_size])
            if len(sec_bytes) != sec.sh_size:
                continue
            readonly_data_ranges.append((sec.sh_addr, sec.sh_addr + sec.sh_size, sec_bytes))
    else:
        sym_by_index = {sym.index: sym for sym in obj.symbols}
        for sec in data_sections:
            if sec.sh_type != 1 or (sec.sh_flags & 0x1):
                continue
            sec_bytes = bytearray(sec.data[:sec.sh_size].ljust(sec.sh_size, b"\x00"))
            if len(sec_bytes) != sec.sh_size:
                continue
            range_start = synth_data_base + section_bases[sec.index]
            relocs = sorted(obj.relocs_by_section.get(sec.index, []), key=lambda r: r.r_offset)
            prev_end = -1
            clean = True
            for rl in relocs:
                if rl.r_type == R_X86_64_64:
                    width = 8
                elif rl.r_type in (R_X86_64_PC32, R_X86_64_PLT32, R_X86_64_32, R_X86_64_32S):
                    width = 4
                else:
                    clean = False
                    break
                if rl.r_offset < prev_end or rl.r_offset + width > len(sec_bytes):
                    clean = False
                    break
                prev_end = rl.r_offset + width
            if not clean:
                continue
            for rl in relocs:
                if rl.r_type in (R_X86_64_PC32, R_X86_64_PLT32):
                    sym = sym_by_index.get(rl.r_sym)
                    if sym is not None and sym.st_shndx == text_sec.index:
                        diff = (
                            synth_text_base + sym.st_value + rl.r_addend
                            - (range_start + rl.r_offset)
                        )
                        if -(1 << 31) <= diff < (1 << 31):
                            struct.pack_into("<i", sec_bytes, rl.r_offset, diff)
                            continue
                    struct.pack_into("<I", sec_bytes, rl.r_offset, 0)
                elif rl.r_type == R_X86_64_64:
                    sec_bytes[rl.r_offset:rl.r_offset + 8] = b"\x00" * 8
                else:
                    struct.pack_into("<I", sec_bytes, rl.r_offset, 0)
            readonly_data_ranges.append(
                (range_start, range_start + len(sec_bytes), bytes(sec_bytes))
            )

    # Resolve dynamic symbol names for import diagnostics.
    dyn_names: List[str] = []
    dynsym_sec = next((s for s in obj.sections if s.sh_type == 11), None)  # SHT_DYNSYM
    if dynsym_sec is not None and dynsym_sec.sh_entsize >= 24:
        dynstr = (
            obj.sections[dynsym_sec.sh_link].data
            if dynsym_sec.sh_link < len(obj.sections) else b""
        )
        for i in range(len(dynsym_sec.data) // dynsym_sec.sh_entsize):
            st_name = struct.unpack_from("<I", dynsym_sec.data, i * dynsym_sec.sh_entsize)[0]
            dyn_names.append(_read_cstr(dynstr, st_name) if st_name else "")

    # Apply dynamic relocations to the synthetic data blob. R_X86_64_RELATIVE
    # pointer initializers are applied; GLOB_DAT/JUMP_SLOT imports are recorded
    # for call-site diagnostics (the GOT slot itself stays unresolved and any
    # reference fails closed with the symbol name); all other types fail closed.
    import_got_by_vaddr: Dict[int, str] = {}
    for sec in obj.sections:
        if sec.sh_type != SHT_RELA:
            continue
        if sec.name not in (".rela.dyn", ".rela.plt"):
            continue
        if sec.sh_entsize < 24:
            raise ElfLiftError(f"Invalid RELA entsize {sec.sh_entsize} in {sec.name}")
        for i in range(len(sec.data) // sec.sh_entsize):
            r_offset, r_info, r_addend = struct.unpack_from("<QQq", sec.data, i * sec.sh_entsize)
            r_type = r_info & 0xFFFFFFFF
            r_sym = r_info >> 32
            sym_name = dyn_names[r_sym] if r_sym < len(dyn_names) and dyn_names[r_sym] else f"dynsym#{r_sym}"
            if r_type == 8:  # R_X86_64_RELATIVE
                field_off = _blob_offset_for_vaddr(r_offset)
                if field_off is None or field_off + 8 > len(data_blob):
                    raise ElfLiftError(
                        f"Dynamic R_X86_64_RELATIVE at 0x{r_offset:x} is outside mapped data"
                    )
                target_vaddr = r_addend & 0xFFFFFFFFFFFFFFFF
                synth_target = _resolve_vaddr(target_vaddr)
                if synth_target is None:
                    raise ElfLiftError(
                        f"Dynamic R_X86_64_RELATIVE target 0x{target_vaddr:x} is outside mapped data"
                    )
                struct.pack_into("<Q", data_blob, field_off, synth_target)
            elif r_type in (6, 7):  # R_X86_64_GLOB_DAT / R_X86_64_JUMP_SLOT
                import_got_by_vaddr[r_offset] = sym_name
            else:
                raise ElfLiftError(
                    f"Unsupported dynamic relocation type {r_type} (sym {r_sym} '{sym_name}') "
                    f"in {sec.name} at 0x{r_offset:x}"
                )

    # Build PLT entry -> import symbol diagnostics from jmp *got(%rip) stubs.
    plt_symbol_by_vaddr: Dict[int, str] = {}
    plt_section_ranges: List[Tuple[int, int, str]] = []
    for sec in obj.sections:
        if not sec.name.startswith(".plt") or sec.sh_size == 0:
            continue
        plt_section_ranges.append((sec.sh_addr, sec.sh_addr + sec.sh_size, sec.name))
        pdata = sec.data
        for off in range(0, max(0, len(pdata) - 6)):
            if pdata[off] == 0xFF and pdata[off + 1] == 0x25:
                disp = struct.unpack_from("<i", pdata, off + 2)[0]
                got_vaddr = sec.sh_addr + off + 6 + disp
                sym = import_got_by_vaddr.get(got_vaddr)
                if not sym:
                    continue
                block_start = sec.sh_addr + (off & ~15)
                block_end = min(sec.sh_addr + sec.sh_size, block_start + 16)
                for addr in range(block_start, block_end):
                    plt_symbol_by_vaddr.setdefault(addr, sym)

    data_sym_addrs: Dict[int, int] = {}
    for sym in obj.symbols:
        if sym.st_shndx in section_bases:
            if linked:
                resolved = _resolve_vaddr(sym.st_value)
                if resolved is not None:
                    data_sym_addrs[sym.index] = resolved
            else:
                data_sym_addrs[sym.index] = synth_data_base + section_bases[sym.st_shndx] + sym.st_value

    # Apply relocations that live in data sections (e.g. global pointer
    # initializers such as `.quad .LC0`). Unresolved symbols (e.g. text labels
    # in a jump table) are left untouched; code that consumes them still fails
    # closed at decode time if it needs a relocation we cannot resolve.
    for shndx, sec_base in section_bases.items():
        for rl in obj.relocs_by_section.get(shndx, []):
            sym_addr = data_sym_addrs.get(rl.r_sym)
            if sym_addr is None:
                continue
            off = sec_base + rl.r_offset
            if rl.r_type == R_X86_64_64:
                if off + 8 > len(data_blob):
                    continue
                val = (sym_addr + rl.r_addend) & 0xFFFFFFFFFFFFFFFF
                struct.pack_into("<Q", data_blob, off, val)
            elif rl.r_type in (R_X86_64_32, R_X86_64_32S):
                if off + 4 > len(data_blob):
                    continue
                val = (sym_addr + rl.r_addend) & 0xFFFFFFFF
                struct.pack_into("<I", data_blob, off, val)
            elif rl.r_type in (R_X86_64_PC32, R_X86_64_PLT32):
                if off + 4 > len(data_blob):
                    continue
                p_addr = synth_data_base + off
                val = (sym_addr + rl.r_addend - p_addr) & 0xFFFFFFFF
                struct.pack_into("<I", data_blob, off, val)

    # Collect defined STT_FUNC symbols in .text. Linked stripped binaries have
    # no function symbols, so fall back to entrypoint + direct-CALL-target
    # discovery and lift each discovered range as a synthetic function.
    func_syms = [
        sym for sym in obj.symbols
        if sym.st_type == STT_FUNC
        and sym.st_shndx == text_sec.index
        and sym.st_size > 0
        and sym.name
    ]

    if func_syms:
        func_syms.sort(key=lambda s: (s.st_value, s.name))
        func_entries: List[Tuple[str, int, int]] = []
        for sym in func_syms:
            text_off = (sym.st_value - text_vaddr_base) if linked else sym.st_value
            if text_off < 0 or text_off + sym.st_size > len(text_sec.data):
                raise ElfLiftError(
                    f"Function '{sym.name}' range 0x{sym.st_value:x}..0x{sym.st_value + sym.st_size:x} "
                    f"exceeds .text size 0x{len(text_sec.data):x}"
                )
            func_entries.append((sym.name, text_off, sym.st_size))
    elif linked:
        if not (text_vaddr_base <= obj.e_entry < text_vaddr_base + len(text_sec.data)):
            raise ElfLiftError(
                f"Entry point 0x{obj.e_entry:x} is outside .text "
                f"(0x{text_vaddr_base:x}..0x{text_vaddr_base + len(text_sec.data):x})"
            )
        entry_off = obj.e_entry - text_vaddr_base
        starts = {entry_off}
        pending = [entry_off]
        while pending:
            start = pending.pop()
            discovered: set = set()
            placeholder = {s: 0 for s in starts}
            try:
                lift_function_bytes(
                    fn_name=f"discover_{start:x}",
                    code=text_sec.data[start:],
                    fn_section_offset=start,
                    fn_ids_by_name={},
                    fn_ids_by_section_off=placeholder,
                    relocs_by_sec_off={},
                    data_sym_addrs=None,
                    code_vaddr_base=(text_vaddr_base + start) if linked else None,
                    switch_code_vaddr_base=synth_text_base + start,
                    vaddr_resolver=_resolve_vaddr,
                    discovered_calls=discovered,
                    plt_symbol_by_vaddr=plt_symbol_by_vaddr,
                    plt_section_ranges=plt_section_ranges,
                    import_got_by_vaddr=import_got_by_vaddr,
                    readonly_data_ranges=readonly_data_ranges,
                    relocatable_switch_tables=not linked,
                    target=Target.X86_64Linux,
                    source_abi=source_abi,
                )
            except ElfLiftError as exc:
                raise ElfLiftError(
                    f"stripped entrypoint discovery failed at .text+0x{start:x}: {exc}"
                )
            for target in sorted(discovered):
                if target < 0 or target >= len(text_sec.data):
                    raise ElfLiftError(
                        f"stripped entrypoint discovery found CALL target outside .text at 0x{target:x}"
                    )
                if target not in starts:
                    starts.add(target)
                    pending.append(target)
                    if len(starts) > 4096:
                        raise ElfLiftError(
                            "stripped entrypoint discovery exceeded 4096 functions"
                        )
        ordered = sorted(starts)
        func_entries = []
        for i, start in enumerate(ordered):
            end = ordered[i + 1] if i + 1 < len(ordered) else len(text_sec.data)
            name = "_start" if start == entry_off else f"sub_{start:x}"
            func_entries.append((name, start, end - start))
    else:
        raise ElfLiftError("No liftable STT_FUNC symbols found in .text")

    if fn_filter is not None:
        wanted = set(fn_filter)
        func_entries = [e for e in func_entries if e[0] in wanted]
    if not func_entries:
        raise ElfLiftError("No liftable STT_FUNC symbols found in .text")

    fn_ids_by_name: Dict[str, int] = {}
    fn_ids_by_section_off: Dict[int, int] = {}
    for idx, (name, text_off, size) in enumerate(func_entries):
        fn_ids_by_name[name] = idx
        fn_ids_by_section_off[text_off] = idx

    switch_expansion_budget = SwitchExpansionBudget()
    functions: List[MicroopFn] = []
    for name, text_off, size in func_entries:
        code = text_sec.data[text_off:text_off + size]
        fn = lift_function_bytes(
            fn_name=name,
            code=code,
            fn_section_offset=text_off,
            fn_ids_by_name=fn_ids_by_name,
            fn_ids_by_section_off=fn_ids_by_section_off,
            relocs_by_sec_off=relocs_by_sec_off,
            data_sym_addrs=data_sym_addrs,
            code_vaddr_base=(text_vaddr_base + text_off) if linked else None,
            switch_code_vaddr_base=synth_text_base + text_off,
            vaddr_resolver=_resolve_vaddr if linked else None,
            plt_symbol_by_vaddr=plt_symbol_by_vaddr,
            plt_section_ranges=plt_section_ranges,
            import_got_by_vaddr=import_got_by_vaddr,
            readonly_data_ranges=readonly_data_ranges,
            switch_expansion_budget=switch_expansion_budget,
            relocatable_switch_tables=not linked,
            target=Target.X86_64Linux,
            source_abi=source_abi,
        )
        functions.append(fn)

    mod = MicroopModule(
        name=module_name,
        functions=functions,
        data_segment=DataSegment(data=bytes(data_blob), data_base=out_data_base),
    )
    return MicroopCrate(name=module_name, target=Target.X86_64Linux, modules=[mod])
