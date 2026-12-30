"""
Mantle MOM -- Fail-Closed Windows PE32+ (x86-64) Binary Lifter & ABI Runner
===========================================================================
Parses Windows PE32+ (x86-64 .exe / .dll) images fail-closed and lifts their
x86-64 code into a MOM MicroopCrate by delegating instruction decoding to
`elf_lifter.lift_function_bytes`. Provides a Windows x64 Microsoft ABI runner
(`RCX, RDX, R8, R9` + 32-byte shadow space + stack args 5+) over
`MicroopInterpreter`.

Supported:
- DOS header (`MZ`) + `e_lfanew` + `PE\\0\\0` signature
- COFF header (`Machine == 0x8664` AMD64)
- PE32+ Optional Header (`Magic == 0x20B`, `AddressOfEntryPoint`, `ImageBase`)
- Section table (`.text` / executable code sections, `.rdata`/`.data`/`.bss` data sections)
- Export Directory table (named exports, rejecting forwarded exports fail-closed)
- Exception Directory (`.pdata` `RUNTIME_FUNCTION` exact function bounds when present)
- RIP-relative data references into mapped PE `.rdata`/`.data`/`.bss` sections
  (remapped into `GLOBAL_DATA_BASE`; unmapped RVAs remain fail-closed)
- Internal relative `CALL` targets between lifted functions in `.text`
- Emits `MicroopCrate` with `target=Target.X86_64Windows`
- Windows x64 ABI execution (`RCX, RDX, R8, R9`, 32-byte shadow space, 16-byte
  aligned stack with post-`CALL` `RSP % 16 == 8`)

Fail-closed rejections:
- Non-MZ / truncated headers / out-of-bounds `e_lfanew`
- Missing `PE\\0\\0` signature
- Non-x86-64 COFF machine (e.g. x86 `0x14C`, ARM64 `0xAA64`)
- 32-bit PE32 optional header (`0x10B`) or truncated optional header
- Out-of-bounds section raw data, zero sections, or overlapping/truncated exports
- Forwarded exports (RVA inside Export Directory)
- External DLL imports, delay-load imports, base relocations, and TLS directories
- Unmapped RIP-relative data references (e.g. IAT slots or out-of-section RVAs)
- Unsupported x86-64 instructions (delegated fail-closed to `elf_lifter`)
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass
import heapq
import struct
from typing import Dict, List, Optional, Tuple

from ubeloer_primitives.self_compiler.mom.elf_lifter import (
    ElfLiftError,
    ElfReloc,
    GLOBAL_DATA_BASE,
    R_X86_64_PC32,
    SwitchExpansionBudget,
    lift_function_bytes,
)
from ubeloer_primitives.self_compiler.mom.interpreter import (
    MicroopInterpreter,
    MicroopRuntimeError,
    _to_i64,
)
from ubeloer_primitives.self_compiler.mom.microop import (
    DataSegment,
    MicroopCrate,
    MicroopFn,
    MicroopModule,
    RCX,
    RDX,
    RBP,
    RSP,
    Target,
)

# PE32+ constants
IMAGE_DOS_SIGNATURE = b"MZ"
IMAGE_NT_SIGNATURE = b"PE\x00\x00"
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x020B

IMAGE_SCN_CNT_UNINITIALIZED_DATA = 0x00000080
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000

IMAGE_REL_BASED_ABSOLUTE = 0
IMAGE_REL_BASED_DIR64 = 10

_MAX_SECTIONS = 96
_MAX_DATA_DIRS = 16
_MAX_EXPORTS = 65536
_MAX_IMPORT_DESCRIPTORS = 4096
_MAX_IMPORTS = 65536
_IMAGE_ORDINAL_FLAG64 = 1 << 63


class PeLiftError(Exception):
    """Fail-closed error during PE32+ parsing or lifting."""


@dataclass
class PeSection:
    index: int
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_offset: int
    characteristics: int
    data: bytes

    @property
    def is_executable(self) -> bool:
        return bool(self.characteristics & IMAGE_SCN_MEM_EXECUTE)

    @property
    def is_readable(self) -> bool:
        return bool(self.characteristics & IMAGE_SCN_MEM_READ)

    @property
    def mapped_size(self) -> int:
        return max(self.virtual_size, self.raw_size)


@dataclass
class PeExport:
    name: str
    ordinal: int
    rva: int


@dataclass
class PeImport:
    dll: str
    name: Optional[str]
    ordinal: Optional[int]
    iat_rva: int

    @property
    def label(self) -> str:
        if self.name is not None:
            return f"{self.dll}!{self.name}"
        return f"{self.dll}!#{self.ordinal}"


@dataclass
class PeImage:
    machine: int
    image_base: int
    entry_rva: int
    sections: List[PeSection]
    sections_by_name: Dict[str, PeSection]
    exports: List[PeExport]
    exports_by_name: Dict[str, PeExport]
    imports_present: bool
    relocs_present: bool = False
    tls_present: bool = False
    delay_imports_present: bool = False
    pdata_bounds: Optional[Dict[int, int]] = None
    dir64_relocs: Optional[List[int]] = None
    imports: Optional[List[PeImport]] = None

    def rva_to_section(self, rva: int) -> Optional[PeSection]:
        for sec in self.sections:
            if sec.virtual_address <= rva < sec.virtual_address + sec.mapped_size:
                return sec
        return None

    def rva_to_file_offset(self, rva: int) -> Optional[int]:
        sec = self.rva_to_section(rva)
        if sec is None:
            return None
        delta = rva - sec.virtual_address
        if delta >= sec.raw_size:
            return None
        return sec.raw_offset + delta


def _read_cstr_checked(blob: bytes, offset: int, max_len: int = 4096) -> str:
    if offset < 0 or offset >= len(blob):
        raise PeLiftError(f"Out-of-bounds C string offset 0x{offset:x}")
    end = blob.find(b"\x00", offset, min(len(blob), offset + max_len))
    if end == -1:
        raise PeLiftError(f"Unterminated C string at offset 0x{offset:x}")
    return blob[offset:end].decode("utf-8", errors="replace")


def _read_cstr_in_section(blob: bytes, sec: PeSection, offset: int, max_len: int = 4096) -> str:
    sec_end = min(sec.raw_offset + sec.raw_size, len(blob))
    if offset < sec.raw_offset or offset >= sec_end:
        raise PeLiftError(
            f"C string offset 0x{offset:x} outside section '{sec.name}' raw bounds"
        )
    end = blob.find(b"\x00", offset, min(sec_end, offset + max_len))
    if end == -1:
        raise PeLiftError(
            f"Unterminated C string at offset 0x{offset:x} exceeds section '{sec.name}' raw bounds"
        )
    return blob[offset:end].decode("utf-8", errors="replace")


def parse_pe32plus(data: bytes) -> PeImage:
    """Parse a Windows PE32+ (x86-64) image fail-closed."""
    if len(data) < 64:
        raise PeLiftError("File too small for DOS header")
    if data[:2] != IMAGE_DOS_SIGNATURE:
        raise PeLiftError("Not a PE image (missing MZ DOS signature)")

    (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)
    if e_lfanew < 0x40 or e_lfanew + 24 > len(data):
        raise PeLiftError(f"Invalid e_lfanew offset 0x{e_lfanew:x}")
    if data[e_lfanew : e_lfanew + 4] != IMAGE_NT_SIGNATURE:
        raise PeLiftError("Missing PE\\0\\0 NT header signature")

    coff_off = e_lfanew + 4
    machine, num_sections, _ts, _sym_ptr, _num_syms, opt_size, _chars = struct.unpack_from(
        "<HHIIIHH", data, coff_off
    )
    if machine != IMAGE_FILE_MACHINE_AMD64:
        raise PeLiftError(
            f"Unsupported COFF machine 0x{machine:04x} (expected 0x8664 AMD64)"
        )
    if not (1 <= num_sections <= _MAX_SECTIONS):
        raise PeLiftError(f"Invalid PE section count: {num_sections}")

    opt_off = coff_off + 20
    if opt_size < 112 or opt_off + opt_size > len(data):
        raise PeLiftError(f"Invalid PE32+ optional header size: {opt_size}")

    (opt_magic,) = struct.unpack_from("<H", data, opt_off)
    if opt_magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC:
        raise PeLiftError(
            f"Unsupported Optional Header magic 0x{opt_magic:04x} (expected 0x020B PE32+)"
        )

    (entry_rva,) = struct.unpack_from("<I", data, opt_off + 16)
    (image_base,) = struct.unpack_from("<Q", data, opt_off + 24)
    (num_data_dirs,) = struct.unpack_from("<I", data, opt_off + 108)
    if num_data_dirs > _MAX_DATA_DIRS:
        raise PeLiftError(f"Excessive PE data directory count: {num_data_dirs}")
    if 112 + num_data_dirs * 8 > opt_size:
        raise PeLiftError("PE data directory table exceeds optional header size")

    export_rva = export_size = 0
    import_rva = import_size = 0
    exc_rva = exc_size = 0
    reloc_rva = reloc_size = 0
    tls_rva = tls_size = 0
    delay_import_rva = delay_import_size = 0
    if num_data_dirs >= 1:
        export_rva, export_size = struct.unpack_from("<II", data, opt_off + 112)
    if num_data_dirs >= 2:
        import_rva, import_size = struct.unpack_from("<II", data, opt_off + 120)
    if num_data_dirs >= 4:
        exc_rva, exc_size = struct.unpack_from("<II", data, opt_off + 112 + 3 * 8)
    if num_data_dirs >= 6:
        reloc_rva, reloc_size = struct.unpack_from("<II", data, opt_off + 112 + 5 * 8)
    if num_data_dirs >= 10:
        tls_rva, tls_size = struct.unpack_from("<II", data, opt_off + 112 + 9 * 8)
    if num_data_dirs >= 14:
        delay_import_rva, delay_import_size = struct.unpack_from("<II", data, opt_off + 112 + 13 * 8)

    sec_table_off = opt_off + opt_size
    if sec_table_off + num_sections * 40 > len(data):
        raise PeLiftError("PE section table truncated")

    sections: List[PeSection] = []
    sections_by_name: Dict[str, PeSection] = {}
    for idx in range(num_sections):
        off = sec_table_off + idx * 40
        raw_name = data[off : off + 8]
        name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="replace")
        vsize, vaddr, rsize, roff, _relp, _lnp, _nrel, _nln, chars = struct.unpack_from(
            "<IIIIIIHHI", data, off + 8
        )
        if rsize > 0:
            if roff + rsize > len(data):
                raise PeLiftError(
                    f"Section '{name}' raw range 0x{roff:x}..0x{roff + rsize:x} exceeds file size 0x{len(data):x}"
                )
            sec_data = data[roff : roff + rsize]
        else:
            sec_data = b""
        sec = PeSection(
            index=idx,
            name=name,
            virtual_size=vsize,
            virtual_address=vaddr,
            raw_size=rsize,
            raw_offset=roff,
            characteristics=chars,
            data=sec_data,
        )
        sections.append(sec)
        if name and name not in sections_by_name:
            sections_by_name[name] = sec

    # Fail closed on zero-RVA non-empty sections and overlapping section virtual ranges
    mapped_sec_ranges: List[Tuple[int, int, str]] = []
    for sec in sections:
        sz = sec.mapped_size
        if sz == 0:
            continue
        if sec.virtual_address == 0:
            raise PeLiftError(
                f"Section '{sec.name}' has zero VirtualAddress with non-zero mapped size 0x{sz:x}"
            )
        mapped_sec_ranges.append((sec.virtual_address, sec.virtual_address + sz, sec.name))
    mapped_sec_ranges.sort()
    prev_sec_end = -1
    prev_sec_name = ""
    for sec_start, sec_end, sec_name in mapped_sec_ranges:
        if sec_start < prev_sec_end:
            raise PeLiftError(
                f"Overlapping PE32+ section virtual ranges: '{prev_sec_name}' and '{sec_name}' at RVA 0x{sec_start:x}"
            )
        prev_sec_end = sec_end
        prev_sec_name = sec_name

    image = PeImage(
        machine=machine,
        image_base=image_base,
        entry_rva=entry_rva,
        sections=sections,
        sections_by_name=sections_by_name,
        exports=[],
        exports_by_name={},
        imports_present=(import_rva != 0 and import_size > 0),
        relocs_present=(reloc_rva != 0 and reloc_size > 0),
        tls_present=(tls_rva != 0 and tls_size > 0),
        delay_imports_present=(delay_import_rva != 0 and delay_import_size > 0),
        pdata_bounds={},
        dir64_relocs=[],
        imports=[],
    )

    # Parse Import Directory (.idata) fail-closed for concrete unresolved-import diagnostics
    if import_rva != 0 and import_size > 0:
        imp_sec = image.rva_to_section(import_rva)
        imp_off = image.rva_to_file_offset(import_rva)
        if (
            imp_sec is None
            or imp_off is None
            or (import_rva - imp_sec.virtual_address) + import_size > imp_sec.raw_size
            or imp_off + import_size > len(data)
        ):
            raise PeLiftError(
                f"PE32+ import directory RVA 0x{import_rva:x} (size 0x{import_size:x}) exceeds section bounds"
            )
        desc_count = 0
        terminated = False
        pos = imp_off
        end = imp_off + import_size
        while pos + 20 <= end:
            orig_ft, _its, _fwd, dll_name_rva, first_thunk = struct.unpack_from("<IIIII", data, pos)
            pos += 20
            if orig_ft == 0 and _its == 0 and _fwd == 0 and dll_name_rva == 0 and first_thunk == 0:
                terminated = True
                break
            desc_count += 1
            if desc_count > _MAX_IMPORT_DESCRIPTORS:
                raise PeLiftError(f"Excessive PE32+ import descriptors (>{_MAX_IMPORT_DESCRIPTORS})")
            dll_sec = image.rva_to_section(dll_name_rva)
            dll_off = image.rva_to_file_offset(dll_name_rva)
            if dll_sec is None or dll_off is None:
                raise PeLiftError(f"PE32+ import DLL name RVA 0x{dll_name_rva:x} out of bounds")
            dll_name = _read_cstr_in_section(data, dll_sec, dll_off)
            if not dll_name:
                raise PeLiftError("Empty DLL name in PE32+ import descriptor")
            thunk_rva = orig_ft if orig_ft != 0 else first_thunk
            if thunk_rva == 0 or first_thunk == 0:
                raise PeLiftError(f"PE32+ import descriptor for '{dll_name}' has zero thunk RVA")
            thunk_sec = image.rva_to_section(thunk_rva)
            thunk_off = image.rva_to_file_offset(thunk_rva)
            if thunk_sec is None or thunk_off is None:
                raise PeLiftError(
                    f"PE32+ import thunk table RVA 0x{thunk_rva:x} for '{dll_name}' out of bounds"
                )
            iat_sec = image.rva_to_section(first_thunk)
            iat_base_off = image.rva_to_file_offset(first_thunk)
            if iat_sec is None or iat_base_off is None:
                raise PeLiftError(
                    f"PE32+ import IAT RVA 0x{first_thunk:x} for '{dll_name}' out of bounds"
                )
            thunk_sec_end = thunk_sec.raw_offset + thunk_sec.raw_size
            iat_sec_end = iat_sec.raw_offset + iat_sec.raw_size
            tpos = thunk_off
            tidx = 0
            while True:
                if tpos + 8 > thunk_sec_end or tpos + 8 > len(data):
                    raise PeLiftError(
                        f"PE32+ import thunk table for '{dll_name}' truncated before null terminator"
                    )
                (thunk_val,) = struct.unpack_from("<Q", data, tpos)
                tpos += 8
                iat_slot_off = iat_base_off + tidx * 8
                if iat_slot_off + 8 > iat_sec_end or iat_slot_off + 8 > len(data):
                    raise PeLiftError(
                        f"PE32+ import IAT slot {tidx} for '{dll_name}' exceeds section bounds"
                    )
                if thunk_val == 0:
                    break
                if len(image.imports) >= _MAX_IMPORTS:
                    raise PeLiftError(f"Excessive PE32+ imported symbols (>{_MAX_IMPORTS})")
                iat_slot_rva = first_thunk + tidx * 8
                tidx += 1
                if thunk_val & _IMAGE_ORDINAL_FLAG64:
                    image.imports.append(
                        PeImport(dll=dll_name, name=None, ordinal=(thunk_val & 0xFFFF), iat_rva=iat_slot_rva)
                    )
                else:
                    if thunk_val > 0x7FFFFFFF:
                        raise PeLiftError(
                            f"PE32+ import hint/name RVA 0x{thunk_val:x} for '{dll_name}' out of 31-bit range"
                        )
                    hn_rva = int(thunk_val)
                    hn_sec = image.rva_to_section(hn_rva)
                    hn_off = image.rva_to_file_offset(hn_rva)
                    if (
                        hn_sec is None
                        or hn_off is None
                        or (hn_rva - hn_sec.virtual_address) + 3 > hn_sec.raw_size
                    ):
                        raise PeLiftError(
                            f"PE32+ import hint/name RVA 0x{hn_rva:x} for '{dll_name}' out of bounds"
                        )
                    sym_name = _read_cstr_in_section(data, hn_sec, hn_off + 2)
                    if not sym_name:
                        raise PeLiftError(f"Empty imported symbol name for '{dll_name}'")
                    image.imports.append(
                        PeImport(dll=dll_name, name=sym_name, ordinal=None, iat_rva=iat_slot_rva)
                    )
        if not terminated:
            raise PeLiftError("PE32+ import directory missing null terminator descriptor")

    # Parse Base Relocation Directory (.reloc): support ABSOLUTE (0) padding and DIR64 (10)
    if reloc_rva != 0 and reloc_size > 0:
        reloc_sec = image.rva_to_section(reloc_rva)
        reloc_off = image.rva_to_file_offset(reloc_rva)
        if (
            reloc_sec is None
            or reloc_off is None
            or (reloc_rva - reloc_sec.virtual_address) + reloc_size > reloc_sec.raw_size
            or reloc_off + reloc_size > len(data)
        ):
            raise PeLiftError(
                f"PE32+ base relocations directory RVA 0x{reloc_rva:x} (size 0x{reloc_size:x}) exceeds section bounds"
            )
        pos = reloc_off
        end = reloc_off + reloc_size
        while pos < end:
            if pos + 8 > end:
                raise PeLiftError("Truncated PE32+ base relocations block header")
            page_rva, block_size = struct.unpack_from("<II", data, pos)
            if block_size < 8 or block_size % 2 != 0 or pos + block_size > end:
                raise PeLiftError(
                    f"Invalid PE32+ base relocations block size {block_size} at offset 0x{pos:x}"
                )
            for entry_off in range(pos + 8, pos + block_size, 2):
                (entry,) = struct.unpack_from("<H", data, entry_off)
                rtype = entry >> 12
                roff = entry & 0x0FFF
                if rtype == IMAGE_REL_BASED_ABSOLUTE:
                    continue
                if rtype == IMAGE_REL_BASED_DIR64:
                    image.dir64_relocs.append(page_rva + roff)
                else:
                    raise PeLiftError(
                        f"Unsupported PE32+ base relocations entry type {rtype} at RVA 0x{page_rva + roff:x}"
                    )
            pos += block_size

    # Parse .pdata / Exception Directory (RUNTIME_FUNCTION: BeginRVA, EndRVA, UnwindInfoRVA)
    if exc_rva != 0 and exc_size > 0:
        if exc_size % 12 != 0:
            raise PeLiftError(f"PE32+ exception directory size {exc_size} is not a multiple of 12")
        exc_sec = image.rva_to_section(exc_rva)
        exc_off = image.rva_to_file_offset(exc_rva)
        if (
            exc_sec is None
            or exc_off is None
            or (exc_rva - exc_sec.virtual_address) + exc_size > exc_sec.raw_size
            or exc_off + exc_size > len(data)
        ):
            raise PeLiftError(
                f"PE32+ exception directory RVA 0x{exc_rva:x} (size 0x{exc_size:x}) exceeds section bounds"
            )
        pdata_intervals: List[Tuple[int, int]] = []
        for pos in range(exc_off, exc_off + exc_size, 12):
            begin_rva, end_rva, _unwind_rva = struct.unpack_from("<III", data, pos)
            if begin_rva == 0 and end_rva == 0:
                continue
            if end_rva <= begin_rva:
                raise PeLiftError(
                    f"Invalid .pdata RUNTIME_FUNCTION range 0x{begin_rva:x}..0x{end_rva:x}"
                )
            sec = image.rva_to_section(begin_rva)
            if sec is None or not sec.is_executable or end_rva > sec.virtual_address + sec.mapped_size:
                raise PeLiftError(
                    f".pdata RUNTIME_FUNCTION 0x{begin_rva:x}..0x{end_rva:x} outside executable section"
                )
            pdata_intervals.append((begin_rva, end_rva))
        pdata_intervals.sort()
        prev_end = -1
        for begin_rva, end_rva in pdata_intervals:
            if begin_rva < prev_end:
                raise PeLiftError(
                    f"Overlapping .pdata RUNTIME_FUNCTION at 0x{begin_rva:x}..0x{end_rva:x}"
                )
            image.pdata_bounds[begin_rva] = end_rva
            prev_end = end_rva

    if export_rva != 0 and export_size > 0:
        if export_size < 40:
            raise PeLiftError("Export directory smaller than 40 bytes")
        exp_sec = image.rva_to_section(export_rva)
        exp_off = image.rva_to_file_offset(export_rva)
        if (
            exp_sec is None
            or exp_off is None
            or (export_rva - exp_sec.virtual_address) + 40 > exp_sec.raw_size
            or exp_off + 40 > len(data)
        ):
            raise PeLiftError(f"Export directory RVA 0x{export_rva:x} out of bounds")
        (
            _eflags,
            _ets,
            _emaj,
            _emin,
            _name_rva,
            ordinal_base,
            num_funcs,
            num_names,
            addr_funcs_rva,
            addr_names_rva,
            addr_ords_rva,
        ) = struct.unpack_from("<IIHHIIIIIII", data, exp_off)
        if num_funcs > _MAX_EXPORTS or num_names > _MAX_EXPORTS or (num_names > 0 and num_funcs == 0):
            raise PeLiftError(
                f"Invalid export table counts: functions={num_funcs}, names={num_names}"
            )
        if num_funcs > 0:
            funcs_sec = image.rva_to_section(addr_funcs_rva)
            funcs_off = image.rva_to_file_offset(addr_funcs_rva)
            if funcs_sec is None or funcs_off is None:
                raise PeLiftError("Export directory AddressOfFunctions RVA out of bounds")
            if (
                (addr_funcs_rva - funcs_sec.virtual_address) + num_funcs * 4 > funcs_sec.raw_size
                or funcs_off + num_funcs * 4 > len(data)
            ):
                raise PeLiftError("Export directory AddressOfFunctions table truncated")
            named_ord_indices: set[int] = set()
            if num_names > 0:
                names_sec = image.rva_to_section(addr_names_rva)
                ords_sec = image.rva_to_section(addr_ords_rva)
                names_off = image.rva_to_file_offset(addr_names_rva)
                ords_off = image.rva_to_file_offset(addr_ords_rva)
                if names_sec is None or ords_sec is None or names_off is None or ords_off is None:
                    raise PeLiftError("Export directory sub-table RVA out of bounds")
                if (
                    (addr_names_rva - names_sec.virtual_address) + num_names * 4 > names_sec.raw_size
                    or (addr_ords_rva - ords_sec.virtual_address) + num_names * 2 > ords_sec.raw_size
                    or names_off + num_names * 4 > len(data)
                    or ords_off + num_names * 2 > len(data)
                ):
                    raise PeLiftError("Export directory sub-table truncated")
                for i in range(num_names):
                    (fn_name_rva,) = struct.unpack_from("<I", data, names_off + i * 4)
                    (ord_idx,) = struct.unpack_from("<H", data, ords_off + i * 2)
                    if ord_idx >= num_funcs:
                        raise PeLiftError(f"Export ordinal index {ord_idx} out of range ({num_funcs})")
                    (fn_rva,) = struct.unpack_from("<I", data, funcs_off + ord_idx * 4)
                    if export_rva <= fn_rva < export_rva + export_size:
                        raise PeLiftError(
                            f"Forwarded PE export at RVA 0x{fn_rva:x} is unsupported"
                        )
                    name_sec = image.rva_to_section(fn_name_rva)
                    name_off = image.rva_to_file_offset(fn_name_rva)
                    if name_sec is None or name_off is None:
                        raise PeLiftError(f"Export name RVA 0x{fn_name_rva:x} out of bounds")
                    fn_name = _read_cstr_in_section(data, name_sec, name_off)
                    if not fn_name:
                        raise PeLiftError(f"Empty export name at index {i}")
                    if fn_rva == 0:
                        raise PeLiftError(f"Zero RVA for named PE export '{fn_name}'")
                    if fn_name in image.exports_by_name:
                        raise PeLiftError(f"Duplicate PE export name '{fn_name}'")
                    exp = PeExport(name=fn_name, ordinal=ordinal_base + ord_idx, rva=fn_rva)
                    image.exports.append(exp)
                    image.exports_by_name[fn_name] = exp
                    named_ord_indices.add(ord_idx)
            for ord_idx in range(num_funcs):
                if ord_idx in named_ord_indices:
                    continue
                (fn_rva,) = struct.unpack_from("<I", data, funcs_off + ord_idx * 4)
                if fn_rva == 0:
                    continue
                ordinal_num = ordinal_base + ord_idx
                if export_rva <= fn_rva < export_rva + export_size:
                    raise PeLiftError(
                        f"Forwarded PE ordinal export #{ordinal_num} at RVA 0x{fn_rva:x} is unsupported"
                    )
                ord_name = f"ordinal_{ordinal_num}"
                if ord_name in image.exports_by_name:
                    raise PeLiftError(
                        f"PE export name collision with ordinal export '{ord_name}'"
                    )
                exp = PeExport(name=ord_name, ordinal=ordinal_num, rva=fn_rva)
                image.exports.append(exp)
                image.exports_by_name[ord_name] = exp

    return image


def _trim_pe_padding(code: bytes) -> bytes:
    """Trim trailing PE INT3 (0xCC) alignment padding without corrupting multi-byte NOPs."""
    end = len(code)
    while end > 0 and code[end - 1] == 0xCC:
        end -= 1
    return code[:end] if end > 0 else code


_LEGACY_PREFIXES = frozenset({0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3})

# One-byte opcodes with ModRM and 0 trailing immediate bytes
_OP1_MODRM_IMM0 = frozenset({
    0x00, 0x01, 0x02, 0x03, 0x08, 0x09, 0x0A, 0x0B,
    0x10, 0x11, 0x12, 0x13, 0x18, 0x19, 0x1A, 0x1B,
    0x20, 0x21, 0x22, 0x23, 0x28, 0x29, 0x2A, 0x2B,
    0x30, 0x31, 0x32, 0x33, 0x38, 0x39, 0x3A, 0x3B,
    0x63,  # movsxd
    0x84, 0x85, 0x86, 0x87,  # test, xchg
    0x88, 0x89, 0x8A, 0x8B, 0x8D, 0x8F,  # mov, lea, pop r/m
    0xD0, 0xD1, 0xD2, 0xD3,  # shift by 1 / cl
    0xFE, 0xFF,  # inc/dec/call/jmp/push r/m
})

# One-byte opcodes with ModRM and 1-byte trailing immediate
_OP1_MODRM_IMM1 = frozenset({0x6B, 0x80, 0x83, 0xC0, 0xC1, 0xC6})

# Two-byte (0F xx) opcodes with ModRM and 0 trailing immediate bytes
_OP2_MODRM_IMM0 = frozenset({
    0x1E,  # endbr64 / nop
    0x1F,  # multi-byte nop
    *range(0x40, 0x50),  # cmovcc
    *range(0x90, 0xA0),  # setcc
    0xA3, 0xA5, 0xAB, 0xAD, 0xAF,  # bt, shld cl, bts, shrd cl, imul
    0xB0, 0xB1, 0xB3, 0xB6, 0xB7, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF,  # cmpxchg, btr, movzx, btc, bsf, bsr, movsx
    0xC0, 0xC1,  # xadd
})

# Two-byte (0F xx) opcodes with ModRM and 1-byte trailing immediate
_OP2_MODRM_IMM1 = frozenset({0xA4, 0xAC, 0xBA})


_MAX_DISCOVERED_CALLEES = 1024
_MAX_DISCOVERY_SCANNED_STARTS = 4096
_MAX_DISCOVERY_SCANNED_BYTES = 8 * 1024 * 1024
_MAX_DISCOVERY_SPLIT_CHECK_BYTES = 8 * 1024 * 1024


def _walk_pe_x86_64(code: bytes):
    """Fail-closed x86-64 instruction walker shared by PE RIP-reloc synthesis and
    internal direct-callee discovery.

    Yields:
      - ("rip_disp", disp_pos, disp32, imm_len) for RIP-relative ModRM (mod=0, rm=5)
      - ("rel32_branch", op, has_legacy_prefix, next_pos, rel32) for 0xE8 / 0xE9
      - ("insn", start_pos, end_pos, kind, branch_target) for each decoded instruction
        where kind is "pad" | "term" | "other" and branch_target is an intra-code
        relative target offset for Jcc/JMP or None.
      - ("decode_stop", stop_pos) if decoding stops early on truncated/unrecognized bytes.
    """
    pos = 0
    n = len(code)
    while pos < n:
        start_pos = pos
        has_66 = False
        has_f0 = False
        has_f2 = False
        has_f3 = False
        prefix_count = 0
        while pos < n and code[pos] in _LEGACY_PREFIXES:
            b = code[pos]
            prefix_count += 1
            if b == 0x66:
                has_66 = True
            elif b == 0xF0:
                has_f0 = True
            elif b == 0xF2:
                has_f2 = True
            elif b == 0xF3:
                has_f3 = True
            pos += 1
        if pos >= n:
            yield ("decode_stop", start_pos)
            break
        rex_w = False
        rex_r = 0
        rex_x = 0
        rex_b = 0
        if 0x40 <= code[pos] <= 0x4F:
            rex_byte = code[pos]
            rex_w = bool(rex_byte & 0x08)
            rex_r = (rex_byte >> 2) & 1
            rex_x = (rex_byte >> 1) & 1
            rex_b = rex_byte & 1
            pos += 1
        if pos >= n:
            yield ("decode_stop", start_pos)
            break

        op = code[pos]
        pos += 1
        has_modrm = False
        require_reg_modrm = False
        require_mem_modrm = False
        reject_reg_rex_x = False
        imm_len = 0
        is_group3 = False
        insn_kind = "other"

        if op == 0x0F:
            if pos >= n:
                yield ("decode_stop", start_pos)
                break
            op2 = code[pos]
            pos += 1
            if op2 in _OP2_MODRM_IMM0:
                has_modrm = True
                if op2 == 0x1F:
                    insn_kind = "pad"
            elif op2 == 0xB8 and has_f3 and not has_66 and not has_f2 and not has_f0:
                # POPCNT r32/r64, r/m32/r/m64 (strictly F3-prefixed, no 66/F2/F0)
                has_modrm = True
            elif (
                op2 in (0x10, 0x58, 0x59, 0x5C, 0x5E)
                and prefix_count == 1
                and has_f2
            ):
                # Scalar f64 reg-reg or mem: MOVSD/ADDSD/MULSD/SUBSD/DIVSD xmm, xmm/m64 (strictly single F2)
                has_modrm = True
            elif op2 in (0x51, 0x5D, 0x5F) and prefix_count == 1 and has_f2 and not rex_w:
                # Scalar f64 reg-reg or mem: SQRTSD (0x51) / MINSD (0x5D) / MAXSD (0x5F) xmm, xmm/m64
                # (strictly single F2, REX.W==0; REX.X rejected on mod==3)
                has_modrm = True
                reject_reg_rex_x = True
            elif op2 == 0x11 and prefix_count == 1 and has_f2:
                # Scalar f64 store: MOVSD m64, xmm (strictly single F2, memory operand only)
                has_modrm = True
                require_mem_modrm = True
            elif op2 == 0x2E and prefix_count == 1 and has_66:
                # Scalar f64 reg-reg or mem: UCOMISD xmm, xmm/m64 (strictly single 66)
                has_modrm = True
            elif op2 in (0x2A, 0x2C) and prefix_count == 1 and has_f2 and rex_w:
                # Scalar f64 64-bit conversions (reg or mem): CVTSI2SD xmm, r/m64 / CVTTSD2SI r64, xmm/m64
                has_modrm = True
            elif op2 in (0x6E, 0x7E) and prefix_count == 1 and has_66 and rex_w:
                # Register-direct 64-bit MOVQ xmm, r64 (0x6E) / MOVQ r64, xmm (0x7E)
                has_modrm = True
                require_reg_modrm = True
            elif (
                op2 == 0x28
                and (prefix_count == 0 or (prefix_count == 1 and has_66))
                and not rex_w
                and not rex_x
            ):
                # Reg-direct MOVAPS xmm1, xmm2 (0F 28) / MOVAPD xmm1, xmm2 (66 0F 28) only.
                # Closed-subset soundness invariant: lowering to low-64-bit scalar FMOV (MOVSD)
                # is valid ONLY while bits [127:64] are unreadable/unstored across the supported
                # MOM subset and self-contained harness boundary; memory forms (mod!=3), 0x29,
                # REX.W, and REX.X remain fail-closed.
                has_modrm = True
                require_reg_modrm = True
            elif (
                op2 in (0x54, 0x56, 0x57)
                and (prefix_count == 0 or (prefix_count == 1 and has_66))
                and not rex_w
            ):
                # Scalar-subset bitwise ops: ANDPS/ANDPD (0F 54 / 66 0F 54),
                # ORPS/ORPD (0F 56 / 66 0F 56), XORPS/XORPD (0F 57 / 66 0F 57),
                # reg-direct and memory (including SIB w/ REX.X and RIP-relative masks).
                # Strictly 0 prefix or single 66, REX.W==0; REX.X rejected on mod==3.
                # Closed-subset soundness invariant: low-64 semantics are valid ONLY while
                # bits [127:64] remain unreadable/unstored across the supported MOM subset
                # and self-contained harness boundary.
                has_modrm = True
                reject_reg_rex_x = True
            elif op2 in _OP2_MODRM_IMM1:
                has_modrm = True
                imm_len = 1
            elif 0x80 <= op2 <= 0x8F:  # jcc rel32
                if pos + 4 > n:
                    yield ("decode_stop", start_pos)
                    break
                (rel32,) = struct.unpack_from("<i", code, pos)
                pos += 4
                yield ("insn", start_pos, pos, "other", pos + rel32)
                continue
            elif 0xC8 <= op2 <= 0xCF:  # bswap r32/r64
                yield ("insn", start_pos, pos, "other", None)
                continue
            elif op2 == 0x0B:  # ud2
                yield ("insn", start_pos, pos, "term", None)
                continue
            else:
                yield ("decode_stop", start_pos)
                break
        elif op in _OP1_MODRM_IMM0:
            has_modrm = True
        elif op in _OP1_MODRM_IMM1:
            has_modrm = True
            imm_len = 1
        elif op in (0x69, 0x81, 0xC7):  # imul/alu/mov r/m, imm16/32
            has_modrm = True
            imm_len = 2 if (has_66 and not rex_w) else 4
        elif op in (0xF6, 0xF7):  # group 3 (test has imm, not/neg/mul/div have 0)
            has_modrm = True
            is_group3 = True
        elif (
            op in (0x90, 0x98, 0x99, 0xA4, 0xA5, 0xA6, 0xA7, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF, 0xC3, 0xC9, 0xCC)
            or (0x50 <= op <= 0x5F)
        ):
            if op in (0x90, 0xCC):
                k = "pad"
            elif op == 0xC3:
                k = "term"
            else:
                k = "other"
            yield ("insn", start_pos, pos, k, None)
            continue
        elif (0x70 <= op <= 0x7F) or op == 0xEB:  # jcc/jmp rel8
            if pos + 1 > n:
                yield ("decode_stop", start_pos)
                break
            (rel8,) = struct.unpack_from("<b", code, pos)
            pos += 1
            yield ("insn", start_pos, pos, "term" if op == 0xEB else "other", pos + rel8)
            continue
        elif op in (0xE8, 0xE9):  # call/jmp rel32
            if pos + 4 > n:
                yield ("decode_stop", start_pos)
                break
            (rel32,) = struct.unpack_from("<i", code, pos)
            pos += 4
            yield ("rel32_branch", op, has_66 or has_f0 or has_f2 or has_f3, pos, rel32)
            yield ("insn", start_pos, pos, "term" if op == 0xE9 else "other", pos + rel32 if op == 0xE9 else None)
            continue
        elif 0xB0 <= op <= 0xB7:  # mov r8, imm8
            if pos + 1 > n:
                yield ("decode_stop", start_pos)
                break
            pos += 1
            yield ("insn", start_pos, pos, "other", None)
            continue
        elif 0xB8 <= op <= 0xBF:  # mov r16/32/64, imm
            step = 8 if rex_w else (2 if has_66 else 4)
            if pos + step > n:
                yield ("decode_stop", start_pos)
                break
            pos += step
            yield ("insn", start_pos, pos, "other", None)
            continue
        elif op in (0x04, 0x0C, 0x14, 0x1C, 0x24, 0x2C, 0x34, 0x3C, 0xA8):  # alu al, imm8
            if pos + 1 > n:
                yield ("decode_stop", start_pos)
                break
            pos += 1
            yield ("insn", start_pos, pos, "other", None)
            continue
        elif op in (0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D, 0xA9):  # alu eax, imm16/32
            step = 2 if (has_66 and not rex_w) else 4
            if pos + step > n:
                yield ("decode_stop", start_pos)
                break
            pos += step
            yield ("insn", start_pos, pos, "other", None)
            continue
        elif op == 0x6A:  # push imm8
            if pos + 1 > n:
                yield ("decode_stop", start_pos)
                break
            pos += 1
            yield ("insn", start_pos, pos, "other", None)
            continue
        elif op == 0x68:  # push imm32
            step = 2 if (has_66 and not rex_w) else 4
            if pos + step > n:
                yield ("decode_stop", start_pos)
                break
            pos += step
            yield ("insn", start_pos, pos, "other", None)
            continue
        else:
            yield ("decode_stop", start_pos)
            break

        if not has_modrm:
            yield ("insn", start_pos, pos, insn_kind, None)
            continue
        if pos >= n:
            yield ("decode_stop", start_pos)
            break
        modrm = code[pos]
        pos += 1
        mod = (modrm >> 6) & 3
        reg = (modrm >> 3) & 7
        rm = modrm & 7

        if require_reg_modrm and mod != 3:
            yield ("decode_stop", start_pos)
            break
        if require_mem_modrm and mod == 3:
            yield ("decode_stop", start_pos)
            break
        if reject_reg_rex_x and mod == 3 and rex_x:
            yield ("decode_stop", start_pos)
            break

        if is_group3:
            if reg in (0, 1):  # TEST r/m, imm
                imm_len = 1 if op == 0xF6 else (2 if (has_66 and not rex_w) else 4)
            else:
                imm_len = 0

        if mod != 3 and rm == 4:  # SIB byte
            if pos >= n:
                yield ("decode_stop", start_pos)
                break
            sib = code[pos]
            pos += 1
            if mod == 0 and (sib & 7) == 5:
                if pos + 4 > n:
                    yield ("decode_stop", start_pos)
                    break
                pos += 4
        elif mod == 0 and rm == 5:  # RIP-relative disp32!
            if pos + 4 > n:
                yield ("decode_stop", start_pos)
                break
            disp_pos = pos
            (disp32,) = struct.unpack_from("<i", code, disp_pos)
            pos += 4
            if pos + imm_len > n:
                yield ("decode_stop", start_pos)
                break
            yield ("rip_disp", disp_pos, disp32, imm_len)
            pos += imm_len
            yield ("insn", start_pos, pos, insn_kind, None)
            continue

        if mod == 1:
            if pos + 1 > n:
                yield ("decode_stop", start_pos)
                break
            pos += 1
        elif mod == 2:
            if pos + 4 > n:
                yield ("decode_stop", start_pos)
                break
            pos += 4
        if pos + imm_len > n:
            yield ("decode_stop", start_pos)
            break
        pos += imm_len
        yield ("insn", start_pos, pos, insn_kind, None)


def _is_safe_non_pdata_split(text_bytes: bytes, prev_off: int, target_off: int) -> bool:
    """Return True only if splitting a non-.pdata function starting at prev_off at
    target_off is provably safe: [prev_off, target_off) decodes cleanly with no
    truncated/unrecognized bytes, no branch crosses >= target_off, and the last
    non-padding instruction is an unconditional control-flow terminator (RET/JMP/UD2)."""
    if target_off <= prev_off:
        return False
    prefix = text_bytes[prev_off:target_off]
    prefix_len = len(prefix)
    last_non_pad_kind: Optional[str] = None
    ended_at = 0
    for event in _walk_pe_x86_64(prefix):
        tag = event[0]
        if tag == "decode_stop":
            return False
        if tag == "insn":
            _, _start_pos, end_pos, kind, branch_target = event
            ended_at = end_pos
            if branch_target is not None and branch_target >= prefix_len:
                return False
            if kind != "pad":
                last_non_pad_kind = kind
    return ended_at == prefix_len and last_non_pad_kind == "term"


def _synthesize_pe_rip_relocs(
    code: bytes,
    text_rva: int,
    fn_off: int,
    map_rva_to_data_addr,
    relocs_by_sec_off: Dict[int, ElfReloc],
    data_sym_addrs: Dict[int, int],
    next_sym_id: int,
) -> int:
    """Walk x86-64 instructions in `code` and synthesize PC32 relocs for RIP-relative
    memory operands targeting mapped PE data sections (.rdata/.data/.bss).

    Fail-closed: unmapped RVAs (e.g. IAT slots) and unrecognized opcodes produce no
    synthetic relocation, so `elf_lifter.lift_function_bytes` rejects them.
    """
    for event in _walk_pe_x86_64(code):
        if event[0] != "rip_disp":
            continue
        _, disp_pos, disp32, imm_len = event
        next_ip_off = fn_off + disp_pos + 4 + imm_len
        target_rva = text_rva + next_ip_off + disp32
        sym_addr = map_rva_to_data_addr(target_rva)
        if sym_addr is not None:
            sym_id = next_sym_id
            next_sym_id += 1
            data_sym_addrs[sym_id] = sym_addr
            relocs_by_sec_off[fn_off + disp_pos] = ElfReloc(
                r_offset=fn_off + disp_pos,
                r_type=R_X86_64_PC32,
                r_sym=sym_id,
                r_addend=-(4 + imm_len),
                sym_name=f"pe_data_{target_rva:x}",
            )
    return next_sym_id


def lift_pe32plus_to_mom(
    data: bytes,
    module_name: str = "lifted_pe",
    fn_filter: Optional[List[str]] = None,
    fn_sizes: Optional[Dict[str, int]] = None,
    *,
    data_base: Optional[int] = None,
) -> MicroopCrate:
    """Parse a Windows PE32+ x86-64 image and lift its functions into a MOM MicroopCrate."""
    if data_base is not None:
        if isinstance(data_base, bool) or not isinstance(data_base, int):
            raise PeLiftError(f"Explicit data_base must be an int (got {type(data_base).__name__})")
        if data_base < 0x10000 or data_base > 0x7FFF00000000 or (data_base & 0xFFF) != 0:
            raise PeLiftError(
                f"Explicit data_base 0x{data_base:x} must be page-aligned within [0x10000, 0x7fff00000000]"
            )
    synth_data_base = GLOBAL_DATA_BASE if data_base is None else data_base
    image = parse_pe32plus(data)
    if image.imports_present or image.delay_imports_present:
        imports = image.imports or []
        if imports:
            shown = ", ".join(imp.label for imp in imports[:8])
            extra = f", ... (+{len(imports) - 8} more)" if len(imports) > 8 else ""
            raise PeLiftError(
                f"PE32+ images with external DLL imports are not yet supported "
                f"(unresolved imports: {shown}{extra})"
            )
        raise PeLiftError("PE32+ images with external DLL imports are not yet supported")
    if image.tls_present:
        raise PeLiftError("PE32+ images with TLS callbacks are not yet supported")
    text_sec = image.sections_by_name.get(".text")
    if text_sec is None:
        exec_secs = [s for s in image.sections if s.is_executable and s.raw_size > 0]
        if not exec_secs:
            raise PeLiftError("PE32+ image contains no executable code section")
        text_sec = exec_secs[0]
    if not text_sec.is_executable or not text_sec.data:
        raise PeLiftError(f"Code section '{text_sec.name}' is not executable or empty")

    text_start = text_sec.virtual_address
    text_limit = text_sec.virtual_size if text_sec.virtual_size > 0 else len(text_sec.data)
    text_limit = min(text_limit, len(text_sec.data))
    text_bytes = text_sec.data[:text_limit]

    def _require_in_code_section(label: str, rva: int) -> int:
        if text_start <= rva < text_start + text_limit:
            return rva - text_start
        sec = image.rva_to_section(rva)
        if sec is None:
            raise PeLiftError(
                f"{label} at RVA 0x{rva:x} is outside mapped PE32+ sections"
            )
        if sec.index == text_sec.index:
            raise PeLiftError(
                f"{label} at RVA 0x{rva:x} exceeds code section '{text_sec.name}' raw bytes "
                f"(0x{text_start:x}..0x{text_start + text_limit:x})"
            )
        if sec.is_executable:
            raise PeLiftError(
                f"{label} at RVA 0x{rva:x} targets secondary executable section '{sec.name}' "
                f"(only single code section '{text_sec.name}' is supported)"
            )
        raise PeLiftError(
            f"{label} at RVA 0x{rva:x} targets non-executable section '{sec.name}'"
        )

    # Collect liftable function start offsets (relative to text_sec.virtual_address)
    candidates: List[Tuple[int, str]] = []
    seen_rvas: Dict[int, str] = {}
    for exp in image.exports:
        off = _require_in_code_section(f"PE32+ export '{exp.name}'", exp.rva)
        candidates.append((off, exp.name))
        seen_rvas[exp.rva] = exp.name

    if image.entry_rva != 0:
        entry_off = _require_in_code_section("PE32+ entrypoint", image.entry_rva)
        if image.entry_rva not in seen_rvas:
            candidates.append((entry_off, "_entry"))
            seen_rvas[image.entry_rva] = "_entry"

    # Discover unexported internal functions from .pdata RUNTIME_FUNCTION starts
    for begin_rva, end_rva in sorted((image.pdata_bounds or {}).items()):
        begin_off = _require_in_code_section("PE32+ .pdata RUNTIME_FUNCTION", begin_rva)
        if end_rva > text_start + text_limit:
            raise PeLiftError(
                f"PE32+ .pdata RUNTIME_FUNCTION 0x{begin_rva:x}..0x{end_rva:x} exceeds code section "
                f"'{text_sec.name}' raw bytes (0x{text_start:x}..0x{text_start + text_limit:x})"
            )
        if begin_rva not in seen_rvas:
            synth_name = f"sub_{begin_rva:x}"
            candidates.append((begin_off, synth_name))
            seen_rvas[begin_rva] = synth_name

    if not candidates:
        raise PeLiftError("No liftable exported functions or entrypoint found in PE32+ code section")

    # Discover unexported internal Win64 leaf functions (which have no .pdata
    # RUNTIME_FUNCTION entry per the Microsoft x64 unwind spec) targeted by direct
    # E8 CALL instructions, plus cross-function E9 tail calls strictly outside a
    # caller's known .pdata [begin, end) bounds. Never split an existing .pdata
    # function mid-body; out-of-text targets remain fail-closed in elf_lifter.
    pdata_off_ranges: List[Tuple[int, int]] = []
    pdata_end_by_off: Dict[int, int] = {}
    for begin_rva, end_rva in sorted((image.pdata_bounds or {}).items()):
        b_off = begin_rva - text_start
        e_off = end_rva - text_start
        pdata_off_ranges.append((b_off, e_off))
        pdata_end_by_off[b_off] = e_off

    pdata_starts = [b_off for b_off, _ in pdata_off_ranges]

    def _inside_pdata_body(off: int) -> bool:
        idx = bisect.bisect_right(pdata_starts, off) - 1
        if idx < 0:
            return False
        b_off, e_off = pdata_off_ranges[idx]
        return b_off < off < e_off

    known_starts = sorted({off for off, _ in candidates})
    if len(known_starts) > _MAX_DISCOVERY_SCANNED_STARTS:
        raise PeLiftError(
            f"Excessive PE32+ internal callee discovery scan starts budget "
            f"({len(known_starts)} > {_MAX_DISCOVERY_SCANNED_STARTS})"
        )
    # Min-heap keeps deterministic ascending discovery order with O(log n)
    # pops/pushes instead of quadratic worklist.pop(0)/sort.
    worklist = list(known_starts)
    heapq.heapify(worklist)
    scanned_starts = set()
    scanned_start_count = 0
    scanned_bytes = 0
    split_check_bytes = 0
    discovered_callees = 0

    def _charge_scanned_bytes(amount: int) -> None:
        nonlocal scanned_bytes
        scanned_bytes += amount
        if scanned_bytes > _MAX_DISCOVERY_SCANNED_BYTES:
            raise PeLiftError(
                f"Excessive PE32+ internal callee discovery scanned bytes budget "
                f"({scanned_bytes} > {_MAX_DISCOVERY_SCANNED_BYTES}; "
                f"overlapping scans and INT3 trim inspections charged when applicable)"
            )

    def _trimmed_scan_end(lo: int, hi: int) -> int:
        """Same semantics as _trim_pe_padding(text_bytes[lo:hi]) without suffix copy."""
        end = hi
        while end > lo:
            end -= 1
            _charge_scanned_bytes(1)
            if text_bytes[end] != 0xCC:
                return end + 1
        return hi if hi > lo else lo

    while worklist:
        fn_off = heapq.heappop(worklist)
        if fn_off in scanned_starts:
            continue
        scanned_starts.add(fn_off)
        scanned_start_count += 1
        if scanned_start_count > _MAX_DISCOVERY_SCANNED_STARTS:
            raise PeLiftError(
                f"Excessive PE32+ internal callee discovery scan starts budget "
                f"(>{_MAX_DISCOVERY_SCANNED_STARTS})"
            )
        if fn_off in pdata_end_by_off:
            scan_end = pdata_end_by_off[fn_off]
            is_pdata_bounded = True
        else:
            next_idx = bisect.bisect_right(known_starts, fn_off)
            raw_end = known_starts[next_idx] if next_idx < len(known_starts) else text_limit
            scan_end = _trimmed_scan_end(fn_off, raw_end)
            is_pdata_bounded = False
        if scan_end <= fn_off:
            continue
        _charge_scanned_bytes(scan_end - fn_off)

        max_branch_target = 0
        for event in _walk_pe_x86_64(text_bytes[fn_off:scan_end]):
            tag = event[0]
            if tag == "insn":
                _, _s, end_pos, kind, branch_target = event
                if branch_target is not None and branch_target > max_branch_target:
                    max_branch_target = branch_target
                if not is_pdata_bounded and kind == "term" and end_pos > max_branch_target:
                    break
                continue
            if tag != "rel32_branch":
                continue
            _, op, has_pref, next_pos, rel32 = event
            if has_pref:
                continue
            target_off = fn_off + next_pos + rel32
            if not (0 <= target_off < text_limit):
                continue
            if op == 0xE9:
                if not is_pdata_bounded or (fn_off <= target_off < scan_end):
                    continue
            target_rva = text_start + target_off
            if target_rva in seen_rvas:
                continue
            if _inside_pdata_body(target_off):
                continue
            # Also guard against splitting any pre-existing non-.pdata function mid-body:
            # find the closest known function start strictly before target_off.
            prev_idx = bisect.bisect_left(known_starts, target_off) - 1
            prev_start = known_starts[prev_idx] if prev_idx >= 0 else None
            if prev_start is not None and prev_start not in pdata_end_by_off:
                split_len = target_off - prev_start
                split_check_bytes += split_len
                if split_check_bytes > _MAX_DISCOVERY_SPLIT_CHECK_BYTES:
                    raise PeLiftError(
                        f"Excessive PE32+ internal callee discovery split-validation bytes budget "
                        f"({split_check_bytes} > {_MAX_DISCOVERY_SPLIT_CHECK_BYTES})"
                    )
                if not _is_safe_non_pdata_split(text_bytes, prev_start, target_off):
                    continue
            if discovered_callees >= _MAX_DISCOVERED_CALLEES:
                raise PeLiftError(
                    f"Excessive discovered PE32+ internal callees (>{_MAX_DISCOVERED_CALLEES})"
                )
            synth_name = f"sub_{target_rva:x}"
            candidates.append((target_off, synth_name))
            seen_rvas[target_rva] = synth_name
            discovered_callees += 1
            start_idx = bisect.bisect_left(known_starts, target_off)
            if start_idx >= len(known_starts) or known_starts[start_idx] != target_off:
                known_starts.insert(start_idx, target_off)
                heapq.heappush(worklist, target_off)

    candidates.sort(key=lambda item: (item[0], item[1]))

    # Compute deterministic function spans from sorted offsets (or .pdata / explicit fn_sizes)
    all_starts = sorted({off for off, _ in candidates})
    next_start_map: Dict[int, int] = {}
    for i, off in enumerate(all_starts):
        next_start_map[off] = all_starts[i + 1] if i + 1 < len(all_starts) else text_limit

    if fn_filter is not None:
        wanted = set(fn_filter)
        selected = [(off, name) for off, name in candidates if name in wanted]
    else:
        selected = candidates

    if not selected:
        raise PeLiftError("No PE32+ functions matched fn_filter")

    fn_ids_by_name: Dict[str, int] = {}
    fn_ids_by_section_off: Dict[int, int] = {}
    for idx, (off, name) in enumerate(selected):
        fn_ids_by_name[name] = idx
        fn_ids_by_section_off.setdefault(off, idx)

    # Materialize non-executable readable PE data sections (.rdata/.data/.bss) into
    # GLOBAL_DATA_BASE and record RVA ranges for RIP-relative relocation synthesis.
    # Separately collect file-backed read-only (non-writable, non-executable) section
    # byte ranges in absolute VA space for lift-time switch jump-table resolution.
    data_blob = bytearray()
    mapped_data_ranges: List[Tuple[int, int, int]] = []
    readonly_data_ranges: List[Tuple[int, int, bytes]] = []
    for sec in image.sections:
        if sec.index == text_sec.index or sec.is_executable or not sec.is_readable:
            continue
        if sec.name.startswith((".pdata", ".xdata", ".rsrc", ".reloc", ".debug", ".edata", ".idata")):
            continue
        sec_sz = sec.mapped_size
        if sec_sz == 0:
            continue
        aligned = (len(data_blob) + 15) & ~15
        if aligned > len(data_blob):
            data_blob.extend(b"\x00" * (aligned - len(data_blob)))
        mapped_data_ranges.append((sec.virtual_address, sec.virtual_address + sec_sz, aligned))
        if (sec.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA) and sec.raw_size == 0:
            data_blob.extend(b"\x00" * sec_sz)
        else:
            data_blob.extend(sec.data[:sec_sz].ljust(sec_sz, b"\x00"))
            if (sec.characteristics & IMAGE_SCN_MEM_WRITE) == 0 and sec.raw_size > 0:
                ro_len = min(sec_sz, len(sec.data))
                if ro_len > 0:
                    ro_bytes = bytes(sec.data[:ro_len])
                    ro_va = image.image_base + sec.virtual_address
                    readonly_data_ranges.append((ro_va, ro_va + ro_len, ro_bytes))

    def _map_rva_to_data_addr(rva: int) -> Optional[int]:
        for start_rva, end_rva, blob_off in mapped_data_ranges:
            if start_rva <= rva < end_rva:
                return synth_data_base + blob_off + (rva - start_rva)
        return None

    def _map_rva_to_blob_off(rva: int, width: int) -> Optional[int]:
        for start_rva, end_rva, blob_off in mapped_data_ranges:
            if start_rva <= rva and rva + width <= end_rva:
                return blob_off + (rva - start_rva)
        return None

    # Apply supported DIR64 base relocations strictly within mapped PE data sections.
    # Duplicate or overlapping 8-byte slots, code relocations (.text), or relocations
    # targeting unmapped/non-data RVAs fail closed.
    sorted_dir64 = sorted(image.dir64_relocs or [])
    for prev_rva, curr_rva in zip(sorted_dir64, sorted_dir64[1:]):
        if curr_rva < prev_rva + 8:
            raise PeLiftError(
                f"Overlapping PE32+ base relocations DIR64 slots at RVA 0x{prev_rva:x} and 0x{curr_rva:x}"
            )
    for slot_rva in sorted_dir64:
        blob_off = _map_rva_to_blob_off(slot_rva, 8)
        if blob_off is None:
            raise PeLiftError(
                f"PE32+ base relocations DIR64 slot at RVA 0x{slot_rva:x} is outside mapped data sections"
            )
        (orig_va,) = struct.unpack_from("<Q", data_blob, blob_off)
        if orig_va < image.image_base:
            raise PeLiftError(
                f"PE32+ base relocations DIR64 value 0x{orig_va:x} below ImageBase 0x{image.image_base:x}"
            )
        target_rva = orig_va - image.image_base
        target_addr = _map_rva_to_data_addr(target_rva)
        if target_addr is None:
            raise PeLiftError(
                f"PE32+ base relocations DIR64 target RVA 0x{target_rva:x} is outside mapped data sections"
            )
        struct.pack_into("<Q", data_blob, blob_off, target_addr)

    pdata_bounds = image.pdata_bounds or {}
    relocs_by_sec_off: Dict[int, ElfReloc] = {}
    data_sym_addrs: Dict[int, int] = {}
    next_sym_id = 1
    synthesized_reloc_spans: set[Tuple[int, int]] = set()

    functions: List[MicroopFn] = []
    switch_expansion_budget = SwitchExpansionBudget()
    for off, name in selected:
        fn_rva = text_start + off
        if fn_sizes is not None and name in fn_sizes:
            sz = fn_sizes[name]
            if sz <= 0 or off + sz > text_limit:
                raise PeLiftError(
                    f"Explicit size {sz} for '{name}' at 0x{off:x} exceeds code size 0x{text_limit:x}"
                )
            code = text_bytes[off : off + sz]
        elif fn_rva in pdata_bounds:
            end_rva = pdata_bounds[fn_rva]
            end_off = end_rva - text_start
            if end_off <= off or end_off > text_limit:
                raise PeLiftError(
                    f".pdata range 0x{fn_rva:x}..0x{end_rva:x} for '{name}' exceeds code section"
                )
            code = text_bytes[off:end_off]
        else:
            end_off = next_start_map[off]
            code = _trim_pe_padding(text_bytes[off:end_off])
        span_key = (off, len(code))
        if mapped_data_ranges and span_key not in synthesized_reloc_spans:
            next_sym_id = _synthesize_pe_rip_relocs(
                code=code,
                text_rva=text_start,
                fn_off=off,
                map_rva_to_data_addr=_map_rva_to_data_addr,
                relocs_by_sec_off=relocs_by_sec_off,
                data_sym_addrs=data_sym_addrs,
                next_sym_id=next_sym_id,
            )
            synthesized_reloc_spans.add(span_key)
        fn_id = fn_ids_by_name[name]
        if fn_ids_by_section_off.get(off) == fn_id:
            fn_ids_by_off_for_fn = fn_ids_by_section_off
        else:
            fn_ids_by_off_for_fn = dict(fn_ids_by_section_off)
            fn_ids_by_off_for_fn[off] = fn_id
        try:
            fn = lift_function_bytes(
                fn_name=name,
                code=code,
                fn_section_offset=off,
                fn_ids_by_name=fn_ids_by_name,
                fn_ids_by_section_off=fn_ids_by_off_for_fn,
                relocs_by_sec_off=relocs_by_sec_off,
                data_sym_addrs=data_sym_addrs,
                code_vaddr_base=image.image_base + text_start + off,
                readonly_data_ranges=readonly_data_ranges,
                switch_expansion_budget=switch_expansion_budget,
            )
        except ElfLiftError as exc:
            raise PeLiftError(f"Failed lifting PE32+ function '{name}': {exc}") from exc
        functions.append(fn)

    mod = MicroopModule(
        name=module_name,
        functions=functions,
        data_segment=DataSegment(
            data=bytes(data_blob),
            data_base=data_base if (data_base is not None and len(data_blob) > 0) else None,
        ),
    )
    return MicroopCrate(name=module_name, target=Target.X86_64Windows, modules=[mod])


def run_lifted_pe_function(
    crate: MicroopCrate,
    entry: str,
    args: Optional[List[int]] = None,
    interp: Optional[MicroopInterpreter] = None,
) -> int:
    """Execute a lifted Windows x64 function using Microsoft x64 ABI conventions.

    Register mapping: RCX (arg0), RDX (arg1), R8 (arg2), R9 (arg3).
    Stack layout at callee entry (RSP % 16 == 8):
      [RSP + 0]   emulated return address slot
      [RSP + 8]   32-byte Windows x64 home/shadow space
      [RSP + 40]  arg4, [RSP + 48] arg5, ...
    """
    if args is None:
        args = []
    if interp is None:
        interp = MicroopInterpreter()

    interp._reset()
    interp._load_crate(crate)

    if entry not in interp._fn_table:
        raise MicroopRuntimeError(f"Entry function '{entry}' not found")

    fn, mod_name = interp._fn_table[entry]
    stack_args = args[4:] if len(args) > 4 else []
    # Reserve return slot (8B) + 32B Windows shadow space + 8B per stack arg
    caller_rsp = interp.STACK_SIZE - 8 - 32 - 8 * len(stack_args)
    misalign = (caller_rsp - 8) % 16
    if misalign:
        caller_rsp -= misalign

    interp._gprs[RSP.idx] = caller_rsp
    interp._gprs[RBP.idx] = caller_rsp

    win64_arg_regs = [RCX.idx, RDX.idx, 8, 9]  # RCX, RDX, R8, R9
    for i, arg in enumerate(args):
        if i < 4:
            interp._gprs[win64_arg_regs[i]] = _to_i64(arg)
        else:
            interp._write_stack(caller_rsp + 40 + 8 * (i - 4), _to_i64(arg))

    return interp._execute_fn(fn, mod_name)


def build_minimal_pe32plus(
    text_bytes: bytes,
    exports: Optional[Dict[str, int]] = None,
    entry_offset: int = 0,
    rdata_bytes: bytes = b"",
    data_bytes: bytes = b"",
    bss_size: int = 0,
    pdata_entries: Optional[List[Tuple[int, int]]] = None,
    reloc_dir64_rvas: Optional[List[int]] = None,
    imports: Optional[Dict[str, List[object]]] = None,
    image_base: int = 0x140000000,
    ordinal_exports: Optional[Dict[int, Optional[int]]] = None,
) -> bytes:
    """Build a spec-compliant minimal PE32+ x86-64 image from raw .text and export offsets.

    `exports` maps function name -> byte offset within `text_bytes`.
    `pdata_entries` lists `(begin_off, end_off)` byte ranges within `text_bytes`.
    """
    if not text_bytes:
        raise ValueError("text_bytes must be non-empty")

    def align_up(val: int, align: int) -> int:
        return (val + align - 1) & ~(align - 1)

    file_align = 0x200
    sec_align = 0x1000
    text_rva = 0x1000

    export_items = sorted((exports or {}).items(), key=lambda kv: kv[0])
    sections_spec: List[Tuple[bytes, int, bytes, int]] = []
    # .text
    sections_spec.append((
        b".text\x00\x00\x00",
        text_rva,
        text_bytes,
        0x60000020,  # CODE | EXECUTE | READ
    ))
    next_rva = align_up(text_rva + len(text_bytes), sec_align)

    export_rva = 0
    export_size = 0
    ord_items = sorted((ordinal_exports or {}).items(), key=lambda kv: kv[0])
    if export_items or ord_items:
        export_rva = next_rva
        n_names = len(export_items)
        max_ord = n_names
        for ord_num, _ in ord_items:
            if ord_num < 1:
                raise ValueError(f"ordinal_exports ordinal must be >= 1, got {ord_num}")
            if ord_num <= n_names:
                raise ValueError(f"ordinal_exports ordinal {ord_num} overlaps named export slots 1..{n_names}")
            if ord_num > max_ord:
                max_ord = ord_num
        n_funcs = max_ord
        funcs_off = 40
        names_off = funcs_off + n_funcs * 4
        ords_off = names_off + n_names * 4
        str_off = ords_off + n_names * 2
        dll_name = b"lifted.dll\x00"
        dll_name_rva = export_rva + str_off
        strings = bytearray(dll_name)
        name_rvas: List[int] = []
        for name, _ in export_items:
            name_rvas.append(export_rva + str_off + len(strings))
            strings.extend(name.encode("ascii") + b"\x00")
        edata = bytearray(40)
        struct.pack_into(
            "<IIHHIIIIIII",
            edata,
            0,
            0,                   # Characteristics
            0,                   # TimeDateStamp
            0, 0,                # Major/MinorVersion
            dll_name_rva,        # Name RVA
            1,                   # OrdinalBase
            n_funcs,             # NumberOfFunctions
            n_names,             # NumberOfNames
            export_rva + funcs_off,
            (export_rva + names_off) if n_names else 0,
            (export_rva + ords_off) if n_names else 0,
        )
        func_rvas = [0] * n_funcs
        for idx, (_, off) in enumerate(export_items):
            func_rvas[idx] = text_rva + off
        for ord_num, off in ord_items:
            func_rvas[ord_num - 1] = 0 if off is None else text_rva + off
        for frva in func_rvas:
            edata.extend(struct.pack("<I", frva))
        for nrva in name_rvas:
            edata.extend(struct.pack("<I", nrva))
        for i in range(n_names):
            edata.extend(struct.pack("<H", i))
        edata.extend(strings)
        export_size = len(edata)
        sections_spec.append((
            b".edata\x00\x00",
            export_rva,
            bytes(edata),
            0x40000040,  # INITIALIZED_DATA | READ
        ))
        next_rva = align_up(export_rva + len(edata), sec_align)

    if rdata_bytes:
        sections_spec.append((
            b".rdata\x00\x00",
            next_rva,
            rdata_bytes,
            0x40000040,  # INITIALIZED_DATA | READ
        ))
        next_rva = align_up(next_rva + len(rdata_bytes), sec_align)

    if data_bytes:
        sections_spec.append((
            b".data\x00\x00\x00",
            next_rva,
            data_bytes,
            0xC0000040,  # INITIALIZED_DATA | READ | WRITE
        ))
        next_rva = align_up(next_rva + len(data_bytes), sec_align)

    if bss_size > 0:
        sections_spec.append((
            b".bss\x00\x00\x00\x00",
            next_rva,
            b"",
            0xC0000080,  # UNINITIALIZED_DATA | READ | WRITE (raw_size=0, virtual_size=bss_size)
        ))
        next_rva = align_up(next_rva + bss_size, sec_align)

    pdata_rva = 0
    pdata_size = 0
    if pdata_entries:
        pdata_rva = next_rva
        pbuf = bytearray()
        for begin_off, end_off in sorted(pdata_entries):
            pbuf.extend(struct.pack("<III", text_rva + begin_off, text_rva + end_off, 0))
        pdata_size = len(pbuf)
        sections_spec.append((
            b".pdata\x00\x00",
            pdata_rva,
            bytes(pbuf),
            0x40000040,  # INITIALIZED_DATA | READ
        ))
        next_rva = align_up(pdata_rva + len(pbuf), sec_align)

    reloc_rva = 0
    reloc_size = 0
    if reloc_dir64_rvas:
        reloc_rva = next_rva
        by_page: Dict[int, List[int]] = {}
        for rva in sorted(reloc_dir64_rvas):
            by_page.setdefault(rva & ~0xFFF, []).append(rva & 0xFFF)
        rbuf = bytearray()
        for page_rva, offs in sorted(by_page.items()):
            entries = [(IMAGE_REL_BASED_DIR64 << 12) | o for o in offs]
            if len(entries) % 2 == 1:
                entries.append(0)  # IMAGE_REL_BASED_ABSOLUTE padding to 4-byte block alignment
            block_size = 8 + len(entries) * 2
            rbuf.extend(struct.pack("<II", page_rva, block_size))
            for e in entries:
                rbuf.extend(struct.pack("<H", e))
        reloc_size = len(rbuf)
        sections_spec.append((
            b".reloc\x00\x00",
            reloc_rva,
            bytes(rbuf),
            0x42000040,  # INITIALIZED_DATA | DISCARDABLE | READ
        ))
        next_rva = align_up(reloc_rva + len(rbuf), sec_align)

    import_rva = 0
    import_size = 0
    if imports:
        import_rva = next_rva
        dll_items = sorted(imports.items(), key=lambda kv: kv[0])
        desc_table_size = (len(dll_items) + 1) * 20
        idata = bytearray(desc_table_size)
        # Layout after descriptor table: for each DLL, ILT + IAT + strings/hint-names
        descs: List[Tuple[int, int, int]] = []
        for dll_name, syms in dll_items:
            # Align to 8 bytes for 64-bit thunks
            if len(idata) % 8:
                idata.extend(b"\x00" * (8 - (len(idata) % 8)))
            ilt_off = len(idata)
            thunk_bytes_len = (len(syms) + 1) * 8
            idata.extend(b"\x00" * thunk_bytes_len)
            iat_off = len(idata)
            idata.extend(b"\x00" * thunk_bytes_len)
            dll_str_off = len(idata)
            idata.extend(dll_name.encode("ascii") + b"\x00")
            for idx_s, sym in enumerate(syms):
                if isinstance(sym, int):
                    val = _IMAGE_ORDINAL_FLAG64 | (sym & 0xFFFF)
                else:
                    if len(idata) % 2:
                        idata.append(0)
                    hn_off = len(idata)
                    idata.extend(struct.pack("<H", 0))
                    idata.extend(str(sym).encode("ascii") + b"\x00")
                    val = import_rva + hn_off
                struct.pack_into("<Q", idata, ilt_off + idx_s * 8, val)
                struct.pack_into("<Q", idata, iat_off + idx_s * 8, val)
            descs.append((import_rva + ilt_off, import_rva + dll_str_off, import_rva + iat_off))
        for idx_d, (ilt_rva, dll_rva, iat_rva) in enumerate(descs):
            struct.pack_into("<IIIII", idata, idx_d * 20, ilt_rva, 0, 0, dll_rva, iat_rva)
        import_size = desc_table_size
        sections_spec.append((
            b".idata\x00\x00",
            import_rva,
            bytes(idata),
            0xC0000040,  # INITIALIZED_DATA | READ | WRITE
        ))
        next_rva = align_up(import_rva + len(idata), sec_align)

    num_sections = len(sections_spec)
    e_lfanew = 0x80
    opt_size = 240  # 112 + 16 * 8 data directories
    headers_raw_size = align_up(e_lfanew + 4 + 20 + opt_size + num_sections * 40, file_align)
    size_of_image = next_rva

    out = bytearray(headers_raw_size)
    out[0:2] = IMAGE_DOS_SIGNATURE
    struct.pack_into("<I", out, 0x3C, e_lfanew)
    out[e_lfanew : e_lfanew + 4] = IMAGE_NT_SIGNATURE

    # COFF header
    coff_off = e_lfanew + 4
    struct.pack_into(
        "<HHIIIHH",
        out,
        coff_off,
        IMAGE_FILE_MACHINE_AMD64,
        num_sections,
        0, 0, 0,
        opt_size,
        0x0022,  # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
    )

    # PE32+ Optional Header
    opt_off = coff_off + 20
    struct.pack_into("<H", out, opt_off, IMAGE_NT_OPTIONAL_HDR64_MAGIC)
    struct.pack_into("<I", out, opt_off + 16, text_rva + entry_offset)
    struct.pack_into("<Q", out, opt_off + 24, image_base)
    struct.pack_into("<II", out, opt_off + 32, sec_align, file_align)
    struct.pack_into("<I", out, opt_off + 56, size_of_image)
    struct.pack_into("<I", out, opt_off + 60, headers_raw_size)
    struct.pack_into("<H", out, opt_off + 68, 3)  # IMAGE_SUBSYSTEM_WINDOWS_CUI
    struct.pack_into("<I", out, opt_off + 108, 16)  # NumberOfRvaAndSizes
    if export_rva:
        struct.pack_into("<II", out, opt_off + 112, export_rva, export_size)
    if import_rva:
        struct.pack_into("<II", out, opt_off + 120, import_rva, import_size)
    if pdata_rva:
        struct.pack_into("<II", out, opt_off + 112 + 3 * 8, pdata_rva, pdata_size)
    if reloc_rva:
        struct.pack_into("<II", out, opt_off + 112 + 5 * 8, reloc_rva, reloc_size)

    # Section table + section data
    sec_off = opt_off + opt_size
    cur_raw_off = headers_raw_size
    body = bytearray()
    for idx, (sname, srva, sbytes, schars) in enumerate(sections_spec):
        if sname.startswith(b".bss") and not sbytes:
            vsize = bss_size
            padded_len = 0
            raw_off = 0
        else:
            vsize = len(sbytes)
            padded_len = align_up(len(sbytes), file_align)
            raw_off = cur_raw_off
        struct.pack_into(
            "<8sIIIIIIHHI",
            out,
            sec_off + idx * 40,
            sname,
            vsize,
            srva,
            padded_len,
            raw_off,
            0, 0, 0, 0,
            schars,
        )
        if padded_len:
            body.extend(sbytes.ljust(padded_len, b"\x00"))
            cur_raw_off += padded_len

    out.extend(body)
    return bytes(out)
