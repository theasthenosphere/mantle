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
- Section table (`.text` / executable code sections)
- Export Directory table (named exports, rejecting forwarded exports fail-closed)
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
- Non-executable PE data sections (`.rdata`/`.data`/`.bss`) — PE RVA data-symbol
  remapping into `GLOBAL_DATA_BASE` is not yet wired, so lifting fails closed
  rather than silently leaving RIP-relative data references unmapped
- Unsupported x86-64 instructions (delegated fail-closed to `elf_lifter`)
"""

from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import Dict, List, Optional, Tuple

from ubeloer_primitives.self_compiler.mom.elf_lifter import (
    ElfLiftError,
    GLOBAL_DATA_BASE,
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

_MAX_SECTIONS = 96
_MAX_DATA_DIRS = 16
_MAX_EXPORTS = 65536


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
    reloc_rva = reloc_size = 0
    tls_rva = tls_size = 0
    delay_import_rva = delay_import_size = 0
    if num_data_dirs >= 1:
        export_rva, export_size = struct.unpack_from("<II", data, opt_off + 112)
    if num_data_dirs >= 2:
        import_rva, import_size = struct.unpack_from("<II", data, opt_off + 120)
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
    )

    if export_rva != 0 and export_size > 0:
        if export_size < 40:
            raise PeLiftError("Export directory smaller than 40 bytes")
        exp_off = image.rva_to_file_offset(export_rva)
        if exp_off is None or exp_off + 40 > len(data):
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
        if num_funcs > _MAX_EXPORTS or num_names > _MAX_EXPORTS or num_names > num_funcs:
            raise PeLiftError(
                f"Invalid export table counts: functions={num_funcs}, names={num_names}"
            )
        if num_names > 0:
            funcs_off = image.rva_to_file_offset(addr_funcs_rva)
            names_off = image.rva_to_file_offset(addr_names_rva)
            ords_off = image.rva_to_file_offset(addr_ords_rva)
            if funcs_off is None or names_off is None or ords_off is None:
                raise PeLiftError("Export directory sub-table RVA out of bounds")
            if (
                funcs_off + num_funcs * 4 > len(data)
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
                name_off = image.rva_to_file_offset(fn_name_rva)
                if name_off is None:
                    raise PeLiftError(f"Export name RVA 0x{fn_name_rva:x} out of bounds")
                fn_name = _read_cstr_checked(data, name_off)
                if not fn_name:
                    raise PeLiftError(f"Empty export name at index {i}")
                exp = PeExport(name=fn_name, ordinal=ordinal_base + ord_idx, rva=fn_rva)
                image.exports.append(exp)
                image.exports_by_name[fn_name] = exp

    return image


def _trim_pe_padding(code: bytes) -> bytes:
    """Trim trailing PE INT3 (0xCC) alignment padding without corrupting multi-byte NOPs."""
    end = len(code)
    while end > 0 and code[end - 1] == 0xCC:
        end -= 1
    return code[:end] if end > 0 else code


def lift_pe32plus_to_mom(
    data: bytes,
    module_name: str = "lifted_pe",
    fn_filter: Optional[List[str]] = None,
    fn_sizes: Optional[Dict[str, int]] = None,
) -> MicroopCrate:
    """Parse a Windows PE32+ x86-64 image and lift its functions into a MOM MicroopCrate."""
    image = parse_pe32plus(data)
    if image.imports_present or image.delay_imports_present:
        raise PeLiftError("PE32+ images with external DLL imports are not yet supported")
    if image.relocs_present:
        raise PeLiftError("PE32+ images requiring base relocations are not yet supported")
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

    # Collect liftable function start offsets (relative to text_sec.virtual_address)
    candidates: List[Tuple[int, str]] = []
    seen_rvas: Dict[int, str] = {}
    for exp in image.exports:
        if text_start <= exp.rva < text_start + text_limit:
            off = exp.rva - text_start
            candidates.append((off, exp.name))
            seen_rvas[exp.rva] = exp.name

    if image.entry_rva != 0 and text_start <= image.entry_rva < text_start + text_limit:
        if image.entry_rva not in seen_rvas:
            candidates.append((image.entry_rva - text_start, "_entry"))

    if not candidates:
        raise PeLiftError("No liftable exported functions or entrypoint found in PE32+ code section")

    candidates.sort(key=lambda item: (item[0], item[1]))

    # Compute deterministic function spans from sorted offsets (or explicit fn_sizes)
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
        fn_ids_by_section_off[off] = idx

    # Fail closed on non-executable readable data sections (.rdata/.data/.bss):
    # PE RVA-to-GLOBAL_DATA_BASE data relocation mapping is not yet wired, so
    # do not silently copy unmapped data sections into the crate.
    for sec in image.sections:
        if sec.index == text_sec.index or sec.is_executable or not sec.is_readable:
            continue
        if sec.name.startswith((".pdata", ".xdata", ".rsrc", ".reloc", ".debug", ".edata", ".idata")):
            continue
        if sec.mapped_size > 0:
            raise PeLiftError(
                f"PE32+ non-executable data section '{sec.name}' is not yet supported "
                "(PE RVA data remapping is not implemented)"
            )

    functions: List[MicroopFn] = []
    for off, name in selected:
        if fn_sizes is not None and name in fn_sizes:
            sz = fn_sizes[name]
            if sz <= 0 or off + sz > text_limit:
                raise PeLiftError(
                    f"Explicit size {sz} for '{name}' at 0x{off:x} exceeds code size 0x{text_limit:x}"
                )
            code = text_bytes[off : off + sz]
        else:
            end_off = next_start_map[off]
            code = _trim_pe_padding(text_bytes[off:end_off])
        try:
            fn = lift_function_bytes(
                fn_name=name,
                code=code,
                fn_section_offset=off,
                fn_ids_by_name=fn_ids_by_name,
                fn_ids_by_section_off=fn_ids_by_section_off,
                relocs_by_sec_off={},
                data_sym_addrs={},
            )
        except ElfLiftError as exc:
            raise PeLiftError(f"Failed lifting PE32+ function '{name}': {exc}") from exc
        functions.append(fn)

    mod = MicroopModule(
        name=module_name,
        functions=functions,
        data_segment=DataSegment(data=b""),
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
    image_base: int = 0x140000000,
) -> bytes:
    """Build a spec-compliant minimal PE32+ x86-64 image from raw .text and export offsets.

    `exports` maps function name -> byte offset within `text_bytes`.
    Useful for packaging compiler-generated Windows x64 machine code into a
    valid PE32+ image for end-to-end lifting and parity tests.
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
    if export_items:
        export_rva = next_rva
        n = len(export_items)
        funcs_off = 40
        names_off = funcs_off + n * 4
        ords_off = names_off + n * 4
        str_off = ords_off + n * 2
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
            n,                   # NumberOfFunctions
            n,                   # NumberOfNames
            export_rva + funcs_off,
            export_rva + names_off,
            export_rva + ords_off,
        )
        for _, off in export_items:
            edata.extend(struct.pack("<I", text_rva + off))
        for nrva in name_rvas:
            edata.extend(struct.pack("<I", nrva))
        for i in range(n):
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

    # Section table + section data
    sec_off = opt_off + opt_size
    cur_raw_off = headers_raw_size
    body = bytearray()
    for idx, (sname, srva, sbytes, schars) in enumerate(sections_spec):
        padded_len = align_up(len(sbytes), file_align)
        struct.pack_into(
            "<8sIIIIIIHHI",
            out,
            sec_off + idx * 40,
            sname,
            len(sbytes),
            srva,
            padded_len,
            cur_raw_off,
            0, 0, 0, 0,
            schars,
        )
        body.extend(sbytes.ljust(padded_len, b"\x00"))
        cur_raw_off += padded_len

    out.extend(body)
    return bytes(out)
