#!/usr/bin/env python3
"""Opt-in ELF64 x86-64 stripping with strict image checks."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import tempfile

EH = struct.Struct('<16sHHIQQQIHHHHHH')
PH = struct.Struct('<IIQQQQQQ')
SH = struct.Struct('<IIQQQQIIQQ')


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def span(data: bytes, offset: int, size: int) -> bytes:
    if offset > len(data) or size > len(data) - offset:
        raise ValueError('file range exceeds ELF bounds')
    return data[offset:offset + size]


def parse(data: bytes) -> dict:
    if len(data) < EH.size:
        raise ValueError('truncated ELF header')
    (ident, typ, machine, version, entry, phoff, shoff, flags, ehsize,
     phsize, phnum, shsize, shnum, shstr) = EH.unpack_from(data)
    if ident[:7] != b'\x7fELF\x02\x01\x01' or (typ, machine, version) != (2, 62, 1):
        raise ValueError('requires ELF64 little-endian x86-64 ET_EXEC version 1')
    if (ehsize, phsize, shsize) != (EH.size, PH.size, SH.size):
        raise ValueError('unsupported ELF header sizes')
    if not 0 < phnum < 0xffff or not 0 < shnum < 0xff00 or not 0 < shstr < shnum:
        raise ValueError('missing or extended ELF tables unsupported')
    if phoff < EH.size or shoff < EH.size:
        raise ValueError('invalid ELF table offsets')
    phbytes = span(data, phoff, phnum * PH.size)
    span(data, shoff, shnum * SH.size)
    segments = [PH.unpack_from(phbytes, i * PH.size) for i in range(phnum)]
    sections = [SH.unpack_from(data, shoff + i * SH.size) for i in range(shnum)]
    if sections[shstr][1] != 3:
        raise ValueError('invalid section name table')
    names = span(data, sections[shstr][4], sections[shstr][5])
    section_names = []
    for name, typ_s, _, _, off, size, _, _, _, _ in sections:
        if typ_s != 8:  # SHT_NOBITS occupies no file bytes
            span(data, off, size)
        end = names.find(b'\0', name)
        if name >= len(names) or end < 0:
            raise ValueError('invalid section name')
        section_names.append(names[name:end].decode('ascii', 'replace'))
    loads = [p for p in segments if p[0] == 1]
    if not loads or not any(p[1] & 1 and p[3] <= entry < p[3] + p[5] for p in loads):
        raise ValueError('no file-backed executable load segment containing entry')
    for ptype, _, off, vaddr, _, filesz, memsz, align in segments:
        if ptype != 0:
            span(data, off, filesz)
        if ptype == 1 and align > 1:
            if align & (align - 1) or (vaddr - off) % align:
                raise ValueError('invalid load segment alignment')
        if ptype == 1 and filesz > memsz:
            raise ValueError('load file size exceeds memory size')
    return dict(header=(ident, typ, machine, version, entry, phoff, flags, ehsize,
                        phsize, phnum, shsize), segments=segments, names=section_names,
                section_types=[s[1] for s in sections])


def image_bytes(data: bytes, off: int, size: int) -> bytes:
    # Section table location/count/name index may change when debug sections go.
    result = bytearray(span(data, off, size))
    for start, end in ((40, 48), (58, 64)):
        lo, hi = max(start, off), min(end, off + size)
        if lo < hi:
            result[lo - off:hi - off] = bytes(hi - lo)
    return bytes(result)


def verify(before: bytes, after: bytes) -> None:
    a, b = parse(before), parse(after)
    if a['header'] != b['header'] or a['segments'] != b['segments']:
        raise ValueError('ELF header or program headers changed')
    for ptype, _, off, _, _, filesz, _, _ in a['segments']:
        if ptype != 0 and filesz:
            if image_bytes(before, off, filesz) != image_bytes(after, off, filesz):
                raise ValueError('program segment bytes changed')


def remove_section_headers(data: bytes) -> bytes:
    """Remove a verified, terminal section table from an already stripped image."""
    parsed = parse(data)
    if 2 in parsed['section_types']:
        raise ValueError('static symbol table remains before section removal')
    shoff = struct.unpack_from('<Q', data, 40)[0]
    phoff = struct.unpack_from('<Q', data, 32)[0]
    phnum = struct.unpack_from('<H', data, 56)[0]
    shnum = struct.unpack_from('<H', data, 60)[0]
    if shoff + shnum * SH.size != len(data):
        raise ValueError('section table must be at end of file')
    if phoff + phnum * PH.size > shoff:
        raise ValueError('program header table overlaps section table')
    for ptype, _, off, _, _, filesz, _, _ in parsed['segments']:
        if ptype and filesz and off + filesz > shoff:
            raise ValueError('program segment overlaps section table')
    for i in range(shnum):
        _, typ, _, _, off, size, _, _, _, _ = SH.unpack_from(data, shoff + i * SH.size)
        if typ != 8 and size and off + size > shoff:
            raise ValueError('section overlaps section table')
    result = bytearray(data[:shoff])
    struct.pack_into('<Q', result, 40, 0)
    struct.pack_into('<HHH', result, 58, 0, 0, 0)
    result = bytes(result)
    for ptype, _, off, _, _, filesz, _, _ in parsed['segments']:
        if ptype and filesz and image_bytes(data, off, filesz) != image_bytes(result, off, filesz):
            raise ValueError('section removal changed program segment bytes')
    return result


def compact_sectionless(data: bytes) -> bytes:
    """Remove only terminal section names and padding beyond the program image."""
    parsed = parse(data)
    fields = EH.unpack_from(data)
    phoff, shoff, phnum, shnum, shstr = fields[5], fields[6], fields[10], fields[12], fields[13]
    # Reuse the sectionless checks before considering any additional truncation.
    result = remove_section_headers(data)
    image_end = max(EH.size, phoff + phnum * PH.size,
                    *(off + size for typ, _, off, _, _, size, _, _ in parsed['segments']
                      if typ and size))
    if image_end > shoff:
        raise ValueError('program image overlaps section table')
    names = SH.unpack_from(data, shoff + shstr * SH.size)
    name_off, name_size = names[4:6]
    if name_off < image_end or name_off + name_size > shoff:
        raise ValueError('section names must follow the program image')
    for i in range(1, shnum):
        section = SH.unpack_from(data, shoff + i * SH.size)
        typ, size = section[1], section[5]
        if i != shstr and typ != 8 and size and section[4] + size > image_end:
            raise ValueError('additional section data follows the program image')
    if any(data[image_end:name_off]) or any(data[name_off + name_size:shoff]):
        raise ValueError('nonzero data outside section names follows program image')
    compact = result[:image_end]
    for typ, _, off, _, _, size, _, _ in parsed['segments']:
        if typ and size and image_bytes(data, off, size) != image_bytes(compact, off, size):
            raise ValueError('compaction changed program segment bytes')
    return compact


def optimize(source: Path, output: Path, objcopy: str = 'objcopy', *,
             mode: str = 'strip-debug') -> dict:
    if mode not in ('strip-debug', 'strip-all', 'sectionless', 'compact-sectionless'):
        raise ValueError('unsupported strip mode')
    info = source.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_mode & (stat.S_ISUID | stat.S_ISGID):
        raise ValueError('input must be a regular file without set-ID bits')
    before = source.read_bytes()
    parsed = parse(before)
    if mode in ('sectionless', 'compact-sectionless'):
        shoff = struct.unpack_from('<Q', before, 40)[0]
        phoff = struct.unpack_from('<Q', before, 32)[0]
        phnum = struct.unpack_from('<H', before, 56)[0]
        shnum = struct.unpack_from('<H', before, 60)[0]
        if shoff + shnum * SH.size != len(before):
            raise ValueError('input section table must be at end of file')
        if phoff + phnum * PH.size > shoff:
            raise ValueError('input program header table overlaps section table')
    if output.exists() or output.is_symlink():
        raise ValueError('output already exists')
    tool = shutil.which(objcopy)
    if not tool:
        raise ValueError('objcopy not found')
    # Work on a snapshot; publish only a fully verified result, without replacement.
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        snapshot, result = Path(tmp) / 'input', Path(tmp) / 'output'
        snapshot.write_bytes(before)
        flags = ['--' + ('strip-all' if mode in ('sectionless', 'compact-sectionless') else mode)]
        if mode == 'compact-sectionless':
            flags.append('--remove-section=.comment')
        proc = subprocess.run([tool, *flags, str(snapshot), str(result)],
                              capture_output=True, timeout=120, check=False)
        if proc.returncode:
            raise ValueError('objcopy failed: ' + proc.stderr.decode(errors='replace').strip())
        after = result.read_bytes()
        verify(before, after)
        parsed_after = parse(after)
        remaining = parsed_after['names']
        if any(n.startswith(('.debug', '.zdebug', '.stab')) or n == '.gdb_index' for n in remaining):
            raise ValueError('debug sections remain after stripping')
        if mode in ('strip-all', 'sectionless', 'compact-sectionless') and 2 in parsed_after['section_types']:  # SHT_SYMTAB
            raise ValueError('static symbol table remains after stripping')
        if len(after) > len(before):
            raise ValueError('stripping increased file size')
        if mode in ('sectionless', 'compact-sectionless'):
            after = (compact_sectionless(after) if mode == 'compact-sectionless'
                     else remove_section_headers(after))
            result.write_bytes(after)
        result.chmod(stat.S_IMODE(info.st_mode) & 0o777)
        os.link(result, output)  # Atomic creation; never overwrite an existing path.
    return dict(input_bytes=len(before), output_bytes=len(after),
                saved_bytes=len(before) - len(after), input_sha256=sha(before),
                output_sha256=sha(after), input_sections=len(parsed['names']),
                output_sections=0 if mode in ('sectionless', 'compact-sectionless') else len(parsed_after['names']), mode=mode,
                format='ELF64-LE-x86-64-ET_EXEC', verified=True)


def optimize_native_output(source: Path, output: Path, objcopy: str = 'objcopy') -> dict:
    """Produce the smallest guarded native image supported by this tool.

    Native launchers must not select a merely debug-stripped image by accident:
    sectionless compaction removes metadata outside the load image while
    ``optimize`` verifies every file-backed program segment before publishing.
    Keep this as a named, fail-closed entry point rather than duplicating the
    mode string at call sites.
    """
    return optimize(source, output, objcopy, mode='compact-sectionless')


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('input', type=Path)
    ap.add_argument('output', type=Path)
    ap.add_argument('--objcopy', default='objcopy')
    ap.add_argument('--mode', choices=('strip-debug', 'strip-all', 'sectionless', 'compact-sectionless'), default='strip-debug')
    args = ap.parse_args()
    try:
        print(json.dumps(optimize(args.input, args.output, args.objcopy, mode=args.mode), sort_keys=True))
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        ap.exit(1, f'elf_strip: {exc}\n')


if __name__ == '__main__':
    main()
