"""Differential checks and data-segment size probe for optional MOM string pooling."""
import struct
import time
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ubeloer_primitives.self_compiler.codegen.bytecode import ConstEntry, ConstKind
from ubeloer_primitives.self_compiler.mom.const_emit import ConstEmitter

def check(values):
    old, old_entries, old_map = ConstEmitter().emit(values)
    new, entries, offsets = ConstEmitter(pool_strings=True).emit(values)
    assert len(entries) == len(old_entries) == len(values)
    assert len(new.data) <= len(old.data)
    for i, (a, b) in enumerate(zip(old_entries, entries)):
        assert a.kind == b.kind and a.size == b.size
        assert old_map[i] == a.offset and offsets[i] == b.offset
        assert b.offset % 8 == 0
        assert old.data[a.offset:a.offset+a.size] == new.data[b.offset:b.offset+b.size]
        if b.kind == ConstKind.STRING:
            assert b.offset in new.string_offsets
    return len(old.data), len(new.data)

if __name__ == '__main__':
    strings = ['', 'a', 'é', 'a\0b', 'x'*8, 'x'*9]
    check([])
    check([ConstEntry(ConstKind.STRING, x) for x in strings * 3] +
          [ConstEntry(ConstKind.INT, 0), ConstEntry(ConstKind.UNIT, None)])
    values = [ConstEntry(ConstKind.STRING, f'symbol_{i % 100:03d}') for i in range(10000)]
    before, after = check(values)
    print(f'10000 strings / 100 unique: {before} -> {after} bytes ({100*(before-after)/before:.2f}% reduction)')
