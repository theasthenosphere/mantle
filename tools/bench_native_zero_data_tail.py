"""Measure opt-in Linux zero-tail omission on synthetic MOM data segments."""
import hashlib
import platform
import sys

from ubeloer_primitives.self_compiler.mom.native_materialize import materialize_crate_to_elf64
from ubeloer_primitives.self_compiler.mom.tests.test_native_zero_data_tail import execute, loads, program


def main():
    if platform.system() != "Linux" or platform.machine() != "x86_64":
        sys.exit("Linux x86-64 is required for execution checks")
    cases = [("dense", b"abcdefgh" * 512, 0),
             ("partial-page", b"abcdefgh" + bytes(120), 0),
             ("multi-page", b"abcdefgh" + bytes(16384), 16384),
             ("all-zero", bytes(8192), 4096)]
    for name, data, offset in cases:
        c = program(data, offset)
        baseline = materialize_crate_to_elf64(c, "f")
        optimized = materialize_crate_to_elf64(c, "f", omit_zero_data_tail=True)
        a, b = loads(baseline)[1], loads(optimized)[1]
        assert a[:5] == b[:5] and a[6:] == b[6:]
        assert len(baseline) - len(optimized) == a[5] - b[5]
        expected = data[offset:offset+8]
        assert execute(baseline) == execute(optimized) == expected
        digest = lambda image: hashlib.sha256(image).hexdigest()
        print(f"{name} bytes={len(baseline)}->{len(optimized)} saved={len(baseline)-len(optimized)} "
              f"data_filesz={a[5]}->{b[5]} data_memsz={b[6]} execution=ok")
        print(f"  sha256={digest(baseline)} -> {digest(optimized)}")


if __name__ == "__main__":
    main()
