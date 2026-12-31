#!/usr/bin/env python3
"""Host-only checks for the signed native-chain guest fixture."""
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from probe_mantleos_chain_signed_guest import (
    ROOT, SEED, fixture_source, prepare_heap, state_root, vectors,
)
from test_chain_replay_ed25519 import block_hash, record, root
from ubeloer_primitives.self_compiler.mom.elf_lifter import parse_elf64


class SignedGuestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = vectors()

    def test_independent_wire(self):
        initial, head, wire, registry = self.data
        expected_root = root([75, 25, 0], [1, 0, 0])
        self.assertEqual(state_root([75, 25, 0], [1, 0, 0]), expected_root)
        self.assertEqual(initial, bytes(range(32)))
        self.assertEqual(head, block_hash(1, 101, 123, initial, expected_root))
        # The pre-existing fixed OpenSSL-generated signature is a second oracle.
        self.assertEqual(wire, record(1, 101, 123, initial, expected_root, 0, 1, 0, 25))
        self.assertEqual(len(registry), 96)
        self.assertEqual(wire[120:152], registry[:32])
        scalar = bytearray(wire[184:216])
        scalar[0] ^= 1
        order = 2**252 + 27742317777372353535851937790883648493
        self.assertLess(int.from_bytes(scalar, "little"), order)

    def test_cases_are_distinct(self):
        good, bad = (fixture_source(i, self.data) for i in (0, 1))
        self.assertIn("chain_guest(0,", good)
        self.assertIn("chain_guest(1,", bad)
        self.assertIn("native_chain::chain_replay_ed25519", (ROOT / "tools/fixtures/mantleos_chain_signed_guest.ub").read_text())

    def test_heap_patch_is_narrow_and_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, elf = Path(tmp) / "main.ub", Path(tmp) / "main.elf"
            src.write_text("fn main() -> i32 { let mut v: Vec<u64> = Vec::new(); v.push(1); v[0] as i32 }\n")
            subprocess.run([str(SEED), str(src), str(elf), "--os"], check=True,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
            raw = elf.read_bytes()
        image = parse_elf64(raw)
        sym = next(s for s in image.symbols if s.name == "runtime_init")
        sec = image.sections[sym.st_shndx]
        off = sec.sh_offset + sym.st_value - sec.sh_addr
        patched = prepare_heap(raw)
        self.assertEqual(len(raw), len(patched))
        self.assertEqual([i for i, (a, b) in enumerate(zip(raw, patched)) if a != b],
                         [off + 3, off + 8])
        self.assertEqual(raw[:off], patched[:off])
        self.assertEqual(raw[off+10:], patched[off+10:])
        damaged = bytearray(raw)
        damaged[off] ^= 1
        with self.assertRaises(ValueError):
            prepare_heap(bytes(damaged))
        # A segment with a larger memory extent must not overlap the arena.
        damaged = bytearray(raw)
        phoff = struct.unpack_from("<Q", raw, 32)[0]
        phsize, phnum = struct.unpack_from("<HH", raw, 54)
        for i in range(phnum):
            pos = phoff + i * phsize
            if struct.unpack_from("<I", raw, pos)[0] == 1:
                addr = struct.unpack_from("<Q", raw, pos + 16)[0]
                struct.pack_into("<Q", damaged, pos + 40, 0x4400001 - addr)
                break
        with self.assertRaises(ValueError):
            prepare_heap(bytes(damaged))


if __name__ == "__main__":
    unittest.main()
