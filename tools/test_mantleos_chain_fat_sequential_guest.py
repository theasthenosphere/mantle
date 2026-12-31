#!/usr/bin/env python3
"""Host-only checks for sequential signed FAT replay and its pinned arena."""
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from probe_mantleos_chain_fat_sequential_guest import (
    SEED, batch_vectors, fixture_source, prepare_checked_heap,
)
from test_chain_replay_ed25519 import block_hash, record, root
from test_mantleos_chain_fat_signed_guest import verify
from mantle_primitives.self_compiler.mom.elf_lifter import parse_elf64


class SequentialGuestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = batch_vectors()

    def test_two_linked_signatures_and_corruption(self):
        initial, head1, head2, wire, registry = self.data
        root1 = root([75, 25, 0], [1, 0, 0])
        root2 = root([75, 15, 10], [1, 1, 0])
        self.assertEqual(head1, block_hash(1, 101, 123, initial, root1))
        self.assertEqual(head2, block_hash(2, 102, 456, head1, root2))
        self.assertEqual(wire, record(1, 101, 123, initial, root1, 0, 1, 0, 25)
                         + record(2, 102, 456, head1, root2, 1, 2, 0, 10))
        for offset, sender, recipient, amount in ((0, 0, 1, 25), (216, 1, 2, 10)):
            message = b"UBEL-XFER-v1\0" + struct.pack(">QQQQQ", 77, sender, recipient, 0, amount)
            public = registry[sender*32:sender*32+32]
            signature = wire[offset+152:offset+216]
            self.assertTrue(verify(public, message, signature))
            if offset:
                bad = bytearray(signature)
                bad[32] ^= 1
                self.assertFalse(verify(public, message, bytes(bad)))

    def test_case_binding(self):
        self.assertIn("chain_fat_sequential(0,", fixture_source(0, self.data))
        self.assertIn("chain_fat_sequential(1,", fixture_source(1, self.data))
        with self.assertRaises(ValueError):
            fixture_source(2, self.data)

    def test_allocator_symbol_must_match_pinned_layout(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, elf = Path(tmp) / "main.ub", Path(tmp) / "main.elf"
            src.write_text("fn main() -> i32 { let mut v: Vec<u64> = Vec::new(); v.push(1); v[0] as i32 }\n")
            subprocess.run([str(SEED), str(src), str(elf), "--os"], check=True,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
            raw = elf.read_bytes()
        self.assertEqual(len(prepare_checked_heap(raw)), len(raw))
        image = parse_elf64(raw)
        sym = next(s for s in image.symbols if s.name == "__stub_heap_bump")
        table = next(s for s in image.sections if s.name == ".symtab")
        damaged = bytearray(raw)
        struct.pack_into("<Q", damaged, table.sh_offset + sym.index * table.sh_entsize + 8,
                         sym.st_value + 8)
        with self.assertRaises(ValueError):
            prepare_checked_heap(bytes(damaged))


if __name__ == "__main__":
    unittest.main()
