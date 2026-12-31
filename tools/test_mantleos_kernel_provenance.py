#!/usr/bin/env python3
"""Host-side tests for pinned kernel build input and correction guards."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.build_mantleos_pinned_kernel import (
    EDITS, FAT_SYSCALL_FRAGMENT_SHA256, add_fat_read_syscall, build, correct_fat_read_recovery,
    correct_rejection_recovery, correct_source, pinned_bytes,
)


class KernelProvenanceTests(unittest.TestCase):
    def test_pins_reject_changed_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "input"
            file.write_bytes(b"pinned")
            expected = hashlib.sha256(b"pinned").hexdigest()
            self.assertEqual(pinned_bytes(file, expected), b"pinned")
            file.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "hash mismatch"):
                pinned_bytes(file, expected)

    def test_corrections_require_exactly_one_match_each(self):
        original = "\n".join(old for old, _ in EDITS)
        self.assertEqual(correct_source(original), "\n".join(new for _, new in EDITS))
        for bad in ("", original + EDITS[0][0], original.replace(EDITS[1][0], "")):
            with self.assertRaisesRegex(ValueError, "exactly one"):
                correct_source(bad)

    def test_recovery_edit_requires_one_rejection_branch(self):
        branch = ("    {else}\n      {flow: stmt}\n        !kind : if\n"
                  "        !cond : (eq admission 1)")
        corrected = correct_rejection_recovery("before" + branch + "after")
        self.assertIn("!do : (fcall __ubeloer_volatile_write32 3147852 0)", corrected)
        self.assertTrue(corrected.startswith("before"))
        self.assertTrue(corrected.endswith("after"))
        for bad in ("", branch + branch, corrected):
            with self.assertRaisesRegex(ValueError, "exactly one"):
                correct_rejection_recovery(bad)

    def test_fat_recovery_edits_only_the_expected_branches(self):
        nl = chr(10)
        source = nl.join((
            "{fn: do_run}",
            "                  !do : (fcall do_spawn)",
            "                {/then}",
            "              {/flow: stmt}",
            "{/fn: do_run}",
            "{fn: arm16}",
            "  @isarmed :: usize : (fcall __ubeloer_volatile_read32 3147852)",
            "{/fn: arm16}",
        ))
        fixed = correct_fat_read_recovery(source)
        self.assertIn("__ubeloer_volatile_read64 2121984", fixed)
        self.assertIn("__ubeloer_volatile_write32 3147852 1", fixed)
        self.assertIn("__ubeloer_volatile_write32 3147852 0", fixed)
        self.assertIn("!do : (fcall cons_putc 73)", fixed)
        for bad in ("", source.replace("do_spawn", "other"), fixed):
            with self.assertRaises(ValueError):
                correct_fat_read_recovery(bad)

    def test_fat_syscall_dispatch_keeps_full_pointer_width(self):
        marker = "{/fn: syscall_native_dispatch}"
        corrected = add_fat_read_syscall(marker, "{fn: sys_fat_read}")
        self.assertIn("(eq nr 30)", corrected)
        for address in (3215856, 3215864, 3215872):
            self.assertIn(f"__ubeloer_volatile_read64 {address}", corrected)
        fragment = Path(__file__).with_name("mantleos_fat_read.ub")
        self.assertTrue(pinned_bytes(fragment, FAT_SYSCALL_FRAGMENT_SHA256))
        for invalid in ("", marker + marker, marker + "{fn: sys_fat_read}"):
            with self.assertRaises(ValueError):
                add_fat_read_syscall(invalid, "")

    def test_unpinned_manifest_cannot_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "kernel").mkdir()
            (root / "kernel/inputs.sha256.json").write_text("{}")
            out = root / "build"
            result = build(root, root / "missing-compiler", out)
            self.assertFalse(result["verified"])
            self.assertIn("hash mismatch", result["error"])
            self.assertEqual(result["commands"], [])
            self.assertFalse(json.loads((out / "build-report.json").read_text())["verified"])
            with self.assertRaises(FileExistsError):
                build(root, root / "missing-compiler", out)


if __name__ == "__main__":
    unittest.main()
