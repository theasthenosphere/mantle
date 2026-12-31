"""Exercise declared Sigil modules through the native bootstrap."""
from pathlib import Path
import subprocess
import tempfile
import unittest

from mantle_build import build, verify


class MantleModuleBuildTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.manifest = self.root / "build.toml"
        (self.root / "main.sigil").write_text(
            "mod helper; fn main() -> i64 { helper::answer() }\n"
        )
        (self.root / "helper.sigil").write_text(
            "pub fn answer() -> i64 { if __mantle_syscall1(3, -1) < 0 { 42 } else { 1 } }\n"
        )
        self.manifest.write_text(
            'schema_version = 1\nentry = "main.sigil"\ninputs = ["main.sigil", "helper.sigil"]\n'
        )

    def test_declared_sigil_modules_and_intrinsics(self):
        out = build(self.manifest, self.root / "release", cache_dir=self.root / "cache")
        self.assertEqual(subprocess.run([str(out / "program")]).returncode, 42)
        self.assertEqual(set(verify(out, project_root=self.root)["inputs"]),
                         {"main.sigil", "helper.sigil"})
        warm = build(self.manifest, self.root / "warm", cache_dir=self.root / "cache")
        self.assertEqual((out / "program").read_bytes(), (warm / "program").read_bytes())

    def test_nested_mixed_extension_modules(self):
        nested = self.root / "helper"
        nested.mkdir()
        (self.root / "helper.sigil").write_text(
            "pub mod nested; pub fn answer() -> i64 { nested::answer() }\n"
        )
        (nested / "nested.ub").write_text(
            "pub fn answer() -> i64 { if __mantle_syscall1(3, -1) < 0 { 42 } else { 1 } }\n"
        )
        self.manifest.write_text(
            'schema_version = 1\nentry = "./main.sigil"\n'
            'inputs = ["main.sigil", "helper.sigil", "helper/nested.ub"]\n'
        )
        out = build(self.manifest, self.root / "nested-release")
        self.assertEqual(subprocess.run([str(out / "program")]).returncode, 42)

    def test_undeclared_module_cannot_be_compiled(self):
        (self.root / "helper.ub").write_text("pub fn answer() -> i64 { 42 }")
        self.manifest.write_text('schema_version = 1\nentry = "main.sigil"\ninputs = ["main.sigil"]\n')
        with self.assertRaises(ValueError):
            build(self.manifest, self.root / "release")
        self.assertFalse((self.root / "release").exists())

    def test_conflicting_source_names_are_rejected(self):
        (self.root / "helper.ub").write_text("pub fn answer() -> i64 { 1 }")
        self.manifest.write_text(
            'schema_version = 1\nentry = "main.sigil"\ninputs = ["main.sigil", "helper.sigil", "helper.ub"]\n'
        )
        with self.assertRaisesRegex(ValueError, "collide"):
            build(self.manifest, self.root / "release")


if __name__ == "__main__":
    unittest.main()
