#!/usr/bin/env python3
"""Exercise driver aliases against the pinned native bootstrap."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import mantle_compile

DRIVER = Path(mantle_compile.__file__).resolve()
LEGACY = """fn main() -> i32 {
  let page = __ubeloer_syscall6(9, 0, 4096, 3, 34, -1, 0) as usize;
  __ubeloer_volatile_write8(page, 42);
  let first = __ubeloer_volatile_read8(page) as u8;
  __ubeloer_volatile_write8(page, 73);
  if first != 42 { return 1; }
  if (__ubeloer_volatile_read8(page) as u8) != 73 { return 2; }
  42
}
"""
CANONICAL = LEGACY.replace("__ubeloer_volatile_", "__mantle_volatile_")


class IntrinsicAliases(unittest.TestCase):
    def test_lexer_preserves_non_identifiers(self):
        source = '''// __mantle_volatile_read8
/* __mantle_volatile_write8 */
fn main() -> i32 {
  let s = "__mantle_volatile_read8";
  let r = r#"__mantle_volatile_write8"#;
  let longer = __mantle_volatile_read8_extra;
  __mantle_volatile_read8(0)
}
'''
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "source.ub"
            path.write_text(source, encoding="utf-8")
            lowered = mantle_compile._lower_intrinsic_aliases(path).decode()
            self.assertEqual(lowered, source.replace(
                "  __mantle_volatile_read8(0)", "  __ubeloer_volatile_read8(0)"))
            path.write_text('// __mantle_volatile_read8\nfn main() -> i32 { 0 }')
            self.assertIsNone(mantle_compile._lower_intrinsic_aliases(path))

    def test_native_legacy_and_alias_check_compile_cache(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            old = root / "legacy.ub"
            new = root / "canonical.ub"
            old.write_text(LEGACY)
            new.write_text(CANONICAL)
            cache = root / "cache"
            for src in (old, new):
                check = subprocess.run(
                    [sys.executable, str(DRIVER), str(src), "--check"],
                    capture_output=True, text=True, timeout=60)
                self.assertEqual(check.returncode, 0, check.stderr)
                out = root / src.stem
                command = [sys.executable, str(DRIVER), str(src), "-o", str(out),
                           "--cache-dir", str(cache), "--diagnostics-format", "json"]
                for expected in ("miss", "hit"):
                    compiled = subprocess.run(command + ["--force"], capture_output=True,
                                              text=True, timeout=60)
                    self.assertEqual(compiled.returncode, 0, compiled.stdout + compiled.stderr)
                    self.assertEqual(json.loads(compiled.stdout)["cache"], expected)
                    executed = subprocess.run([str(out)], timeout=10)
                    self.assertEqual(executed.returncode, 42)
            self.assertEqual(new.read_text(), CANONICAL)
            # The driver's lowered canonical program produces exactly the
            # same native executable as the legacy spelling.
            self.assertEqual((root / "legacy").read_bytes(),
                             (root / "canonical").read_bytes())

    def test_all_volatile_widths_match_native_legacy(self):
        # Each narrow store must preserve the adjacent bytes of the prior word.
        source = """fn main() -> i32 {
  let page = __ubeloer_syscall6(9, 0, 4096, 3, 34, -1, 0) as usize;
  __ubeloer_volatile_write64(page, 0x1122334455667788);
  if __ubeloer_volatile_read64(page) != 0x1122334455667788 { return 1; }
  __ubeloer_volatile_write32(page, 0x89ABCDEF);
  if __ubeloer_volatile_read32(page) != 0x89ABCDEF { return 2; }
  if __ubeloer_volatile_read64(page) != 0x1122334489ABCDEF { return 3; }
  __ubeloer_volatile_write16(page, 0xABCD);
  if __ubeloer_volatile_read16(page) != 0xABCD { return 4; }
  if __ubeloer_volatile_read64(page) != 0x1122334489ABABCD { return 5; }
  __ubeloer_volatile_write8(page, 0x12);
  if __ubeloer_volatile_read8(page) != 0x12 { return 6; }
  if __ubeloer_volatile_read64(page) != 0x1122334489ABAB12 { return 7; }
  42
}
"""
        canonical = source.replace("__ubeloer_volatile_", "__mantle_volatile_")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifacts = []
            for name, contents in (("legacy", source), ("canonical", canonical)):
                src, out = root / (name + ".ub"), root / name
                src.write_text(contents)
                for options in (["--check"], ["-o", str(out)]):
                    result = subprocess.run([sys.executable, str(DRIVER), str(src), *options],
                                            capture_output=True, text=True, timeout=60)
                    self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(subprocess.run([str(out)], timeout=10).returncode, 42)
                self.assertEqual(src.read_text(), contents)
                artifacts.append(out.read_bytes())
            self.assertEqual(*artifacts)

    def test_syscall_aliases_match_native_legacy(self):
        source = """fn main() -> i32 {
  if __ubeloer_syscall0(39) <= 0 { return 1; }
  if __ubeloer_syscall1(3, -1) != -9 { return 2; }
  if __ubeloer_syscall2(11, 0, 0) != -22 { return 3; }
  let page = __ubeloer_syscall6(9, 0, 4096, 3, 34, -1, 0) as usize;
  __ubeloer_volatile_write8(page, 65);
  if __ubeloer_syscall3(1, 1, page, 1) != 1 { return 4; }
  42
}
"""
        canonical = source.replace("__ubeloer_syscall", "__mantle_syscall")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifacts = []
            for name, contents in (("legacy", source), ("canonical", canonical)):
                src, out = root / (name + ".ub"), root / name
                src.write_text(contents)
                result = subprocess.run([sys.executable, str(DRIVER), str(src), "-o", str(out)],
                                        capture_output=True, text=True, timeout=60)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                executed = subprocess.run([str(out)], capture_output=True, timeout=10)
                self.assertEqual((executed.returncode, executed.stdout), (42, b"A"))
                artifacts.append(out.read_bytes())
            self.assertEqual(*artifacts)

    def test_syscall_aliases_reject_non_calls(self):
        for arity in (0, 1, 2, 3, 6):
            alias = f"__mantle_syscall{arity}"
            for expression in (f"missing::{alias}(0)", f"let f = {alias}; 0"):
                with self.subTest(expression=expression), tempfile.TemporaryDirectory() as directory:
                    src = Path(directory) / "source.ub"
                    src.write_text(f"fn main() -> i32 {{ {expression} }}")
                    with self.assertRaises(mantle_compile.BuildError):
                        mantle_compile._lower_intrinsic_aliases(src)

    def test_new_widths_reject_qualified_and_value_uses(self):
        for width in (16, 32, 64):
            for operation in ("read", "write"):
                alias = f"__mantle_volatile_{operation}{width}"
                for expression in (f"missing::{alias}(0)", f"let f = {alias}; 0"):
                    with self.subTest(expression=expression), tempfile.TemporaryDirectory() as directory:
                        src = Path(directory) / "source.ub"
                        src.write_text(f"fn main() -> i32 {{ {expression} }}")
                        with self.assertRaises(mantle_compile.BuildError):
                            mantle_compile._lower_intrinsic_aliases(src)

    def test_reject_ambiguous_uses_and_external_modules(self):
        for source in (
            "fn __mantle_volatile_read8() -> i32 { 1 }",
            "fn main() -> i32 { let f = __mantle_volatile_read8; 0 }",
            "fn main() -> i32 { object.__mantle_volatile_read8(0) }",
            "fn main() -> i32 { nonexistent::__mantle_volatile_read8(0) }",
            "mod helper; fn main() -> i32 { __mantle_volatile_read8(0) as i32 }",
        ):
            with self.subTest(source=source), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "source.ub"
                path.write_text(source)
                with self.assertRaises(mantle_compile.BuildError) as raised:
                    mantle_compile._lower_intrinsic_aliases(path)
                self.assertEqual(raised.exception.code, "U1003")

    def test_direct_cache_rejects_external_modules(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            src, helper, out = root / "main.ub", root / "helper.ub", root / "main"
            src.write_text("mod helper; fn main() -> i32 { helper::answer() }")
            helper.write_text("pub fn answer() -> i32 { 42 }")
            command = [sys.executable, str(DRIVER), str(src), "-o", str(out)]
            # The uncached compiler still resolves modules beside the entry.
            for value in (42, 43):
                helper.write_text(f"pub fn answer() -> i32 {{ {value} }}")
                uncached = subprocess.run(command + ["--force"], capture_output=True,
                                          text=True, timeout=60)
                self.assertEqual(uncached.returncode, 0, uncached.stderr)
                self.assertEqual(subprocess.run([str(out)], timeout=10).returncode, value)
                cached = subprocess.run(command + ["--force", "--cache-dir", str(root / "cache"),
                                        "--diagnostics-format", "json"],
                                        capture_output=True, text=True, timeout=60)
                self.assertNotEqual(cached.returncode, 0)
                self.assertIn("external modules", json.loads(cached.stdout)["diagnostics"][0]["message"])
                self.assertEqual(subprocess.run([str(out)], timeout=10).returncode, value)
            # Comment/string occurrences and inline modules do not load files.
            src.write_text('// mod helper;\nmod local { pub fn answer() -> i32 { 42 } } '
                           'fn main() -> i32 { local::answer() }')
            mantle_compile._require_standalone_cache_input(src)

    def test_legacy_seed_remains_usable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            src, out = root / "legacy.ub", root / "legacy"
            src.write_text(LEGACY)
            result = subprocess.run([str(mantle_compile.default_compiler()), str(src), str(out)],
                                    capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(subprocess.run([str(out)], timeout=10).returncode, 42)


if __name__ == "__main__":
    unittest.main()
