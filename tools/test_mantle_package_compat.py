"""Regression tests for the canonical package and historical import/path compatibility."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch
import unittest

ROOT = Path(__file__).resolve().parents[1]


class PackageCompatibilityTests(unittest.TestCase):
    def run_python(self, *args, cwd=ROOT):
        env = os.environ.copy()
        env.pop("PYTHONPATH", None)
        return subprocess.run(
            [sys.executable, *map(str, args)], cwd=cwd, env=env,
            text=True, capture_output=True, timeout=30,
        )

    def test_human_diagnostics_use_anvil_name_without_changing_raw_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "main.sigil"
            source.write_text("fn main() -> i32 { 0 }")
            compiler = root / "compiler"
            compiler.write_text("#!/usr/bin/env python3\nimport sys\nprint('ubeloer: error: invalid module', file=sys.stderr)\nprint('literal ubeloer: error: text')\nsys.exit(1)\n")
            compiler.chmod(0o755)
            args = (ROOT / "tools/mantle_compile.py", source, "--check", "--compiler", compiler)
            human = self.run_python(*args)
            self.assertNotEqual(human.returncode, 0)
            self.assertIn("anvil: error: invalid module", human.stderr)
            self.assertIn("literal ubeloer: error: text", human.stdout)
            raw = self.run_python(*args, "--diagnostics-format", "json")
            import json
            self.assertIn("ubeloer: error: invalid module", json.loads(raw.stdout)["compiler_output"]["stderr"])

    def test_import_orders_share_modules_and_types(self):
        for first, second in (
            ("ubeloer_primitives", "mantle_primitives"),
            ("mantle_primitives", "ubeloer_primitives"),
        ):
            with self.subTest(first=first):
                result = self.run_python("-c", f"""
import importlib, pickle
a = importlib.import_module('{first}.self_compiler.lexer.token')
b = importlib.import_module('{second}.self_compiler.lexer.token')
assert a is b and a.Token is b.Token
assert a.__name__ == a.__spec__.name == 'mantle_primitives.self_compiler.lexer.token'
old = importlib.import_module('ubeloer_primitives.self_compiler.lexer.token')
assert pickle.loads(b'cubeloer_primitives.self_compiler.lexer.token\\nToken\\n.') is old.Token
assert importlib.import_module('ubeloer_primitives') is importlib.import_module('mantle_primitives')
""")
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_direct_files_and_module_cli(self):
        relative = Path("self_compiler/emit/elf/__main__.py")
        for package in ("ubeloer_primitives", "mantle_primitives"):
            with self.subTest(package=package), tempfile.TemporaryDirectory() as tmp:
                path = ROOT / package / relative
                self.assertTrue(path.is_file())
                result = self.run_python(path, "--help", cwd=tmp)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("--relocatable", result.stdout)
                result = self.run_python(
                    "-m", f"{package}.self_compiler.emit.elf", "--help"
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("--relocatable", result.stdout)

    def test_compiler_and_build_entry_points(self):
        for name in ("compile", "build"):
            for prefix in ("mantle", "anvil", "ubeloer"):
                with self.subTest(name=name, prefix=prefix):
                    result = self.run_python(ROOT / "tools" / f"{prefix}_{name}.py", "--help")
                    self.assertEqual(result.returncode, 0, result.stderr)
        result = self.run_python("-c", """
import tools.mantle_compile as compiler, tools.ubeloer_compile as legacy_compiler
import tools.mantle_build as builder, tools.ubeloer_build as legacy_builder
assert compiler is legacy_compiler and builder is legacy_builder
assert builder.mantle_compile is compiler
""")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_compiler_override_names(self):
        import runpy
        script = ROOT / "tools/test_aesni_intrinsics.py"
        sys.path.insert(0, str(ROOT / "tools"))
        try:
            with patch.dict(os.environ, {"MANTLE_TEST_COMPILER": "/new",
                                         "UBELOER_TEST_COMPILER": "/old"}):
                self.assertEqual(runpy.run_path(str(script))["COMPILER"], Path("/new"))
            with patch.dict(os.environ, {"UBELOER_TEST_COMPILER": "/old"}):
                os.environ.pop("MANTLE_TEST_COMPILER", None)
                self.assertEqual(runpy.run_path(str(script))["COMPILER"], Path("/old"))
        finally:
            sys.path.pop(0)

    def test_non_python_assets_have_legacy_paths(self):
        relative = Path("self_compiler/bootstrap/seeds/rc2.seed")
        self.assertEqual(
            (ROOT / "ubeloer_primitives" / relative).read_bytes(),
            (ROOT / "mantle_primitives" / relative).read_bytes(),
        )


if __name__ == "__main__":
    unittest.main()
