#!/usr/bin/env python3
"""Build a trusted source with a declared input inventory and provenance."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib

from ubeloer_compile import default_compiler, validate_linux_elf

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_RECORD_KEYS = frozenset({
    "schema_version",
    "target",
    "entry",
    "inputs",
    "compiler_sha256",
    "artifact_sha256",
})


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def input_file(root, name):
    if not isinstance(name, str) or not name or Path(name).is_absolute() or '..' in Path(name).parts:
        raise ValueError("Inputs must be relative paths without '..'")
    path = (root / name).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        raise ValueError(f"Input missing or outside project: {name}")
    return path


def build(manifest, output):
    manifest = manifest.resolve()
    root = manifest.parent
    config = tomllib.loads(manifest.read_text())
    if set(config) != {"schema_version", "entry", "inputs"} or config["schema_version"] != 1:
        raise ValueError("Expected schema_version=1, entry and inputs")
    names = config["inputs"]
    if not isinstance(names, list) or not names or not all(isinstance(n, str) for n in names):
        raise ValueError("inputs must be a nonempty list of paths")
    paths = [input_file(root, name) for name in names]
    if len(set(paths)) != len(paths):
        raise ValueError("Duplicate input")
    entry = input_file(root, config["entry"])
    if entry not in paths:
        raise ValueError("Entry must be included in inputs")
    output = output.absolute()
    if output.exists() or not output.parent.is_dir():
        raise ValueError("Output directory must be new and its parent must exist")
    compiler = default_compiler()
    hashes = {name: digest(path) for name, path in sorted(zip(names, paths))}
    with tempfile.TemporaryDirectory(prefix=".ubeloer-release-", dir=output.parent) as tmp:
        stage = Path(tmp) / "release"
        stage.mkdir()
        artifact = stage / "program"
        command = [sys.executable, str(Path(__file__).with_name("ubeloer_compile.py")),
                   str(entry), "-o", str(artifact), "--compiler", str(compiler),
                   "--diagnostics-format", "json"]
        result = subprocess.run(command, capture_output=True, text=True)
        if result.returncode:
            raise ValueError(f"Compilation failed: {result.stdout or result.stderr}")
        if hashes != {name: digest(path) for name, path in sorted(zip(names, paths))}:
            raise ValueError("Inputs changed during compilation")
        record = {"schema_version": 1, "target": "linux-x86_64",
                  "entry": config["entry"], "inputs": hashes,
                  "compiler_sha256": digest(compiler), "artifact_sha256": digest(artifact)}
        (stage / "build.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
        stage.rename(output)
    return output


def _is_sha256(value):
    return isinstance(value, str) and bool(_SHA256_RE.match(value))


def _is_safe_relpath(name):
    return isinstance(name, str) and bool(name) and not Path(name).is_absolute() and ".." not in Path(name).parts


def verify(release_dir, project_root=None, check_compiler=False):
    """Fail-closed verification of a built release directory and its build.json provenance."""
    release_dir = Path(release_dir).resolve()
    if not release_dir.is_dir():
        raise ValueError(f"Release directory does not exist: {release_dir}")
    build_json = (release_dir / "build.json").resolve()
    artifact = (release_dir / "program").resolve()
    if not build_json.is_relative_to(release_dir) or not build_json.is_file():
        raise ValueError("Missing or invalid build.json in release directory")
    if not artifact.is_relative_to(release_dir) or not artifact.is_file():
        raise ValueError("Missing or invalid program artifact in release directory")
    try:
        record = json.loads(build_json.read_text())
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid build.json: {e}") from e
    if not isinstance(record, dict) or set(record) != _RECORD_KEYS:
        raise ValueError("build.json must contain exact provenance schema keys")
    if type(record["schema_version"]) is not int or record["schema_version"] != 1:
        raise ValueError("Unsupported build.json schema_version")
    if record["target"] != "linux-x86_64":
        raise ValueError(f"Unsupported build target: {record['target']}")
    if not _is_sha256(record["compiler_sha256"]) or not _is_sha256(record["artifact_sha256"]):
        raise ValueError("Invalid SHA-256 digest in build.json")
    inputs = record["inputs"]
    if not isinstance(inputs, dict) or not inputs:
        raise ValueError("build.json inputs must be a nonempty mapping")
    for name, expected_hash in inputs.items():
        if not _is_safe_relpath(name):
            raise ValueError(f"Invalid input path in build.json: {name}")
        if not _is_sha256(expected_hash):
            raise ValueError(f"Invalid input digest in build.json for {name}")
    entry = record["entry"]
    if not isinstance(entry, str) or entry not in inputs:
        raise ValueError("build.json entry must be present in inputs")
    validate_linux_elf(artifact)
    if digest(artifact) != record["artifact_sha256"]:
        raise ValueError("Artifact SHA-256 does not match build.json")
    if project_root is not None:
        root = Path(project_root).resolve()
        if not root.is_dir():
            raise ValueError(f"Project root does not exist: {root}")
        for name, expected_hash in inputs.items():
            path = input_file(root, name)
            if digest(path) != expected_hash:
                raise ValueError(f"Input SHA-256 mismatch for {name}")
    if check_compiler:
        compiler = default_compiler()
        if digest(compiler) != record["compiler_sha256"]:
            raise ValueError("Current default compiler SHA-256 does not match build.json")
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", nargs="?", type=Path)
    parser.add_argument("-o", "--output", type=Path, default=None)
    parser.add_argument("--verify", type=Path, default=None,
                        help="Verify an existing release directory's build.json provenance")
    parser.add_argument("--project-root", type=Path, default=None,
                        help="Verify declared input digests against this project root (requires --verify)")
    parser.add_argument("--check-compiler", action="store_true",
                        help="Verify build.json compiler_sha256 matches the current pinned seed (requires --verify)")
    args = parser.parse_args()
    try:
        if args.verify is not None:
            if args.manifest is not None or args.output is not None:
                raise ValueError("--verify cannot be combined with manifest or -o/--output")
            verify(args.verify, project_root=args.project_root, check_compiler=args.check_compiler)
            print(f"verified {args.verify.resolve()}")
        else:
            if args.project_root is not None or args.check_compiler:
                raise ValueError("--project-root and --check-compiler require --verify")
            if args.manifest is None or args.output is None:
                raise ValueError("Build mode requires both manifest and -o/--output")
            print(build(args.manifest, args.output))
    except (OSError, ValueError, TypeError) as error:
        print(f"build error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
