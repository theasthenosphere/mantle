#!/usr/bin/env python3
"""Build a trusted source with a declared input inventory and provenance."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

if __package__:
    from . import mantle_compile
else:
    import mantle_compile

default_compiler = mantle_compile.default_compiler
validate_linux_elf = mantle_compile.validate_linux_elf
ubeloer_compile = mantle_compile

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
    return mantle_compile._digest_regular_file(path)


def input_file(root, name):
    if not isinstance(name, str) or not name or Path(name).is_absolute() or '..' in Path(name).parts:
        raise ValueError("Inputs must be relative paths without '..'")
    path = (root / name).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        raise ValueError(f"Input missing or outside project: {name}")
    return path


_COMPILE_OPTIONS = ("--diagnostics-format", "json")
_CACHE_SCHEMA_VERSION = 2


def _driver_digest():
    return mantle_compile._wrapper_digest()


def _builder_digest():
    return digest(Path(__file__))


def _cache_key(entry_name, hashes, compiler_sha256, driver_sha256, builder_sha256):
    payload = {
        "cache_schema_version": _CACHE_SCHEMA_VERSION,
        "schema_version": 1,
        "target": "linux-x86_64",
        "entry": entry_name,
        "inputs": dict(sorted(hashes.items())),
        "compiler_sha256": compiler_sha256,
        "driver_sha256": driver_sha256,
        "builder_sha256": builder_sha256,
        "compile_options": list(_COMPILE_OPTIONS),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _prepare_cache_root(cache_dir):
    if cache_dir is None:
        return None
    cache_path = Path(cache_dir)
    if cache_path.exists() and not cache_path.is_dir():
        raise ValueError(f"Cache directory path is not a directory: {cache_path}")
    try:
        cache_path.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        raise ValueError(f"Invalid cache directory: {e}") from e
    return cache_path.resolve()


@contextmanager
def _cache_key_lock(cache_root, key):
    lock_path = cache_root / f".{key}.lock"
    with lock_path.open("a+b") as lock_file:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def _lstat_ino(path):
    try:
        return os.lstat(path).st_ino
    except OSError:
        return None


def _is_valid_cached_release(cache_root, cache_entry, entry_name, hashes, compiler_sha256):
    try:
        resolved = cache_entry.resolve()
        if cache_entry.is_symlink() or not resolved.is_relative_to(cache_root) or not resolved.is_dir():
            return False
        record = verify(resolved)
        return (
            record["entry"] == entry_name
            and record["inputs"] == hashes
            and record["compiler_sha256"] == compiler_sha256
        )
    except (OSError, ValueError, TypeError):
        return False


def _quarantine_corrupt_entry(
    cache_root, key, expected_bad_ino, entry_name, hashes, compiler_sha256, _locked=False
):
    """Atomically quarantine ONLY the exact inode verified corrupt; never delete a valid replacement."""
    cache_entry = cache_root / key

    def _do_quarantine():
        cur_ino = _lstat_ino(cache_entry)
        if cur_ino is None:
            return
        if expected_bad_ino is not None and cur_ino != expected_bad_ino:
            # Entry was already replaced by another writer; preserve it.
            return
        if _is_valid_cached_release(cache_root, cache_entry, entry_name, hashes, compiler_sha256):
            return
        with tempfile.TemporaryDirectory(prefix=".mantle-corrupt-", dir=cache_root) as qtmp:
            quarantine = Path(qtmp) / "entry"
            try:
                cache_entry.rename(quarantine)
            except OSError:
                return
            # Defense in depth against non-locking external swap: never delete a valid entry.
            if _is_valid_cached_release(cache_root, quarantine, entry_name, hashes, compiler_sha256):
                try:
                    quarantine.rename(cache_entry)
                except OSError:
                    pass

    if _locked:
        _do_quarantine()
    else:
        with _cache_key_lock(cache_root, key):
            _do_quarantine()


def _try_load_cached_release(cache_root, key, entry_name, hashes, compiler_sha256):
    cache_entry = cache_root / key
    ino = _lstat_ino(cache_entry)
    if ino is None:
        return None
    if _is_valid_cached_release(cache_root, cache_entry, entry_name, hashes, compiler_sha256):
        resolved = cache_entry.resolve()
        return resolved / "program", resolved / "build.json", ino
    _quarantine_corrupt_entry(cache_root, key, ino, entry_name, hashes, compiler_sha256)
    return None


def _store_cached_release(cache_root, key, artifact, build_json, entry_name, hashes, compiler_sha256):
    """Atomically publish a cache entry without pre-deleting valid existing entries."""
    cache_entry = cache_root / key
    with _cache_key_lock(cache_root, key):
        with tempfile.TemporaryDirectory(prefix=".mantle-cache-", dir=cache_root) as ctmp:
            stage = Path(ctmp) / "entry"
            stage.mkdir()
            cached_prog = stage / "program"
            shutil.copy2(artifact, cached_prog)
            cached_prog.chmod(0o755)
            shutil.copy2(build_json, stage / "build.json")
            try:
                stage.rename(cache_entry)
                return
            except OSError:
                pass
            # Collision: preserve existing entry if it is already valid.
            cur_ino = _lstat_ino(cache_entry)
            if _is_valid_cached_release(cache_root, cache_entry, entry_name, hashes, compiler_sha256):
                return
            # Existing entry is known-corrupt: quarantine exact inode and retry once.
            _quarantine_corrupt_entry(
                cache_root, key, cur_ino, entry_name, hashes, compiler_sha256, _locked=True
            )
            try:
                stage.rename(cache_entry)
            except OSError:
                # Another concurrent writer published first; keep theirs.
                pass


def _check_compile_guards(entry, compiler):
    """Enforce mantle_compile.py preflight guards on both cache hits and misses."""
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "AMD64"):
        raise ValueError("The bundled native compiler requires Linux x86-64")
    if entry.stat().st_size > mantle_compile.MAX_SOURCE_BYTES:
        raise ValueError(
            f"Source exceeds the native limit of {mantle_compile.MAX_SOURCE_BYTES} bytes"
        )
    if not compiler.is_file() or not os.access(compiler, os.X_OK):
        raise ValueError("Compiler is missing or not executable")


def _stage_declared_sources(stage, names, paths, entry_name, hashes):
    """Stage only declared sources under the bootstrap's .ub module names."""
    stage.mkdir()
    mapping = {}
    destinations = set()
    for name, path in zip(names, paths):
        relative = Path(name)
        if name != entry_name and relative.suffix not in (".ub", ".sigil"):
            continue
        target = relative.with_suffix(".ub") if relative.suffix == ".sigil" else relative
        if target in destinations:
            raise ValueError(f"Source names collide after Mantle module lowering: {target}")
        destinations.add(target)
        data = mantle_compile._read_regular_bytes(path, mantle_compile.MAX_SOURCE_BYTES)
        if hashlib.sha256(data).hexdigest() != hashes[name]:
            raise ValueError("Inputs changed during compilation")
        destination = stage / target
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
        try:
            lowered = mantle_compile._lower_intrinsic_aliases(destination, allow_external=True)
        except mantle_compile.BuildError as exc:
            raise ValueError(f"Invalid source {name}: {exc}") from exc
        if lowered is not None:
            destination.write_bytes(lowered)
        mapping[destination] = path
        if name == entry_name:
            entry = destination
    return entry, mapping


def build(manifest, output, cache_dir=None):
    manifest = manifest.resolve()
    root = manifest.parent
    config = tomllib.loads(mantle_compile._read_regular_text(manifest))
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
    cache_root = _prepare_cache_root(cache_dir)
    if default_compiler is mantle_compile.default_compiler:
        compiler, compiler_hash = mantle_compile._default_compiler_with_digest()
    else:
        compiler = default_compiler()
        compiler_hash = None
    _check_compile_guards(entry, compiler)
    if compiler_hash is None:
        compiler_hash = digest(compiler)
    hashes = {name: digest(path) for name, path in sorted(zip(names, paths))}
    key = (
        _cache_key(config["entry"], hashes, compiler_hash, _driver_digest(), _builder_digest())
        if cache_root is not None
        else None
    )
    with tempfile.TemporaryDirectory(prefix=".mantle-release-", dir=output.parent) as tmp:
        stage = Path(tmp) / "release"
        stage.mkdir()
        artifact = stage / "program"
        build_json = stage / "build.json"
        cached = (
            _try_load_cached_release(cache_root, key, config["entry"], hashes, compiler_hash)
            if cache_root is not None
            else None
        )
        if cached is not None:
            cached_prog, cached_json, cached_ino = cached
            try:
                shutil.copy2(cached_prog, artifact)
                artifact.chmod(0o755)
                shutil.copy2(cached_json, build_json)
                staged_record = verify(stage)
                if (
                    staged_record["entry"] != config["entry"]
                    or staged_record["inputs"] != hashes
                    or staged_record["compiler_sha256"] != compiler_hash
                ):
                    raise ValueError("Staged cached provenance mismatch")
            except (OSError, ValueError, TypeError) as exc:
                _quarantine_corrupt_entry(
                    cache_root, key, cached_ino, config["entry"], hashes, compiler_hash
                )
                raise ValueError(f"Cached release failed post-copy verification: {exc}") from exc
            if hashes != {name: digest(path) for name, path in sorted(zip(names, paths))}:
                raise ValueError("Inputs changed during compilation")
            stage.rename(output)
            return output
        staged_entry, sources = _stage_declared_sources(
            Path(tmp) / "sources", names, paths, names[paths.index(entry)], hashes
        )
        command = [sys.executable, str(Path(__file__).with_name("mantle_compile.py")),
                   str(staged_entry), "-o", str(artifact), "--compiler", str(compiler),
                   *_COMPILE_OPTIONS]
        result = subprocess.run(command, capture_output=True, text=True)
        if result.returncode:
            diagnostic = result.stdout or result.stderr
            for staged, original in sources.items():
                diagnostic = diagnostic.replace(str(staged), str(original))
            raise ValueError(f"Compilation failed: {diagnostic}")
        if hashes != {name: digest(path) for name, path in sorted(zip(names, paths))}:
            raise ValueError("Inputs changed during compilation")
        record = {"schema_version": 1, "target": "linux-x86_64",
                  "entry": config["entry"], "inputs": hashes,
                  "compiler_sha256": compiler_hash, "artifact_sha256": digest(artifact)}
        build_json.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
        if cache_root is not None:
            _store_cached_release(
                cache_root, key, artifact, build_json, config["entry"], hashes, compiler_hash
            )
        stage.rename(output)
    return output


def _is_sha256(value):
    return isinstance(value, str) and bool(_SHA256_RE.fullmatch(value))


def _is_safe_relpath(name):
    return isinstance(name, str) and bool(name) and not Path(name).is_absolute() and ".." not in Path(name).parts


def _unique_provenance_keys(pairs):
    record = {}
    for key, value in pairs:
        if key in record:
            raise ValueError(f"Duplicate provenance key: {key}")
        record[key] = value
    return record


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
        record = json.loads(mantle_compile._read_regular_text(build_json),
                            object_pairs_hook=_unique_provenance_keys)
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as e:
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
    parser.add_argument("--cache-dir", type=Path, default=None,
                        help="Optional content-addressed build cache directory (build mode only)")
    args = parser.parse_args()
    try:
        if args.verify is not None:
            if args.manifest is not None or args.output is not None or args.cache_dir is not None:
                raise ValueError("--verify cannot be combined with manifest, -o/--output, or --cache-dir")
            verify(args.verify, project_root=args.project_root, check_compiler=args.check_compiler)
            print(f"verified {args.verify.resolve()}")
        else:
            if args.project_root is not None or args.check_compiler:
                raise ValueError("--project-root and --check-compiler require --verify")
            if args.manifest is None or args.output is None:
                raise ValueError("Build mode requires both manifest and -o/--output")
            print(build(args.manifest, args.output, cache_dir=args.cache_dir))
    except (OSError, ValueError, TypeError) as error:
        print(f"build error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
