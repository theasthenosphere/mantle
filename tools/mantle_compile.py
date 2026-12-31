#!/usr/bin/env python3
"""Compile a trusted Mantle source file with source-size and output guards."""
import argparse
from contextlib import contextmanager
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
COMPILER_ROOT = ROOT / "mantle_primitives/self_compiler"
MAX_SOURCE_BYTES = 16777212
# Preserve the existing on-disk cache format identifier for compatibility.
_CACHE_SCHEMA_VERSION = "ubeloer-compile-cache-v1"

# The pinned bootstrap still emits the legacy intrinsic names. These names are
# reserved aliases in the compiler driver, and are lowered before invoking it.
_INTRINSIC_ALIASES = {
    f"__mantle_volatile_{operation}{width}": f"__ubeloer_volatile_{operation}{width}"
    for operation in ("read", "write")
    for width in (8, 16, 32, 64)
}
_INTRINSIC_ALIASES.update({
    f"__mantle_syscall{arity}": f"__ubeloer_syscall{arity}"
    for arity in (0, 1, 2, 3, 6)
})
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_MAX_METADATA_BYTES = 1024 * 1024
_HASH_CHUNK_BYTES = 65536
_CACHE_META_KEYS = frozenset({
    "cache_schema_version",
    "wrapper_sha256",
    "compiler_sha256",
    "source_sha256",
    "platform_system",
    "platform_machine",
    "artifact_sha256",
})


@contextmanager
def _open_regular_file(path, max_bytes=None):
    """Open path non-blockingly, verify regular-file fstat on the opened fd, and yield a binary file object."""
    path_str = os.fspath(path)
    if not isinstance(path_str, str) or not path_str or "\x00" in path_str:
        raise ValueError("Invalid file path")
    o_nonblock = getattr(os, "O_NONBLOCK", None)
    if o_nonblock is None:
        raise OSError(
            getattr(errno, "ENOTSUP", errno.ENOSYS),
            "Platform lacks os.O_NONBLOCK required for non-blocking regular-file open",
        )
    flags = os.O_RDONLY | o_nonblock | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path_str, flags)
    except OSError as exc:
        if exc.errno == errno.ENXIO:
            raise ValueError(f"Path is not a regular file: {path}") from exc
        raise
    fh = None
    try:
        st = os.fstat(fd)
        if stat.S_ISDIR(st.st_mode):
            raise IsADirectoryError(f"Path is a directory: {path}")
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Path is not a regular file: {path}")
        if max_bytes is not None and st.st_size > max_bytes:
            raise ValueError(f"File exceeds maximum size of {max_bytes} bytes: {path}")
        fh = os.fdopen(fd, "rb")
        fd = -1
    except BaseException:
        if fd >= 0:
            os.close(fd)
        if fh is not None:
            fh.close()
        raise
    with fh:
        yield fh


def _read_regular_bytes(path, max_bytes=None):
    with _open_regular_file(path, max_bytes=max_bytes) as fh:
        if max_bytes is None:
            return fh.read()
        data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError(f"File exceeds maximum size of {max_bytes} bytes: {path}")
        return data


def _read_regular_text(path, max_bytes=_MAX_METADATA_BYTES):
    return _read_regular_bytes(path, max_bytes=max_bytes).decode("utf-8")


def _digest_regular_file(path, max_bytes=None):
    """Stream-hash a validated regular-file descriptor without whole-file allocation."""
    h = hashlib.sha256()
    total = 0
    with _open_regular_file(path, max_bytes=max_bytes) as fh:
        while True:
            chunk = fh.read(_HASH_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if max_bytes is not None and total > max_bytes:
                raise ValueError(f"File exceeds maximum size of {max_bytes} bytes: {path}")
            h.update(chunk)
    return h.hexdigest()


def _default_compiler_with_digest():
    relative = _read_regular_text(COMPILER_ROOT / "tools/CURRENT_SEED").strip()
    path = (COMPILER_ROOT / relative).resolve()
    if not path.is_relative_to(COMPILER_ROOT.resolve()):
        raise ValueError("Invalid compiler path in CURRENT_SEED")
    sums = path.parent / "SHA256SUMS"
    entries = dict(
        line.split(maxsplit=1)[::-1]
        for line in _read_regular_text(sums).splitlines()
        if line.strip()
    )
    expected = entries.get(path.name)
    actual = _digest_regular_file(path) if expected else None
    if not expected or actual != expected:
        raise ValueError("Compiler checksum does not match SHA256SUMS")
    return path, actual


def default_compiler():
    return _default_compiler_with_digest()[0]


_DEFAULT_COMPILER_FN = default_compiler


def validate_linux_elf(path):
    """Check the executable header and load segments before publishing output."""
    with _open_regular_file(path) as f:
        size = os.fstat(f.fileno()).st_size
        header = f.read(64)
        if len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01":
            raise ValueError("Compiler output is not a little-endian ELF64 executable")
        fields = struct.unpack("<16sHHIQQQIHHHHHH", header)
        _, kind, machine, version, entry, phoff, _, _, ehsize, phsize, phnum, _, _, _ = fields
        if kind not in (2, 3) or machine != 62 or version != 1 or ehsize != 64:
            raise ValueError("Compiler output is not an x86-64 ELF executable")
        if phsize != 56 or not 0 < phnum <= 4096 or phoff < 64 or phoff + phsize * phnum > size:
            raise ValueError("Compiler output has an invalid ELF program header table")
        f.seek(phoff)
        executable_entry = False
        for _ in range(phnum):
            ptype, flags, offset, address, _, filesz, memsz, _ = struct.unpack("<IIQQQQQQ", f.read(56))
            if ptype != 1:
                continue
            if filesz > memsz or offset + filesz > size:
                raise ValueError("Compiler output has an invalid ELF load segment")
            if flags & 1 and address <= entry < address + filesz:
                executable_entry = True
        if not executable_entry:
            raise ValueError("Compiler output has no file-backed executable entry point")


_SPAN_COLON_RE = re.compile(r"[^:\s]+:(\d+):(\d+):")
_SPAN_LINE_RE = re.compile(r"\bline\s+(\d+)(?:\s*[:,]\s*(?:col(?:umn)?\s*)?(\d+))?", re.IGNORECASE)


def _extract_span(stderr):
    """Extract a 1-based source line (and optional column) from compiler stderr."""
    lines = stderr.splitlines()
    prioritized = [line for line in lines if "error" in line.lower()] + lines
    for line in prioritized:
        m = _SPAN_COLON_RE.search(line)
        if m:
            ln, col = int(m.group(1)), int(m.group(2))
            if ln >= 1 and col >= 1:
                return {"line": ln, "column": col}
        m = _SPAN_LINE_RE.search(line)
        if m:
            ln = int(m.group(1))
            if ln >= 1:
                span = {"line": ln}
                if m.group(2):
                    col = int(m.group(2))
                    if col >= 1:
                        span["column"] = col
                return span
    return None


def _human_compiler_output(text):
    """Present legacy seed diagnostics under the compiler's current name."""
    return re.sub(r"(?m)^ubeloer:(?= (?:error|warning|note)\b)", "anvil:", text)


def _classify_compiler_failure(stderr, returncode, phase):
    match = re.search(r"\bE\d{4}\b", stderr)
    code = match.group(0) if match else "U2001"
    if not match and "aggregate equality is unsupported" in stderr:
        code = "U2101"
    message = next((line.strip() for line in stderr.splitlines()
                    if "error" in line.lower()), f"Compiler exited with status {returncode}")
    return BuildError(code, phase, message, returncode if returncode > 0 else 1,
                      span=_extract_span(stderr))


class BuildError(Exception):
    def __init__(self, code, phase, message, exit_code=1, span=None):
        super().__init__(message)
        self.code = code
        self.phase = phase
        self.exit_code = exit_code
        self.span = span


def _digest(path):
    return _digest_regular_file(path)


def _wrapper_digest():
    # Alias lowering uses the Stage 0 lexer. Include its implementation in
    # cache identity so a lexer change cannot reuse an older lowering.
    h = hashlib.sha256()
    lexer = COMPILER_ROOT / "lexer"
    for path in (Path(__file__), ROOT / "mantle_primitives/__init__.py",
                 ROOT / "mantle_primitives/_legacy_alias.py",
                 COMPILER_ROOT / "__init__.py", lexer / "__init__.py",
                 lexer / "lexer.py", lexer / "token.py", lexer / "error.py"):
        h.update(bytes.fromhex(_digest(path)))
    return h.hexdigest()


def _lower_intrinsic_aliases(source, *, allow_external=False):
    """Return lowered UTF-8 bytes, or None if no identifier was replaced."""
    data = _read_regular_bytes(source, MAX_SOURCE_BYTES)
    if not any(name.encode() in data for name in _INTRINSIC_ALIASES):
        return None
    # Import from the checkout even when the driver is invoked elsewhere.
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from mantle_primitives.self_compiler.lexer import Lexer, LexError
    try:
        text = data.decode("utf-8")
        lexer = Lexer(text)
        # Stream tokens to avoid materializing a whole token list for large files.
        lexer._skip_manifest_header()
        parts = []
        end = 0
        previous = before_previous = None
        needs_call = external_module = False
        while True:
            token = lexer.next_token()
            tag = token.kind.tag
            if needs_call and tag != "LParen":
                raise ValueError("Mantle intrinsic aliases may only be used as direct calls")
            needs_call = False
            if tag == "Eof":
                break
            if before_previous == "Mod" and previous == "Ident" and tag == "Semicolon":
                external_module = True
            if tag == "Ident" and token.kind.value in _INTRINSIC_ALIASES:
                if previous in ("Fn", "Dot", "Colon", "DoubleColon"):
                    raise ValueError("Mantle intrinsic aliases may only be used as direct calls")
                needs_call = True
                start, stop = token.span.start_offset, token.span.end_offset
                if text[start:stop] != token.kind.value:
                    raise ValueError("Invalid intrinsic token span")
                parts.extend((text[end:start], _INTRINSIC_ALIASES[token.kind.value]))
                end = stop
            before_previous, previous = previous, tag
        if not parts:
            return None
        # External modules are resolved relative to the entry file. Staging
        # only that file would change their resolution and miss their aliases.
        if external_module and not allow_external:
            raise ValueError("Mantle intrinsic aliases require a single-file source; external modules are not yet staged")
        parts.append(text[end:])
        lowered = "".join(parts).encode("utf-8")
        if len(lowered) > MAX_SOURCE_BYTES:
            raise ValueError("Lowered source exceeds the native size limit")
        return lowered
    except (UnicodeError, LexError, ValueError) as exc:
        raise BuildError("U1003", "input", f"Intrinsic alias lowering failed: {exc}") from exc


def _require_standalone_cache_input(source):
    """Reject module loads the direct source-only cache cannot fingerprint."""
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from mantle_primitives.self_compiler.lexer import Lexer, LexError
    data = _read_regular_bytes(source, MAX_SOURCE_BYTES)
    try:
        lexer = Lexer(data.decode("utf-8"))
        lexer._skip_manifest_header()
        before_previous = previous = None
        while True:
            tag = lexer.next_token().kind.tag
            if tag == "Eof":
                return
            if before_previous == "Mod" and previous == "Ident" and tag == "Semicolon":
                raise ValueError("Direct compile caching does not support external modules")
            before_previous, previous = previous, tag
    except (UnicodeError, LexError, ValueError) as exc:
        raise BuildError("U1003", "input", f"Cannot cache source: {exc}") from exc


@contextmanager
def _compiler_source(source, temp_parent=None):
    """Keep the original source untouched while the bootstrap reads aliases."""
    lowered = _lower_intrinsic_aliases(source)
    if lowered is None:
        yield source
        return
    with tempfile.TemporaryDirectory(prefix=".mantle-source-", dir=temp_parent) as tmp:
        staged = Path(tmp) / source.name
        staged.write_bytes(lowered)
        yield staged


def _restore_source_diagnostics(result, staged, source):
    if staged != source:
        result.stdout = result.stdout.replace(str(staged), str(source))
        result.stderr = result.stderr.replace(str(staged), str(source))


def _cache_identity(source_sha256, compiler_sha256, wrapper_sha256):
    return {
        "cache_schema_version": _CACHE_SCHEMA_VERSION,
        "wrapper_sha256": wrapper_sha256,
        "compiler_sha256": compiler_sha256,
        "source_sha256": source_sha256,
        "platform_system": platform.system(),
        "platform_machine": platform.machine(),
    }


def _cache_entry_name(identity):
    raw = json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"compile-{hashlib.sha256(raw).hexdigest()}"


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
def _cache_key_lock(cache_root, entry_name):
    lock_path = cache_root / f".{entry_name}.lock"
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


def _verify_cached_entry(cache_root, cache_entry, expected_identity):
    if cache_entry.is_symlink():
        raise ValueError("Cached entry cannot be a symlink")
    resolved = cache_entry.resolve()
    if not resolved.is_relative_to(cache_root) or not resolved.is_dir():
        raise ValueError("Cached entry is not a directory inside cache root")
    meta_path = resolved / "meta.json"
    prog_path = resolved / "program"
    for p in (meta_path, prog_path):
        if p.is_symlink() or not p.is_file():
            raise ValueError(f"Cached file missing or invalid: {p.name}")
    try:
        meta = json.loads(_read_regular_text(meta_path))
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError) as exc:
        raise ValueError(f"Invalid cached metadata JSON: {exc}") from exc
    if not isinstance(meta, dict) or set(meta.keys()) != _CACHE_META_KEYS:
        raise ValueError("Invalid cached metadata schema")
    for k, v in expected_identity.items():
        if meta.get(k) != v:
            raise ValueError(f"Cached metadata mismatch for {k}")
    artifact_sha256 = meta["artifact_sha256"]
    if not isinstance(artifact_sha256, str) or not _SHA256_RE.match(artifact_sha256):
        raise ValueError("Invalid cached artifact_sha256")
    if _digest(prog_path) != artifact_sha256:
        raise ValueError("Cached artifact checksum mismatch")
    validate_linux_elf(prog_path)
    return prog_path, artifact_sha256


def _is_valid_cached_entry(cache_root, cache_entry, expected_identity):
    try:
        _verify_cached_entry(cache_root, cache_entry, expected_identity)
        return True
    except (OSError, ValueError, TypeError):
        return False


def _quarantine_corrupt_entry(cache_root, entry_name, expected_bad_ino, expected_identity, _locked=False):
    """Atomically quarantine ONLY the exact inode verified corrupt; never delete a valid replacement."""
    cache_entry = cache_root / entry_name

    def _do_quarantine():
        cur_ino = _lstat_ino(cache_entry)
        if cur_ino is None:
            return
        if expected_bad_ino is not None and cur_ino != expected_bad_ino:
            return
        if _is_valid_cached_entry(cache_root, cache_entry, expected_identity):
            return
        with tempfile.TemporaryDirectory(prefix=".mantle-compile-corrupt-", dir=cache_root) as qtmp:
            quarantine = Path(qtmp) / "entry"
            try:
                cache_entry.rename(quarantine)
            except OSError:
                return
            if _is_valid_cached_entry(cache_root, quarantine, expected_identity):
                try:
                    quarantine.rename(cache_entry)
                except OSError:
                    pass

    if _locked:
        _do_quarantine()
    else:
        with _cache_key_lock(cache_root, entry_name):
            _do_quarantine()


def _try_load_cached_compile(cache_root, entry_name, expected_identity):
    cache_entry = cache_root / entry_name
    ino = _lstat_ino(cache_entry)
    if ino is None:
        return None
    try:
        prog_path, artifact_sha256 = _verify_cached_entry(cache_root, cache_entry, expected_identity)
        return prog_path, artifact_sha256, ino
    except (OSError, ValueError, TypeError):
        _quarantine_corrupt_entry(cache_root, entry_name, ino, expected_identity)
        return None


def _store_cached_compile(cache_root, entry_name, binary, artifact_sha256, expected_identity):
    """Atomically publish a compile cache entry without pre-deleting valid existing entries."""
    cache_entry = cache_root / entry_name
    meta = dict(expected_identity)
    meta["artifact_sha256"] = artifact_sha256
    with _cache_key_lock(cache_root, entry_name):
        with tempfile.TemporaryDirectory(prefix=".mantle-compile-cache-", dir=cache_root) as ctmp:
            stage = Path(ctmp) / "entry"
            stage.mkdir()
            cached_prog = stage / "program"
            shutil.copy2(binary, cached_prog)
            cached_prog.chmod(0o755)
            (stage / "meta.json").write_text(
                json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            try:
                stage.rename(cache_entry)
                return
            except OSError:
                pass
            cur_ino = _lstat_ino(cache_entry)
            if _is_valid_cached_entry(cache_root, cache_entry, expected_identity):
                return
            _quarantine_corrupt_entry(
                cache_root, entry_name, cur_ino, expected_identity, _locked=True
            )
            try:
                stage.rename(cache_entry)
            except OSError:
                pass


def build(a, compiler_output, cache_info=None):
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "AMD64"):
        raise BuildError("U1001", "platform", "The bundled native compiler requires Linux x86-64")
    src = a.source.resolve()
    check_only = bool(getattr(a, "check", False))
    timings = bool(getattr(a, "timings", False))
    cache_dir = getattr(a, "cache_dir", None)
    if not src.is_file():
        raise BuildError("U1002", "input", "Source file does not exist")
    if not check_only:
        if a.output is None:
            raise BuildError("U1004", "output", "Output path (-o/--output) is required unless --check is set")
        out = a.output.absolute()
        if src == out.resolve():
            raise BuildError("U1004", "output", "Output must differ from the source")
    else:
        out = None
    if src.stat().st_size > MAX_SOURCE_BYTES:
        raise BuildError("U1003", "input", f"Source exceeds the native limit of {MAX_SOURCE_BYTES} bytes")
    if not check_only:
        if out.exists() and not a.force:
            raise BuildError("U1004", "output", "Output exists. Use --force to replace it")
        if not out.parent.is_dir():
            raise BuildError("U1004", "output", "Output directory does not exist")
    if a.timeout <= 0:
        raise BuildError("U1006", "configuration", "Timeout must be positive")
    compiler_sha256 = None
    try:
        if a.compiler:
            compiler = a.compiler.resolve()
        elif default_compiler is _DEFAULT_COMPILER_FN:
            compiler, compiler_sha256 = _default_compiler_with_digest()
        else:
            compiler = default_compiler()
        if not compiler.is_file() or not os.access(compiler, os.X_OK):
            raise ValueError("Compiler is missing or not executable")
    except (OSError, ValueError) as e:
        raise BuildError("U1005", "compiler-configuration", str(e)) from e
    try:
        cache_root = _prepare_cache_root(cache_dir)
    except ValueError as e:
        raise BuildError("U1006", "configuration", str(e)) from e
    if check_only:
        if cache_root is not None and cache_info is not None:
            cache_info["status"] = "bypass"
        cmd = [str(compiler), "--check"]
        if timings:
            cmd.append("--timings")
        with _compiler_source(src) as compiler_src:
            cmd.append(str(compiler_src))
            try:
                result = subprocess.run(cmd, timeout=a.timeout, capture_output=True, text=True, errors="replace")
            except subprocess.TimeoutExpired as e:
                for key, value in (("stdout", e.stdout), ("stderr", e.stderr)):
                    compiler_output[key] = value.decode(errors="replace") if isinstance(value, bytes) else (value or "")
                raise BuildError("U2002", "check", "Compiler timed out") from e
            _restore_source_diagnostics(result, compiler_src, src)
        compiler_output.update(stdout=result.stdout, stderr=result.stderr, exit_code=result.returncode)
        if result.returncode:
            raise _classify_compiler_failure(result.stderr, result.returncode, "check")
        return "check-ok"
    use_cache = cache_root is not None and not timings
    if cache_root is not None and timings and cache_info is not None:
        cache_info["status"] = "bypass"
    expected_identity = None
    entry_name = None
    if use_cache:
        _require_standalone_cache_input(src)
        if compiler_sha256 is None:
            compiler_sha256 = _digest(compiler)
        expected_identity = _cache_identity(_digest(src), compiler_sha256, _wrapper_digest())
        entry_name = _cache_entry_name(expected_identity)
    with tempfile.TemporaryDirectory(prefix=".mantle-build-", dir=out.parent) as tmp:
        binary = Path(tmp) / "program"
        if use_cache:
            loaded = _try_load_cached_compile(cache_root, entry_name, expected_identity)
            if loaded is not None:
                cached_prog, expected_artifact_sha256, cached_ino = loaded
                try:
                    shutil.copy2(cached_prog, binary)
                    if _digest(binary) != expected_artifact_sha256:
                        raise ValueError("Staged cached artifact checksum mismatch")
                    validate_linux_elf(binary)
                except (OSError, ValueError):
                    if binary.exists():
                        binary.unlink()
                    _quarantine_corrupt_entry(cache_root, entry_name, cached_ino, expected_identity)
                else:
                    binary.chmod(0o755)
                    if a.force:
                        os.replace(binary, out)
                    else:
                        os.link(binary, out)
                    compiler_output.update(stdout="", stderr="", exit_code=0)
                    if cache_info is not None:
                        cache_info["status"] = "hit"
                    return out
        cmd = [str(compiler)]
        if timings:
            cmd.append("--timings")
        with _compiler_source(src, out.parent) as compiler_src:
            cmd.extend([str(compiler_src), str(binary)])
            try:
                result = subprocess.run(cmd, timeout=a.timeout,
                                        capture_output=True, text=True, errors="replace")
            except subprocess.TimeoutExpired as e:
                for key, value in (("stdout", e.stdout), ("stderr", e.stderr)):
                    compiler_output[key] = value.decode(errors="replace") if isinstance(value, bytes) else (value or "")
                raise BuildError("U2002", "compile", "Compiler timed out") from e
            _restore_source_diagnostics(result, compiler_src, src)
        compiler_output.update(stdout=result.stdout, stderr=result.stderr, exit_code=result.returncode)
        if result.returncode:
            raise _classify_compiler_failure(result.stderr, result.returncode, "compile")
        if not binary.is_file():
            raise BuildError("U2003", "artifact", "Compiler produced no output")
        try:
            validate_linux_elf(binary)
        except ValueError as e:
            raise BuildError("U2003", "artifact", str(e)) from e
        binary.chmod(0o755)
        if use_cache:
            artifact_sha256 = _digest(binary)
            _store_cached_compile(cache_root, entry_name, binary, artifact_sha256, expected_identity)
            if cache_info is not None:
                cache_info["status"] = "miss"
        if a.force:
            os.replace(binary, out)
        else:
            os.link(binary, out)
    return out


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path)
    p.add_argument("-o", "--output", type=Path, default=None)
    p.add_argument("--check", action="store_true", help="Run front-end + MIR/ownership check only (skip codegen/ELF)")
    p.add_argument("--timings", action="store_true", help="Print per-phase monotonic compiler timings to stderr")
    p.add_argument("--compiler", type=Path, help="Use a separately trusted compiler")
    p.add_argument("--cache-dir", type=Path, default=None,
                   help="Opt-in content-addressed directory for caching compiled ELF64 outputs")
    p.add_argument("--force", action="store_true", help="Replace an existing output")
    p.add_argument("--timeout", type=int, default=180, help="Compiler timeout in seconds")
    p.add_argument("--diagnostics-format", choices=("human", "json"), default="human",
                   help="Format for build results and diagnostics (default: human)")
    a = p.parse_args()
    compiler_output = {"stdout": "", "stderr": "", "exit_code": None}
    cache_info = {}
    report = {"schema_version": 1, "status": "error", "output": None,
              "diagnostics": [], "compiler_output": compiler_output}
    try:
        out = build(a, compiler_output, cache_info=cache_info)
        report.update(status="ok", output=str(out))
        exit_code = 0
    except BuildError as e:
        diagnostic = {"code": e.code, "severity": "error",
                      "phase": e.phase, "message": str(e)}
        if e.span is not None:
            diagnostic["span"] = e.span
        report["diagnostics"].append(diagnostic)
        exit_code = e.exit_code
    except OSError as e:
        report["diagnostics"].append({"code": "U3001", "severity": "error",
                                      "phase": "io", "message": str(e)})
        exit_code = 1
    if a.cache_dir is not None and "status" in cache_info:
        report["cache"] = cache_info["status"]
    if a.diagnostics_format == "json":
        print(json.dumps(report, ensure_ascii=True))
    else:
        print(_human_compiler_output(compiler_output["stdout"]), end="", file=sys.stdout)
        print(_human_compiler_output(compiler_output["stderr"]), end="", file=sys.stderr)
        if exit_code:
            for diagnostic in report["diagnostics"]:
                print(f"mantle-compile: {_human_compiler_output(diagnostic['message'])}", file=sys.stderr)
        else:
            print(report["output"])
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
