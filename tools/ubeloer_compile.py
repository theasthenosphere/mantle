#!/usr/bin/env python3
"""Compile a trusted UBELoER source file with source-size and output guards."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
COMPILER_ROOT = ROOT / "ubeloer_primitives/self_compiler"
MAX_SOURCE_BYTES = 16777212


def default_compiler():
    relative = (COMPILER_ROOT / "tools/CURRENT_SEED").read_text().strip()
    path = (COMPILER_ROOT / relative).resolve()
    if not path.is_relative_to(COMPILER_ROOT.resolve()):
        raise ValueError("Invalid compiler path in CURRENT_SEED")
    sums = path.parent / "SHA256SUMS"
    entries = dict(line.split(maxsplit=1)[::-1] for line in sums.read_text().splitlines() if line.strip())
    expected = entries.get(path.name)
    if not expected or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
        raise ValueError("Compiler checksum does not match SHA256SUMS")
    return path


def validate_linux_elf(path):
    """Check the executable header and load segments before publishing output."""
    size = path.stat().st_size
    with path.open("rb") as f:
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


def build(a, compiler_output):
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "AMD64"):
        raise BuildError("U1001", "platform", "The bundled native compiler requires Linux x86-64")
    src = a.source.resolve()
    check_only = bool(getattr(a, "check", False))
    timings = bool(getattr(a, "timings", False))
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
    try:
        compiler = a.compiler.resolve() if a.compiler else default_compiler()
        if not compiler.is_file() or not os.access(compiler, os.X_OK):
            raise ValueError("Compiler is missing or not executable")
    except (OSError, ValueError) as e:
        raise BuildError("U1005", "compiler-configuration", str(e)) from e
    if check_only:
        cmd = [str(compiler), "--check"]
        if timings:
            cmd.append("--timings")
        cmd.append(str(src))
        try:
            result = subprocess.run(cmd, timeout=a.timeout, capture_output=True, text=True, errors="replace")
        except subprocess.TimeoutExpired as e:
            for key, value in (("stdout", e.stdout), ("stderr", e.stderr)):
                compiler_output[key] = value.decode(errors="replace") if isinstance(value, bytes) else (value or "")
            raise BuildError("U2002", "check", "Compiler timed out") from e
        compiler_output.update(stdout=result.stdout, stderr=result.stderr, exit_code=result.returncode)
        if result.returncode:
            raise _classify_compiler_failure(result.stderr, result.returncode, "check")
        return "check-ok"
    with tempfile.TemporaryDirectory(prefix=".ubeloer-build-", dir=out.parent) as tmp:
        binary = Path(tmp) / "program"
        cmd = [str(compiler)]
        if timings:
            cmd.append("--timings")
        cmd.extend([str(src), str(binary)])
        try:
            result = subprocess.run(cmd, timeout=a.timeout,
                                    capture_output=True, text=True, errors="replace")
        except subprocess.TimeoutExpired as e:
            for key, value in (("stdout", e.stdout), ("stderr", e.stderr)):
                compiler_output[key] = value.decode(errors="replace") if isinstance(value, bytes) else (value or "")
            raise BuildError("U2002", "compile", "Compiler timed out") from e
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
    p.add_argument("--force", action="store_true", help="Replace an existing output")
    p.add_argument("--timeout", type=int, default=180, help="Compiler timeout in seconds")
    p.add_argument("--diagnostics-format", choices=("human", "json"), default="human",
                   help="Format for build results and diagnostics (default: human)")
    a = p.parse_args()
    compiler_output = {"stdout": "", "stderr": "", "exit_code": None}
    report = {"schema_version": 1, "status": "error", "output": None,
              "diagnostics": [], "compiler_output": compiler_output}
    try:
        out = build(a, compiler_output)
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
    if a.diagnostics_format == "json":
        print(json.dumps(report, ensure_ascii=True))
    else:
        print(compiler_output["stdout"], end="", file=sys.stdout)
        print(compiler_output["stderr"], end="", file=sys.stderr)
        if exit_code:
            for diagnostic in report["diagnostics"]:
                print(f"ubeloer-compile: {diagnostic['message']}", file=sys.stderr)
        else:
            print(report["output"])
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
