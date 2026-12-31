#!/usr/bin/env python3
"""Anvil front-end check mode + definition-level dependency-aware incremental cache.

Two-stage architecture:
1. Fast front-end checking with authoritative validation: invokes Anvil with
   `--check` (lex -> parse -> typecheck -> ownership/borrow/move check -> MIR
   lowering), then full-compiles to temp so codegen/ELF unresolved-symbol errors
   are caught too. Falls back to full compile-to-temp when given an older seed
   without `--check`.
2. Definition-level incremental cache: extracts every top-level definition (`fn`,
   `struct`, `enum`, `const`, `type`, `trait`, `impl` methods) in both Sigil and
   Rust-surface files, hashes signature (`sig_hash`) and body (`body_hash`) separately
   after lexically stripping comments only outside string/char/raw literals, and
   builds a definition dependency graph:
   - Unchanged files + definitions -> cache hit (0 work)
   - Body-only edit -> invalidates that definition's file; callers reuse cached checks
   - Signature edit -> invalidates that definition AND all transitive callers
   - Any changed file bytes -> rechecked even if normalized definition hashes match
   - Compiler seed SHA-256 change or old cache schema -> invalidates entire cache (fail-safe)
   - Failed check -> never cached (fail-closed)
"""

from __future__ import annotations

import argparse
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from typing import Dict, Iterable, List, Optional, Set, Tuple

ROOT = Path(__file__).resolve().parents[1]
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from mantle_compile import default_compiler

CACHE_SCHEMA_VERSION = 3
DEFAULT_CACHE_DIR = ROOT / ".anvil_cache"

_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
_SIGIL_OPEN_RE = re.compile(
    r"^\s*(?:pub\s+)?\{(fn|struct|enum|const|type|trait|impl):\s*([^\}]+?)\s*\}"
)
_RUST_ITEM_RE = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?"
    r"(fn|struct|enum|const|type|trait|impl)\b\s*([A-Za-z_][A-Za-z0-9_<>:,\s]*)"
)


@dataclass
class DefRecord:
    def_id: str          # "<relpath>::<kind>::<name>"
    name: str            # symbol name (or "Type::method")
    kind: str            # fn, struct, enum, const, type, trait, impl
    file: str            # relative or normalized path string
    sig_hash: str
    body_hash: str
    raw_idents: Set[str] = field(default_factory=set)
    deps: List[str] = field(default_factory=list)  # resolved def_ids


def _sha256_str(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _scan_string_literal(text: str, start: int) -> int:
    """Return index just past a double-quoted string starting at text[start] == '"'."""
    i = start + 1
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == '"':
            return i + 1
        i += 1
    return n  # Unterminated: preserve the remainder as literal text.


def _char_literal_end(text: str, start: int) -> Optional[int]:
    """Return index just past a char literal at text[start] == "'", or None for a lifetime."""
    n = len(text)
    i = start + 1
    if i >= n:
        return None
    ch = text[i]
    if ch.isalpha() or ch == "_":
        j = i
        while j < n and (text[j].isalnum() or text[j] == "_"):
            j += 1
        if j < n and text[j] == "'" and j - i == 1:
            return j + 1
        return None  # Lifetime such as 'a, not a char literal.
    if ch == "\\":
        i += 2
        if i < n and text[i - 1] in ("x", "u"):
            # Consume the remainder of \xHH / \u{...} without skipping a closing quote.
            if text[i - 1] == "x":
                i = min(n, i + 2)
            else:
                while i < n and text[i] != "'":
                    i += 1
    else:
        i += 1
    if i < n and text[i] == "'":
        return i + 1
    return None


def _scan_raw_string_end(text: str, r_pos: int) -> Optional[int]:
    """Return index just past a raw string (r#"..."# / br#"..."#) starting at r_pos."""
    n = len(text)
    i = r_pos + 1
    hashes = 0
    while i < n and text[i] == "#":
        hashes += 1
        i += 1
    if i >= n or text[i] != '"':
        return None
    i += 1
    closing = '"' + "#" * hashes
    end = text.find(closing, i)
    return n if end == -1 else end + len(closing)


def _strip_comments_and_norm(text: str) -> str:
    """Strip real // and /* */ comments, normalizing whitespace outside literals.

    Comment markers inside quoted strings, raw strings, char/byte literals are
    preserved verbatim (escapes respected), and lifetimes are never mistaken
    for char literals. Block comments nest and unterminated literals/comments
    are preserved so edits cannot normalize away and hide invalid source.
    """
    out: List[str] = []
    pending_space = False

    def emit(chunk: str) -> None:
        nonlocal pending_space
        if pending_space and out:
            out.append(" ")
        pending_space = False
        out.append(chunk)

    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            pending_space = True
            i += 1
            continue
        if ch == "/" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "/":
                nl = text.find("\n", i + 2)
                i = n if nl == -1 else nl
                pending_space = True
                continue
            if nxt == "*":
                depth = 1
                j = i + 2
                while j < n and depth > 0:
                    if text.startswith("/*", j):
                        depth += 1
                        j += 2
                    elif text.startswith("*/", j):
                        depth -= 1
                        j += 2
                    else:
                        j += 1
                if depth > 0:
                    emit(text[i:])  # Unterminated block comment: preserve fail-closed.
                    i = n
                else:
                    pending_space = True
                    i = j
                continue
        if ch == "b" and i + 1 < n:
            nxt = text[i + 1]
            if nxt in ("'", '"'):
                end = (
                    _char_literal_end(text, i + 1)
                    if nxt == "'"
                    else _scan_string_literal(text, i + 1)
                )
                if end is not None:
                    emit(text[i:end])
                    i = end
                    continue
            if nxt == "r" and i + 2 < n and text[i + 2] in ('"', "#"):
                end = _scan_raw_string_end(text, i + 1)
                if end is not None:
                    emit(text[i:end])
                    i = end
                    continue
        if ch == "r" and i + 1 < n and text[i + 1] in ('"', "#"):
            end = _scan_raw_string_end(text, i)
            if end is not None:
                emit(text[i:end])
                i = end
                continue
        if ch == '"':
            end = _scan_string_literal(text, i)
            emit(text[i:end])
            i = end
            continue
        if ch == "'":
            end = _char_literal_end(text, i)
            if end is not None:
                emit(text[i:end])
                i = end
                continue
        emit(ch)
        i += 1
    return "".join(out)


def _extract_sigil_defs(text: str, rel_file: str) -> List[DefRecord]:
    """Extract top-level Sigil `{fn: ...}`, `{struct: ...}`, `{enum: ...}`, `{impl: ...}` blocks."""
    lines = text.splitlines()
    defs: List[DefRecord] = []
    i = 0
    n = len(lines)
    while i < n:
        m = _SIGIL_OPEN_RE.match(lines[i])
        if not m:
            i += 1
            continue
        kind = m.group(1)
        raw_name = m.group(2).strip()
        close_tag = f"{{/{kind}: {raw_name}}}"
        close_alt = f"{{/{kind}}}"
        start = i
        j = i + 1
        while j < n:
            s = lines[j].strip()
            if s == close_tag or s == close_alt:
                break
            j += 1
        block_lines = lines[start : min(j + 1, n)]
        i = j + 1

        if kind == "impl":
            # Extract methods inside `{impl: Type}` separately so body edits to one
            # method don't invalidate sibling methods or callers of unchanged methods.
            impl_target = raw_name.split()[-1].strip()
            mi = 1
            while mi < len(block_lines) - 1:
                mm = _SIGIL_OPEN_RE.match(block_lines[mi])
                if mm and mm.group(1) == "fn":
                    mname = mm.group(2).strip()
                    mclose = f"{{/fn: {mname}}}"
                    mstart = mi
                    mj = mi + 1
                    while mj < len(block_lines) - 1 and block_lines[mj].strip() != mclose:
                        mj += 1
                    mblock = block_lines[mstart : mj + 1]
                    sig_part, body_part = _split_sigil_fn_sig_body(mblock)
                    full_name = f"{impl_target}::{mname}"
                    defs.append(
                        DefRecord(
                            def_id=f"{rel_file}::fn::{full_name}",
                            name=full_name,
                            kind="fn",
                            file=rel_file,
                            sig_hash=_sha256_str(f"impl:{raw_name}|{_strip_comments_and_norm(sig_part)}"),
                            body_hash=_sha256_str(_strip_comments_and_norm(body_part)),
                            raw_idents=set(_IDENT_RE.findall("\n".join(mblock))),
                        )
                    )
                    mi = mj + 1
                else:
                    mi += 1
            continue

        if kind == "fn":
            sig_part, body_part = _split_sigil_fn_sig_body(block_lines)
        else:
            # struct, enum, const, type, trait: entire declaration is interface
            sig_part = "\n".join(block_lines)
            body_part = ""
        defs.append(
            DefRecord(
                def_id=f"{rel_file}::{kind}::{raw_name}",
                name=raw_name,
                kind=kind,
                file=rel_file,
                sig_hash=_sha256_str(_strip_comments_and_norm(sig_part)),
                body_hash=_sha256_str(_strip_comments_and_norm(body_part)),
                raw_idents=set(_IDENT_RE.findall("\n".join(block_lines))),
            )
        )
    return defs


def _split_sigil_fn_sig_body(block_lines: List[str]) -> Tuple[str, str]:
    """Split a Sigil `{fn: ...}` block into signature (header + params + @ret) and body."""
    sig_lines: List[str] = []
    body_lines: List[str] = []
    in_sig = True
    in_params = False
    for idx, line in enumerate(block_lines):
        s = line.strip()
        if idx == 0:
            sig_lines.append(line)
            continue
        if in_sig:
            if s.startswith("{params}"):
                in_params = True
                sig_lines.append(line)
                continue
            if in_params:
                sig_lines.append(line)
                if s.startswith("{/params}"):
                    in_params = False
                continue
            if s.startswith("@ret ") or s.startswith("@ret::"):
                sig_lines.append(line)
                in_sig = False
                continue
            if s == "" or s.startswith("//"):
                continue
            in_sig = False
            body_lines.append(line)
        else:
            body_lines.append(line)
    return "\n".join(sig_lines), "\n".join(body_lines)


def _find_matching_brace(text: str, open_pos: int) -> int:
    """Find matching `}` for `{` at open_pos, skipping strings and comments."""
    depth = 0
    i = open_pos
    n = len(text)
    in_str = False
    in_line_comment = False
    in_block_comment = False
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue
        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch == '"':
            in_str = True
            i += 1
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n - 1


def _extract_rust_defs(text: str, rel_file: str) -> List[DefRecord]:
    """Extract top-level Rust-surface definitions (fn, struct, enum, const, type, trait, impl)."""
    defs: List[DefRecord] = []
    pos = 0
    n = len(text)
    while pos < n:
        nl = text.find("\n", pos)
        line_end = nl if nl != -1 else n
        line = text[pos:line_end]
        m = _RUST_ITEM_RE.match(line)
        if not m:
            pos = line_end + 1
            continue
        kind = m.group(1)
        rest = m.group(2).strip()
        name_tok = re.match(r"([A-Za-z_][A-Za-z0-9_]*)", rest)
        name = name_tok.group(1) if name_tok else rest.split()[0]

        brace = text.find("{", pos)
        semi = text.find(";", pos)
        if kind in ("const", "type") and semi != -1 and (brace == -1 or semi < brace):
            chunk = text[pos : semi + 1]
            defs.append(
                DefRecord(
                    def_id=f"{rel_file}::{kind}::{name}",
                    name=name,
                    kind=kind,
                    file=rel_file,
                    sig_hash=_sha256_str(_strip_comments_and_norm(chunk)),
                    body_hash=_sha256_str(""),
                    raw_idents=set(_IDENT_RE.findall(chunk)),
                )
            )
            pos = semi + 1
            continue

        if brace == -1:
            pos = line_end + 1
            continue
        end_brace = _find_matching_brace(text, brace)
        chunk = text[pos : end_brace + 1]
        header = text[pos:brace]
        body = text[brace : end_brace + 1]
        pos = end_brace + 1

        if kind == "impl":
            # Extract methods inside `impl ... { ... }`
            impl_target_m = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", header)
            impl_target = impl_target_m[-1] if impl_target_m else name
            inner = body[1:-1]
            sub_defs = _extract_rust_defs(inner, rel_file)
            for sd in sub_defs:
                if sd.kind == "fn":
                    full_name = f"{impl_target}::{sd.name}"
                    sd.def_id = f"{rel_file}::fn::{full_name}"
                    sd.name = full_name
                    sd.sig_hash = _sha256_str(f"impl:{_strip_comments_and_norm(header)}|{sd.sig_hash}")
                    defs.append(sd)
            continue

        if kind == "fn":
            sig_hash = _sha256_str(_strip_comments_and_norm(header))
            body_hash = _sha256_str(_strip_comments_and_norm(body))
        else:
            sig_hash = _sha256_str(_strip_comments_and_norm(chunk))
            body_hash = _sha256_str("")
        defs.append(
            DefRecord(
                def_id=f"{rel_file}::{kind}::{name}",
                name=name,
                kind=kind,
                file=rel_file,
                sig_hash=sig_hash,
                body_hash=body_hash,
                raw_idents=set(_IDENT_RE.findall(chunk)),
            )
        )
    return defs


def _dedupe_def_ids(defs: List[DefRecord]) -> List[DefRecord]:
    """Ensure every DefRecord has a deterministic unique def_id (handles multi-impl blocks)."""
    counts: Dict[str, int] = {}
    for d in defs:
        base = d.def_id
        c = counts.get(base, 0) + 1
        counts[base] = c
        if c > 1:
            d.def_id = f"{base}#{c}"
    return defs


def extract_definitions(path: Path, rel_root: Optional[Path] = None) -> List[DefRecord]:
    """Extract all definitions from a `.ub`, `.sigil`, or `.rs` source file."""
    text = path.read_text(encoding="utf-8", errors="replace")
    rel = str(path.resolve().relative_to(rel_root.resolve())) if rel_root else str(path.resolve())
    sigil_defs = _extract_sigil_defs(text, rel)
    if sigil_defs:
        return _dedupe_def_ids(sigil_defs)
    rust_defs = _extract_rust_defs(text, rel)
    if rust_defs:
        return _dedupe_def_ids(rust_defs)
    # Fallback: treat whole file as one module definition
    return [
        DefRecord(
            def_id=f"{rel}::module::__file__",
            name=path.stem,
            kind="module",
            file=rel,
            sig_hash=_sha256_str(_strip_comments_and_norm(text)),
            body_hash=_sha256_str(""),
            raw_idents=set(_IDENT_RE.findall(text)),
        )
    ]


def build_dependency_graph(defs: List[DefRecord]) -> Dict[str, Set[str]]:
    """Populate `def.deps` and return reverse dependency map: target_def_id -> {caller_def_ids}."""
    name_to_ids: Dict[str, List[str]] = {}
    for d in defs:
        short = d.name.split("::")[-1]
        name_to_ids.setdefault(d.name, []).append(d.def_id)
        if short != d.name:
            name_to_ids.setdefault(short, []).append(d.def_id)

    rev_deps: Dict[str, Set[str]] = {d.def_id: set() for d in defs}
    for d in defs:
        deps: Set[str] = set()
        for ident in d.raw_idents:
            for target_id in name_to_ids.get(ident, ()):
                if target_id != d.def_id:
                    deps.add(target_id)
                    rev_deps[target_id].add(d.def_id)
        d.deps = sorted(deps)
    return rev_deps


def compute_invalidation(
    prev_defs: Dict[str, dict],
    curr_defs: List[DefRecord],
    rev_deps: Dict[str, Set[str]],
) -> Tuple[Set[str], Set[str], Set[str]]:
    """Classify definitions into (body_dirty, sig_dirty, invalidated_callers).

    - body_dirty: sig_hash unchanged, body_hash changed -> only that def invalidated.
    - sig_dirty: new def, or sig_hash changed -> def AND transitive callers invalidated.
    - deleted defs: transitive callers in curr_defs invalidated.
    """
    curr_map = {d.def_id: d for d in curr_defs}
    body_dirty: Set[str] = set()
    sig_dirty: Set[str] = set()
    queue: deque[str] = deque()

    for d in curr_defs:
        prev = prev_defs.get(d.def_id)
        if prev is None:
            sig_dirty.add(d.def_id)
            queue.append(d.def_id)
        elif prev.get("sig_hash") != d.sig_hash:
            sig_dirty.add(d.def_id)
            queue.append(d.def_id)
        elif prev.get("body_hash") != d.body_hash:
            body_dirty.add(d.def_id)

    # Deleted definitions invalidate any remaining definition that depended on them
    for old_id, old_entry in prev_defs.items():
        if old_id not in curr_map:
            for d in curr_defs:
                if old_id in d.deps or old_entry.get("name") in d.raw_idents:
                    if d.def_id not in sig_dirty:
                        sig_dirty.add(d.def_id)
                        queue.append(d.def_id)

    invalidated_callers: Set[str] = set()
    seen = set(sig_dirty)
    while queue:
        cur = queue.popleft()
        for caller in rev_deps.get(cur, ()):
            if caller not in seen:
                seen.add(caller)
                invalidated_callers.add(caller)
                queue.append(caller)

    return body_dirty, sig_dirty, invalidated_callers


def probe_supports_native_check(compiler: Path, timeout: int = 15) -> bool:
    """Detect whether `compiler` supports `--check` (exits 0 on a minimal valid program)."""
    with tempfile.TemporaryDirectory(prefix="anvil-check-probe-") as td:
        src = Path(td) / "probe.sigil"
        src.write_text("fn main() -> i32 { 0 }\n", encoding="utf-8")
        r = subprocess.run([str(compiler), "--check", str(src)], capture_output=True,
                           text=True, errors="replace", timeout=min(timeout, 15))
        if r.returncode < 0:
            raise RuntimeError(f"compiler capability probe terminated by signal {-r.returncode}")
        return r.returncode == 0


def run_anvil_check_on_file(
    compiler: Path, src: Path, use_native_check: bool, timeout: int = 120
) -> Tuple[int, str, str]:
    """Check `src`, using `--check` as a fast preflight when supported.

    A successful `--check` stops before codegen/ELF emit and can miss unresolved
    function references, so every clean preflight is followed by an authoritative
    full compile-to-temp validation. Front-end failures return immediately.
    """
    if use_native_check:
        r = subprocess.run(
            [str(compiler), "--check", str(src)],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
        )
        if r.returncode < 0:
            raise RuntimeError(f"compiler preflight terminated by signal {-r.returncode}")
        if r.returncode != 0:
            return r.returncode, r.stdout, r.stderr
    with tempfile.TemporaryDirectory(prefix="anvil-check-fb-") as td:
        out = Path(td) / "a.out"
        r = subprocess.run(
            [str(compiler), str(src), str(out)],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
        )
        if r.returncode < 0:
            raise RuntimeError(f"compiler terminated by signal {-r.returncode}")
        return r.returncode, r.stdout, r.stderr


def find_affected_tests(
    dirty_def_ids: Set[str],
    all_defs: List[DefRecord],
    test_files: Iterable[Path],
    rel_root: Optional[Path] = None,
) -> List[Path]:
    """Return subset of `test_files` that reference any invalidated definition name."""
    dirty_names: Set[str] = set()
    for d in all_defs:
        if d.def_id in dirty_def_ids:
            dirty_names.add(d.name)
            dirty_names.add(d.name.split("::")[-1])
    if not dirty_names:
        return []
    affected: List[Path] = []
    for tf in sorted(test_files):
        text = tf.read_text(encoding="utf-8", errors="replace")
        idents = set(_IDENT_RE.findall(text))
        if idents & dirty_names:
            affected.append(tf)
    return affected


def _load_cache_entry(cache_file: Path, compiler_sha: str) -> Optional[dict]:
    if not cache_file.is_file():
        return None
    try:
        data = json.loads(cache_file.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return None
        if data.get("schema_version") != CACHE_SCHEMA_VERSION:
            return None
        if data.get("compiler_sha256") != compiler_sha:
            return None
        if not isinstance(data.get("defs"), dict):
            return None
        files = data.get("files")
        if files is not None and (
            not isinstance(files, dict)
            or any(not isinstance(k, str) or not isinstance(v, str) for k, v in files.items())
        ):
            return None
        return data
    except (OSError, json.JSONDecodeError, ValueError):
        return None


def load_cache(cache_file: Path, compiler_sha: str) -> Dict[str, dict]:
    entry = _load_cache_entry(cache_file, compiler_sha)
    return entry["defs"] if entry is not None else {}


def save_cache(
    cache_file: Path,
    compiler_sha: str,
    defs: List[DefRecord],
    file_hashes: Optional[Dict[str, str]] = None,
    supports_native_check: Optional[bool] = None,
) -> None:
    cache_file.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": CACHE_SCHEMA_VERSION,
        "compiler_sha256": compiler_sha,
        "supports_native_check": supports_native_check,
        "files": file_hashes if file_hashes is not None else {},
        "defs": {
            d.def_id: {
                "name": d.name,
                "kind": d.kind,
                "file": d.file,
                "sig_hash": d.sig_hash,
                "body_hash": d.body_hash,
                "deps": d.deps,
            }
            for d in defs
        },
    }
    # Concurrent checks may share a cache path. Each writer needs its own
    # temporary file so it cannot replace another writer's file.
    tmp: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=cache_file.parent,
            prefix=cache_file.name + ".", suffix=".tmp", delete=False,
        ) as stream:
            tmp = Path(stream.name)
            json.dump(payload, stream, separators=(",", ":"), sort_keys=True)
            stream.write("\n")
        os.replace(tmp, cache_file)
        tmp = None
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


def check_sources(
    sources: List[Path],
    compiler: Path,
    cache_file: Path,
    rel_root: Optional[Path] = None,
    force: bool = False,
    bundle_mode: bool = False,
    timeout: int = 120,
    test_files: Optional[List[Path]] = None,
    jobs: int = 0,
) -> dict:
    """Run incremental definition-aware check across `sources`."""
    t0 = time.monotonic()
    compiler_sha = _sha256_file(compiler)
    cache_entry = None if force else _load_cache_entry(cache_file, compiler_sha)

    rel_root_resolved = rel_root.resolve() if rel_root else None
    file_map = {
        (str(s.resolve().relative_to(rel_root_resolved)) if rel_root_resolved else str(s.resolve())): s
        for s in sources
    }
    file_hashes = {rel_path: _sha256_file(src_path) for rel_path, src_path in sorted(file_map.items())}
    prev_files = (
        cache_entry.get("files")
        if cache_entry is not None and isinstance(cache_entry.get("files"), dict)
        else {}
    )
    # A changed file must always be rechecked, even if definition hashes
    # normalize equal (e.g. edits outside extracted defs or literal-adjacent
    # code). Otherwise the unchecked hash could be laundered into the cache.
    changed_files = {
        rel_path for rel_path, digest in file_hashes.items()
        if prev_files.get(rel_path) != digest
    }

    cached_probe = (
        cache_entry.get("supports_native_check")
        if cache_entry is not None and isinstance(cache_entry.get("supports_native_check"), bool)
        else None
    )

    # Content-verified fast path: if compiler SHA-256 and every source file SHA-256
    # match the cache, skip re-parsing, dep-graph rebuild, compiler probing, and
    # redundant cache writes while preserving exact output contract.
    if (
        cache_entry is not None
        and cached_probe is not None
        and cache_entry.get("files") == file_hashes
        and cache_entry["defs"]
    ):
        total_defs = len(cache_entry["defs"])
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return {
            "ok": True,
            "compiler": str(compiler),
            "compiler_sha256": compiler_sha,
            "check_mode": "native-check" if cached_probe else "fallback-compile",
            "total_defs": total_defs,
            "cached_defs": total_defs,
            "body_dirty_defs": [],
            "sig_dirty_defs": [],
            "invalidated_callers": [],
            "files_checked": [],
            "files_skipped": sorted(file_map.keys()),
            "affected_tests": [],
            "errors": [],
            "elapsed_ms": elapsed_ms,
        }

    use_native_check = cached_probe if cached_probe is not None else probe_supports_native_check(compiler, timeout=timeout)
    prev_defs = cache_entry["defs"] if cache_entry is not None else {}

    curr_defs: List[DefRecord] = []
    for src in sources:
        curr_defs.extend(extract_definitions(src, rel_root=rel_root))
    rev_deps = build_dependency_graph(curr_defs)
    body_dirty, sig_dirty, invalidated_callers = compute_invalidation(prev_defs, curr_defs, rev_deps)
    all_dirty = body_dirty | sig_dirty | invalidated_callers

    dirty_files = {d.file for d in curr_defs if d.def_id in all_dirty} | changed_files

    checked_files: List[str] = []
    skipped_files: List[str] = []
    errors: List[dict] = []

    if bundle_mode:
        if dirty_files:
            from mantle_primitives.self_compiler.tools.bundle_sources import collect_bundle
            with tempfile.TemporaryDirectory(prefix="anvil-check-self-") as td:
                bundle_out = Path(td) / "compiler_check.ub"
                subprocess.run(
                    [
                        sys.executable,
                        str(ROOT / "mantle_primitives/self_compiler/tools/bundle_sources.py"),
                        str(bundle_out),
                        "--compact",
                    ],
                    check=True,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                )
                rc, out, err = run_anvil_check_on_file(compiler, bundle_out, use_native_check, timeout=timeout)
                checked_files = sorted(dirty_files)
                if rc != 0:
                    errors.append({"file": "<self-compiler-bundle>", "exit_code": rc, "stderr": err.strip()})
        else:
            skipped_files = sorted(file_map.keys())
    else:
        dirty_items: List[Tuple[str, Path]] = []
        for rel_path, src_path in sorted(file_map.items()):
            if rel_path not in dirty_files:
                skipped_files.append(rel_path)
            else:
                dirty_items.append((rel_path, src_path))
        max_workers = jobs if jobs > 0 else min(os.cpu_count() or 1, 8)
        if len(dirty_items) > 1 and max_workers > 1:
            with ThreadPoolExecutor(max_workers=min(max_workers, len(dirty_items))) as pool:
                results = list(
                    pool.map(
                        lambda item: (item[0], run_anvil_check_on_file(compiler, item[1], use_native_check, timeout=timeout)),
                        dirty_items,
                    )
                )
        else:
            results = [
                (rel_path, run_anvil_check_on_file(compiler, src_path, use_native_check, timeout=timeout))
                for rel_path, src_path in dirty_items
            ]
        for rel_path, (rc, out, err) in results:
            checked_files.append(rel_path)
            if rc != 0:
                errors.append({"file": rel_path, "exit_code": rc, "stderr": err.strip()})

    affected_tests = (
        [str(p) for p in find_affected_tests(all_dirty, curr_defs, test_files, rel_root=rel_root)]
        if test_files
        else []
    )

    if not errors:
        save_cache(
            cache_file,
            compiler_sha,
            curr_defs,
            file_hashes=file_hashes,
            supports_native_check=use_native_check,
        )

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return {
        "ok": len(errors) == 0,
        "compiler": str(compiler),
        "compiler_sha256": compiler_sha,
        "check_mode": "native-check" if use_native_check else "fallback-compile",
        "total_defs": len(curr_defs),
        "cached_defs": len(curr_defs) - len(all_dirty),
        "body_dirty_defs": sorted(body_dirty),
        "sig_dirty_defs": sorted(sig_dirty),
        "invalidated_callers": sorted(invalidated_callers),
        "files_checked": checked_files,
        "files_skipped": skipped_files,
        "affected_tests": affected_tests,
        "errors": errors,
        "elapsed_ms": elapsed_ms,
    }


def _main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sources", nargs="*", type=Path, help="Source files (.sigil/.ub/.rs) to check")
    parser.add_argument("--self-compiler", action="store_true", help="Check the bundled 55-file self-compiler")
    parser.add_argument("--compiler", type=Path, default=None, help="Path to Anvil compiler binary")
    parser.add_argument("--cache-dir", type=Path, default=DEFAULT_CACHE_DIR, help="Incremental cache directory")
    parser.add_argument("--force", action="store_true", help="Ignore existing cache and re-check everything")
    parser.add_argument("--timeout", type=int, default=120, help="Per-check timeout in seconds")
    parser.add_argument("-j", "--jobs", type=int, default=0, help="Parallel worker count for multi-file checks (0=auto)")
    parser.add_argument("--test-dir", type=Path, default=None, help="Report tests affected by dirty definitions")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON report")
    args = parser.parse_args(argv)

    # Reject invalid operational inputs before touching the cache or spawning
    # Anvil.  This keeps CLI failures deterministic and prevents a malformed
    # invocation from leaving partial cache state behind.
    if args.timeout <= 0:
        parser.error("--timeout must be a positive number of seconds")
    if args.jobs < 0:
        parser.error("--jobs must be non-negative (0=auto)")

    compiler = args.compiler.resolve() if args.compiler else default_compiler()
    if not compiler.is_file() or not os.access(compiler, os.X_OK):
        raise OSError(f"compiler is missing or not executable: {compiler}; supply --compiler")
    if args.self_compiler:
        sys.path.insert(0, str(ROOT))
        from mantle_primitives.self_compiler.tools.bundle_sources import collect_bundle
        sources = collect_bundle()
        cache_file = args.cache_dir / "self_compiler_check_cache.json"
        rel_root = ROOT
        bundle_mode = True
    else:
        if not args.sources:
            parser.error("provide at least one source file or --self-compiler")
        sources = [s.resolve() for s in args.sources]
        missing = [str(s) for s in sources if not s.is_file()]
        if missing:
            raise FileNotFoundError("source file not found: " + ", ".join(missing))
        key = _sha256_str("\n".join(str(s) for s in sorted(sources)))[:16]
        cache_file = args.cache_dir / f"check_{key}.json"
        rel_root = None
        bundle_mode = False

    test_files: Optional[List[Path]] = None
    if args.test_dir:
        test_files = sorted(
            p for p in args.test_dir.rglob("*") if p.suffix in (".ub", ".sigil", ".rs") and p.is_file()
        )

    report = check_sources(
        sources=sources,
        compiler=compiler,
        cache_file=cache_file,
        rel_root=rel_root,
        force=args.force,
        bundle_mode=bundle_mode,
        timeout=args.timeout,
        test_files=test_files,
        jobs=args.jobs,
    )

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        status = "OK" if report["ok"] else "FAILED"
        print(
            f"ANVIL-CHECK [{status}] mode={report['check_mode']} "
            f"defs={report['total_defs']} cached={report['cached_defs']} "
            f"body_dirty={len(report['body_dirty_defs'])} "
            f"sig_dirty={len(report['sig_dirty_defs'])} "
            f"callers_invalidated={len(report['invalidated_callers'])} "
            f"files_checked={len(report['files_checked'])} "
            f"files_skipped={len(report['files_skipped'])} "
            f"elapsed={report['elapsed_ms']}ms"
        )
        for err in report["errors"]:
            print(f"  ERROR {err['file']} (exit {err['exit_code']}):\n{err['stderr']}", file=sys.stderr)
        if report["affected_tests"]:
            print(f"  affected_tests ({len(report['affected_tests'])}): {', '.join(report['affected_tests'][:10])}")

    return 0 if report["ok"] else 1


def main(argv: Optional[List[str]] = None) -> int:
    """Run the CLI, reporting operational failures in the selected format."""
    try:
        return _main(argv)
    except (OSError, subprocess.SubprocessError, UnicodeError, ValueError,
            RuntimeError, ImportError) as exc:
        if isinstance(exc, subprocess.TimeoutExpired):
            detail = f"command timed out after {exc.timeout}s: {exc.cmd}"
        elif isinstance(exc, subprocess.CalledProcessError):
            detail = f"command failed (exit {exc.returncode}): {exc.cmd}"
            if exc.stderr:
                detail += f"; {exc.stderr.strip()}"
        else:
            detail = f"{type(exc).__name__}: {exc}"
        report = {
            "ok": False, "check_mode": "infrastructure-error", "total_defs": 0,
            "cached_defs": 0, "body_dirty_defs": [], "sig_dirty_defs": [],
            "invalidated_callers": [], "files_checked": [], "files_skipped": [],
            "affected_tests": [], "elapsed_ms": 0,
            "errors": [{"file": "<anvil-check>", "exit_code": 2, "stderr": detail}],
        }
        if "--json" in (sys.argv[1:] if argv is None else argv):
            print(json.dumps(report, indent=2))
        else:
            print(f"ANVIL-CHECK [FAILED]: {detail}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
