#!/usr/bin/env python3
"""Shared local code context helpers for AI diff review and AI triage.

Loads resolved HTTP routes from `endpoints.json` and extracts 1-hop local helper
definitions referenced by a file or code snippet, confined strictly to `src_root`
and redacted through `sdt_advisory.redact`. Standard library only.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from sdt_advisory import redact

MAX_CALLEE_SNIPPETS = 4
MAX_CALLEE_LINES = 30

CODE_FILE = re.compile(
    r"\.(js|jsx|mjs|cjs|ts|tsx|vue|svelte|py|go|java|kt|kts|dart|swift|php|rb|cs|rs|scala|sql|"
    r"ya?ml|json|tf|sh|gradle|xml|properties|env)$|(^|/)Dockerfile[^/]*$",
    re.IGNORECASE,
)
NOT_REVIEWED = re.compile(
    r"(^|/)(tests?|__tests__|spec|fixtures?|mocks?|node_modules|vendor|dist|build|generated)/|"
    r"\.(test|spec)\.[^/]+$|_test\.(go|dart)$|\.min\.[^/]+$|\.lock$|-lock\.(json|ya?ml)$|"
    r"(^|/)(package-lock\.json|go\.sum|pubspec\.lock)$",
    re.IGNORECASE,
)
CALL_IDENT = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{2,})\s*\(")
BORING_CALLS = frozenset({
    "if", "for", "while", "switch", "catch", "return", "sizeof", "len", "cap", "make", "new",
    "append", "copy", "delete", "close", "panic", "print", "printf", "println", "sprintf", "errorf",
    "log", "info", "warn", "error", "debug", "format", "string", "int", "float", "bool", "str",
    "dict", "list", "set", "tuple", "range", "enumerate", "isinstance", "getattr", "setattr",
    "require", "import", "console", "json", "parse", "stringify", "map", "filter", "reduce",
    "foreach", "push", "pop", "slice", "split", "join", "trim", "replace", "match", "test",
    "get", "post", "put", "patch", "head", "options", "use", "status", "send", "next", "super",
    "tostring", "equals", "hashcode", "valueof", "stream", "collect", "orelse", "orelsethrow",
})


def reviewable(path: str) -> bool:
    return bool(CODE_FILE.search(path)) and not NOT_REVIEWED.search(path)


def load_endpoint_context(path: Path | None) -> dict[str, list[dict]]:
    """Index resolved HTTP routes from endpoints.json by relative source file path."""
    if not path or not path.is_file():
        return {}
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    routes = doc.get("routes") if isinstance(doc, dict) else None
    if not isinstance(routes, list):
        return {}
    by_file: dict[str, list[dict]] = {}
    for rt in routes:
        if not isinstance(rt, dict):
            continue
        file_path = str(rt.get("file") or "").lstrip("./")
        if not file_path:
            continue
        by_file.setdefault(file_path, []).append({
            "method": str(rt.get("method") or ""),
            "path": str(rt.get("externalPath") or rt.get("path") or ""),
            "protection": str(rt.get("protection") or ""),
            "roles": [str(r) for r in (rt.get("roles") or []) if isinstance(r, str)],
            "handler": str(rt.get("handler") or ""),
            "line": int(rt.get("line") or 0),
            "upstreamAuth": str(rt.get("upstreamAuth") or ""),
        })
    return by_file


def format_routes_context(path: str, routes_by_file: dict[str, list[dict]] | None,
                          max_routes: int = 20, withheld: set | None = None) -> str:
    """Format resolved HTTP routes for `path`, redacted."""
    if not routes_by_file:
        return ""
    routes = routes_by_file.get(path.lstrip("./")) or []
    if not routes:
        return ""
    lines = []
    for r in routes[:max_routes]:
        roles = f" roles={r['roles']}" if r.get("roles") else ""
        upstream = f" upstreamAuth={r['upstreamAuth']!r}" if r.get("upstreamAuth") else ""
        lines.append(
            f"- {r['method']} {r['path']} (line {r['line']}, handler {r['handler']}, "
            f"protection={r['protection']}{roles}{upstream})"
        )
    return "Resolved HTTP routes in this file (from endpoints.json):\n" + redact("\n".join(lines), path, withheld)


def confined_read(src_root: Path, rel: str) -> str | None:
    try:
        root = src_root.resolve()
        target = (root / rel).resolve()
        if root not in target.parents or not target.is_file():
            return None
        return target.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def extract_symbol_snippet(text: str, symbol: str, rel_path: str = "",
                           max_lines: int = MAX_CALLEE_LINES,
                           skip_lines: tuple[int, int] | None = None,
                           withheld: set | None = None) -> str | None:
    """Find a local function/method definition for `symbol` and return up to max_lines.

    `skip_lines`, if set, is an inclusive 0-based `(start, end)` range already shown to the
    caller so definitions inside the existing excerpt are not duplicated.
    """
    ext = Path(rel_path).suffix.lower()
    sym = re.escape(symbol)
    if ext == ".py":
        patterns = (re.compile(rf"(?m)^[ \t]*(?:async[ \t]+)?def[ \t]+{sym}\s*\("),)
    elif ext == ".go":
        patterns = (re.compile(rf"(?m)^func[ \t]+(?:\([^)]*\)[ \t]+)?{sym}\s*\("),)
    elif ext == ".rs":
        patterns = (re.compile(rf"(?m)^[ \t]*(?:pub(?:\s*\([^)]*\))?\s+)?(?:async[ \t]+)?fn[ \t]+{sym}\s*(?:<[^>]*>)?\s*\("),)
    elif ext in (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"):
        patterns = (
            re.compile(rf"(?m)^[ \t]*(?:export[ \t]+)?(?:async[ \t]+)?function[ \t]+{sym}\s*\("),
            re.compile(rf"(?m)^[ \t]*(?:export[ \t]+)?(?:const|let|var)[ \t]+{sym}\s*=\s*(?:async[ \t]+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>"),
        )
    elif ext in (".kt", ".kts"):
        patterns = (re.compile(rf"(?m)^[ \t]*(?:(?:public|private|protected|internal|override|suspend|inline)[ \t]+)*fun[ \t]+(?:<[^>]+>[ \t]+)?{sym}\s*\("),)
    else:
        patterns = (
            re.compile(rf"(?m)^[ \t]*(?:(?:public|private|protected|static|final|synchronized)[ \t]+)+(?:[\w<>, \[\]?]+[ \t]+)+{sym}\s*\("),
        )
    lines = text.splitlines()
    for pat in patterns:
        m = pat.search(text)
        if not m:
            continue
        start_line = text[:m.start()].count("\n")
        if skip_lines is not None and skip_lines[0] <= start_line <= skip_lines[1]:
            return None
        end_line = min(len(lines), start_line + max_lines)
        snippet = "\n".join(f" {n + 1:>5} | {lines[n][:200]}" for n in range(start_line, end_line))
        return redact(snippet, rel_path, withheld)
    return None


def collect_callee_context_for_lines(
    src_root: Path | None,
    rel_path: str,
    code_lines: list[str],
    *,
    max_snippets: int = MAX_CALLEE_SNIPPETS,
    max_lines: int = MAX_CALLEE_LINES,
    skip_same_file_lines: tuple[int, int] | None = None,
    withheld: set | None = None,
) -> list[tuple[str, str]]:
    """Collect up to `max_snippets` 1-hop local function definitions referenced by `code_lines`."""
    if not src_root or not rel_path or not code_lines:
        return []
    candidates: list[str] = []
    seen: set[str] = set()
    for ln in code_lines:
        for name in CALL_IDENT.findall(ln):
            low = name.lower()
            if low in BORING_CALLS or name in seen:
                continue
            seen.add(name)
            candidates.append(name)
    if not candidates:
        return []

    norm_rel = rel_path.lstrip("./")
    search_files: list[str] = [norm_rel]
    try:
        root = src_root.resolve()
        parent = (root / norm_rel).resolve().parent
        ext = Path(norm_rel).suffix
        if parent == root or root in parent.parents:
            for sib in sorted(parent.iterdir()):
                if sib.is_file() and sib.suffix == ext:
                    sib_rel = sib.relative_to(root).as_posix()
                    if sib_rel != norm_rel and reviewable(sib_rel):
                        search_files.append(sib_rel)
                        if len(search_files) >= 8:
                            break
    except OSError:
        pass

    file_texts: dict[str, str] = {}
    for f in search_files:
        content = confined_read(src_root, f)
        if content is not None:
            file_texts[f] = content

    out: list[tuple[str, str]] = []
    for sym in candidates:
        if len(out) >= max_snippets:
            break
        for f, content in file_texts.items():
            skip = skip_same_file_lines if f == norm_rel else None
            snippet = extract_symbol_snippet(content, sym, f, max_lines=max_lines, skip_lines=skip, withheld=withheld)
            if snippet:
                out.append((f"{f} ({sym})", snippet))
                break
    return out


def format_callees_context(callees: list[tuple[str, str]], header: str = "1-hop local helper definitions:") -> str:
    if not callees:
        return ""
    blocks = [f"// Referenced helper: {label}\n{snippet}" for label, snippet in callees]
    return header + "\n```\n" + "\n\n".join(blocks) + "\n```"
