#!/usr/bin/env python3
"""Optional AI-assisted review of code-security findings, with Codex as the reviewer.

For each code-security rule in the report (same source and order as sdt_to_docx.py),
the flagged code of up to --max-per-rule occurrences is sent to Codex in one call, and
the model returns, per occurrence, an advisory verdict:

  likely_true_positive | likely_false_positive | needs_context, a confidence and a reason.

The result (triage.json) is advice for the reader of the report: it never changes a
SonarQube status or an SDT verdict. Without Codex the script does nothing and exits 0,
so the normal report is produced unchanged.

Guardrails, because tokens cost money and code is sensitive:
  * only code-security findings are sent; secret findings never are, and likely secret
    values in the code shown are redacted before sending;
  * Codex runs non-interactively in a read-only sandbox, in an empty directory, with an
    enforced JSON schema for its answer;
  * every call has a timeout, the whole run has a time budget, and the run stops after
    --max-failures consecutive failed calls (bad model name, auth, outage) instead of
    spending more.

Rules are reviewed --parallel at a time (SDT_CODEX_PARALLEL, default 4): one call takes
tens of seconds and a large service has fifteen rules, so one at a time spends most of
the budget waiting. The report lists rules in the same order either way.

  SONAR_TOKEN=... python3 tools/sdt_triage_codex.py --sonar-url http://localhost:9000 \\
      --project-key KEY --branch main --src-root source --out out/triage.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sdt_code_context  # noqa: E402  (endpoints.json routes and 1-hop local callee context)
import sdt_to_docx  # noqa: E402  (same findings, same order as the report)

DEFAULT_MODEL = "gpt-6.1-sol"
VERDICTS = ("likely_true_positive", "likely_false_positive", "needs_context")
CONFIDENCE = ("low", "medium", "high")
CONTEXT_LINES = 64  # lines of surrounding code: enough to see where a flagged value comes from and how it is sanitised
PROMPT_VERSION = "7"  # part of every remembered verdict: change it when the prompt or context changes
MAX_REASON = 400
MAX_PER_CALL = 6
DEFAULT_PARALLEL = 4
GUIDANCE_TEXT = ("impact", "verify_fix")

RESPONSE_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["results"],
    "properties": {
        "results": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["id", "verdict", "confidence", "reason", "check", "suggested_fix",
                             "impact", "fix_steps", "fix_example", "verify_fix"],
                "properties": {
                    "id": {"type": "string"},
                    "verdict": {"type": "string", "enum": list(VERDICTS)},
                    "confidence": {"type": "string", "enum": list(CONFIDENCE)},
                    "reason": {"type": "string"},
                    "check": {"type": "string"},
                    "suggested_fix": {"type": "string"},
                    "impact": {"type": "string"},
                    "fix_steps": {"type": "array", "items": {"type": "string"}, "maxItems": 5},
                    "fix_example": {"type": "string"},
                    "verify_fix": {"type": "string"},
                },
            },
        },
    },
}

from sdt_advisory import CREDENTIAL_RULE, redact, redact_evidence, redact_lines, redact_tree, scrub  # noqa: E402  (one redaction for prompts and reports)


MAX_BLOCK_LINES = 200
BRACE_FILE = re.compile(r"\.(dart|java|kt|kts|js|jsx|ts|tsx|go|swift|c|cc|cpp|h|cs|scala|php|rs)$")
STRINGS_AND_COMMENTS = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//.*$')
CONTROL_BLOCK = re.compile(r"^\}?\s*(if|else|for|while|switch|try|catch|do|finally)\b")


def _code(text: str) -> str:
    return STRINGS_AND_COMMENTS.sub("", text)


def enclosing_block(lines: list[str], index: int) -> tuple[int, int] | None:
    """(start, end), 0-based, of the innermost function or class body around lines[index].

    Brace counting ignores braces inside strings and // comments; if/for/while bodies are
    skipped so the reviewer sees the whole function, where values come from.
    """
    depths, depth = [], 0
    for text in lines:
        depths.append(depth)
        code = _code(text)
        depth += code.count("{") - code.count("}")
    level = depths[index]
    while level > 0:
        start = next((i for i in range(index, -1, -1) if depths[i] == level - 1 and "{" in _code(lines[i])), None)
        if start is None:
            return None
        end = next((i for i in range(start + 1, len(lines)) if i + 1 == len(lines) or depths[i + 1] <= level - 1),
                   len(lines) - 1)
        if not CONTROL_BLOCK.search(lines[start].strip()):
            return start, end
        level -= 1
    return None


IDENTIFIER = re.compile(r"[A-Za-z_$][\w$]{3,}")
COMMON_WORDS = frozenset("""await async break case catch class const continue default else export false final from
function import return static string super switch this throw true undefined void while with null new let var
value values item items data result results index length name type key keys error props attrs slot template
href class style http https""".split())
RELATED_MATCHES, RELATED_PAD, RELATED_MAX_LINES = 8, 3, 96


def related_lines(lines: list[str], index: int, start: int, end: int) -> list[tuple[int, int]]:
    """Ranges elsewhere in the file that mention the names used on the flagged line.

    A value is often built or sanitised far from where it is used; the lines that share its
    names (most shared names first, then nearest) are where a reviewer would look next.
    """
    # The raw line, strings included: in a template the expression is inside an attribute value.
    names = {n for n in IDENTIFIER.findall(lines[index]) if n.lower() not in COMMON_WORDS}
    if not names:
        return []
    scored = []
    for n, text in enumerate(lines):
        if start <= n <= end:
            continue
        hits = len(names & set(IDENTIFIER.findall(text)))
        if hits:
            scored.append((-hits, abs(n - index), n))
    ranges: list[tuple[int, int]] = []
    budget = RELATED_MAX_LINES
    for _, _, n in sorted(scored)[:RELATED_MATCHES]:
        low, high = max(0, n - RELATED_PAD), min(len(lines) - 1, n + RELATED_PAD)
        low = end + 1 if start <= low <= end else low
        high = start - 1 if start <= high <= end else high
        if high - low + 1 > budget or low > high:
            continue
        budget -= high - low + 1
        ranges.append((low, high))
    merged: list[tuple[int, int]] = []
    for low, high in sorted(ranges):
        if merged and low <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(high, merged[-1][1]))
        else:
            merged.append((low, high))
    return merged


def context(src_root: Path | None, occurrence: sdt_to_docx.Occurrence, credential: bool = False,
            withheld: set | None = None) -> str:
    """The enclosing function (up to MAX_BLOCK_LINES) or +/-CONTEXT_LINES around the flagged line,
    then the lines elsewhere in the file that share its names; numbered with ">" marking the
    flagged line, redacted; "" when unreadable. For a credential rule every quoted value on the
    flagged line is withheld too: the review judges that a value is there, never the value.
    Values withheld here are added to `withheld` so they can be removed from the answer as well."""
    if not src_root or not occurrence.path or occurrence.line < 1:
        return ""
    root = src_root.resolve()
    path = (root / occurrence.path).resolve()
    if root not in path.parents or not path.is_file():
        return ""
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    if occurrence.line > len(lines):
        return ""
    index = occurrence.line - 1
    block = enclosing_block(lines, index) if BRACE_FILE.search(occurrence.path) else None
    if block and block[1] - block[0] + 1 <= MAX_BLOCK_LINES:
        start, end = block
    else:
        start, end = max(0, index - CONTEXT_LINES), min(len(lines) - 1, index + CONTEXT_LINES)
    related = related_lines(lines, index, start, end)
    shown = redact_lines(dict(enumerate(lines)), occurrence.path, {index} if credential else set(),
                         withheld)

    def numbered(low: int, high: int) -> list[str]:
        return [f"{'>' if n == index else ' '}{n + 1:>5}  {shown[n][:200]}" for n in range(low, high + 1)]

    body = numbered(start, end)
    for low, high in related:
        body += ["   ...  (elsewhere in this file, same names)"] + numbered(low, high)
    return redact("\n".join(body))


def memory_key(model: str, rule: str, path: str, code: str) -> str:
    """Identity of one review question: same model, rule, file and code shown -> same verdict."""
    digest = hashlib.sha256("\x00".join((PROMPT_VERSION, model, rule, path, code)).encode()).hexdigest()
    return "sha256:" + digest


EVIDENCE_LOCATION = re.compile(r"([^\s:`\"'()]+):([1-9]\d*)\b")


def finding_evidence(findings: dict) -> dict[tuple, list[str]]:
    """Index scanner evidence by rule, path and line, including findings imported into Sonar."""
    indexed: dict[tuple, list[str]] = {}
    for finding in findings.get("findings", []):
        if finding.get("suppression"):
            continue
        location = finding.get("location") or {}
        evidence = (finding.get("metadata") or {}).get("evidence") or []
        if isinstance(evidence, str):
            evidence = evidence.splitlines()
        rule_id = str((finding.get("rule") or {}).get("id") or "")
        where = (str(location.get("path") or ""), int(location.get("startLine") or 0))
        # SonarQube keys an SDT external rule by the id's last segment (sdt_to_sonar._rule_key), so
        # index the full id and that tail: scp.endpoints.sensitive-route-public and sensitive-route-public.
        for name in {rule_id, re.split(r"[./]", rule_id)[-1]}:
            indexed.setdefault((name, *where), []).extend(e for e in evidence if isinstance(e, str))
    return indexed


def evidence_context(src_root: Path | None, evidence: list[str], withheld: set | None = None) -> str:
    """The scanner's cited lines with +/-3 lines; confine reads to the source checkout.
    Values withheld here join `withheld`, so evidence and the answer cannot give them away."""
    if not src_root:
        return ""
    evidence = [redact_evidence(item, withheld) for item in evidence]
    root, seen, blocks = src_root.resolve(), set(), []
    for path, number in EVIDENCE_LOCATION.findall("\n".join(evidence)):
        line = int(number)
        target = (root / path).resolve()
        if (target, line) in seen or root not in target.parents:
            continue
        seen.add((target, line))
        try:
            lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        if not 1 <= line <= len(lines):
            continue
        indices = range(max(0, line - 4), min(len(lines), line + 3))
        shown = redact_lines(dict(enumerate(lines)), path, withheld=withheld)
        blocks.append(f"// {path}:{line}\n" + "\n".join(
            f"{'>' if n == line - 1 else ' '}{n + 1:>5}  {shown[n][:200]}" for n in indices))
    return "\n\nEvidence the scanner used:\n" + redact("\n\n".join(blocks)) if blocks else ""


NUMBERED_LINE = re.compile(r"^[> ]\s*(\d+)  (.*)$")


def route_and_callee_context(src_root: Path | None, occurrence: sdt_to_docx.Occurrence, code: str,
                             routes_by_file: dict[str, list[dict]] | None = None, *,
                             credential: bool = False, withheld: set | None = None) -> str:
    """Extra context for Codex triage: resolved HTTP routes in this file (from endpoints.json)
    plus up to MAX_CALLEE_SNIPPETS 1-hop local helper definitions referenced by the shown snippet
    (outside the already-shown lines). Skips callees on credential rules, which judge the literal."""
    sections: list[str] = []
    routes_block = sdt_code_context.format_routes_context(occurrence.path, routes_by_file, withheld=withheld)
    if routes_block:
        sections.append(routes_block)
    if src_root and not credential and code:
        raw_lines: list[str] = []
        shown_numbers: list[int] = []
        for ln in code.splitlines():
            m = NUMBERED_LINE.match(ln)
            if m:
                shown_numbers.append(int(m.group(1)) - 1)
                raw_lines.append(m.group(2))
        skip_span = (min(shown_numbers), max(shown_numbers)) if shown_numbers else None
        callees = sdt_code_context.collect_callee_context_for_lines(
            src_root, occurrence.path, raw_lines,
            skip_same_file_lines=skip_span, withheld=withheld,
        )
        callees_block = sdt_code_context.format_callees_context(
            callees, header="1-hop local helper definitions referenced by this code:",
        )
        if callees_block:
            sections.append(callees_block)
    return ("\n\n" + "\n\n".join(sections)) if sections else ""


def sanitise_review(item: dict, path: str = "", withheld: set | None = None) -> dict:
    """Redact fresh and remembered advice alike, preserving snippet layout and legacy fields.
    `withheld` holds values an excerpt removed: they are removed from the answer too, even when
    the model echoed one next to a name the redactor does not know."""
    result = dict(item)
    for part in ("reason", "check", "suggested_fix") + GUIDANCE_TEXT:
        if part in result:
            text = redact(" ".join(str(result[part] or "").split()), path, withheld)
            result[part] = scrub(text, withheld)[:MAX_REASON]
    if "fix_steps" in result:
        steps = result["fix_steps"] if isinstance(result["fix_steps"], list) else []
        result["fix_steps"] = [scrub(redact(" ".join(step.split()), path, withheld), withheld)[:MAX_REASON]
                               for step in steps[:5] if isinstance(step, str) and step.strip()]
    if "fix_example" in result:
        example = redact(str(result["fix_example"] or ""), path, withheld)
        result["fix_example"] = "\n".join(scrub(example, withheld).splitlines()[:12])
    if result.get("verdict") == "likely_false_positive":
        for part in GUIDANCE_TEXT + ("fix_steps", "fix_example"):
            if part in result:
                result[part] = [] if part == "fix_steps" else ""
    return redact_tree(result, withheld)


def load_memory(path: Path | None) -> dict:
    """Remembered verdicts; an unreadable or foreign file is an empty memory, never an error."""
    try:
        data = json.loads(path.read_text()) if path and path.is_file() else {}
    except (OSError, ValueError):
        return {}
    entries = data.get("entries") if isinstance(data, dict) else None
    return entries if isinstance(entries, dict) else {}


def default_memory_path(project: str, environ) -> Path:
    """$SDT_TRIAGE_MEMORY, else one file per project under $SDT_STATE_DIR/triage (the state a
    container keeps between scans), else under the user's cache directory."""
    if environ.get("SDT_TRIAGE_MEMORY"):
        return Path(environ["SDT_TRIAGE_MEMORY"])
    base = Path(environ["SDT_STATE_DIR"]) / "triage" if environ.get("SDT_STATE_DIR") else Path.home() / ".cache" / "sdt" / "triage"
    return base / (re.sub(r"[^\w.-]", "_", project) + ".json")


def save_memory(path: Path, entries: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f"{path.name}.{os.getpid()}.tmp")  # two scans of one repository must not share it
    hidden: set = set()
    safe = redact_tree(entries, hidden)
    safe = {key: sanitise_review(value, withheld=hidden) for key, value in safe.items() if isinstance(value, dict)}
    temporary.write_text(json.dumps({"version": 1, "entries": safe}, indent=1) + "\n")
    temporary.replace(path)


SECOND_OPINION = """You are a senior application security reviewer giving a second, independent opinion.
Another reviewer judged every occurrence below a FALSE POSITIVE. Assume they can be wrong: look for
any way the flagged code is reachable with attacker-influenced data or is unsafe in production.
Answer likely_false_positive only when the code shown rules the risk out."""
FIRST_OPINION = """You are a senior application security reviewer. Your main job is to find FALSE POSITIVES:
static-analysis findings that are not a real, exploitable problem in this code, so the team
does not waste time on them. Confirm a finding as real only when the code supports it."""


def build_prompt(group: sdt_to_docx.Group, items: list[tuple[str, sdt_to_docx.Occurrence, str]],
                 second: bool = False, withheld: set | None = None) -> str:
    """The review question. Every field is redacted and `withheld` scrubs values the excerpt
    removed, so a scanner message or rule description cannot carry them into the prompt."""
    def clean(text: str) -> str:
        return scrub(redact(text, withheld=withheld), withheld)

    risk = clean(" ".join(group.risk)[:1200]) or "(no rule description available)"
    fixes = clean("; ".join(group.fixes)[:600])
    blocks = "\n\n".join(
        f"### {item_id}: {o.path}:{o.line}\nScanner message: {clean(o.message or '-')}\n```\n{clean(code)}\n```"
        for item_id, o, code in items)
    return clean(f"""{SECOND_OPINION if second else FIRST_OPINION}

Rule: {clean(group.rule)} ({group.kind}, severity {group.severity})
Rule name: {clean(group.name)}
Why the rule exists: {risk}
Recommended practice: {fixes or '-'}

For each occurrence, first check these false-positive causes against the code shown:
1. Test, example, mock or generated code (paths or names with test/spec/mock/example/generated).
2. The flagged value is a constant, a literal, or comes only from the app itself (not user,
   network, deep link, clipboard, file or another app).
3. The input is validated, escaped, allow-listed or sanitised before the risky call, or where
   the value is built (check the lines shown after "..." from elsewhere in the file).
4. The framework or API used is safe by default for this case, or the risky option is disabled.
5. The code is unreachable, debug-only, or behind a check that makes the risk impossible.
6. The rule matched something that only looks like the pattern (a name, a comment, a string).

Causes 2 and 4 never clear a hard-coded secret, key, salt, token, password or address: the
literal is the problem. A literal default in an environment or configuration lookup
(env('X', '...'), process.env.X || '...', os.getenv('X', '...'), ${{X:...}}) is what the
application runs with whenever the variable is not set. That the variable can override it is
not a reason to call the finding a false positive.

Then decide:
- likely_false_positive: one of the causes above clearly applies - name the line or call.
- likely_true_positive: the risky pattern is reachable with unsafe or attacker-influenced data
  and none of the causes apply - name the line where the unsafe data enters or is used.
- needs_context: the code shown genuinely cannot settle it (say exactly what is missing).
  Do not use this to avoid a decision the code already supports.

Answer rules (short, factual, no hedging words like "may" or "might"):
- Use only the code shown; you have no tools and must not run commands.
- reason: the evidence - one or two sentences naming the exact line numbers and identifiers.
- check: ONE concrete thing a developer verifies to close the finding:
    false positive -> what to confirm before marking it Safe (e.g. "confirm loadRequest at
                      line 72 only receives the constant PRIVACY_URL");
    real issue     -> where to confirm the impact (e.g. "confirm deepLink.uri reaches
                      launchUrl without an allow-list");
    needs context  -> exactly which file, function or value to inspect.
- suggested_fix: real issue -> one short concrete code change; false positive -> the note to
  record when marking it Safe (e.g. "constant URL, no user input"); needs context -> what to
  do for each outcome of the check.
- impact: one concrete sentence saying what an attacker or user can do through this code
  if it is not fixed; name the route, value or call.
- fix_steps: 2-5 short ordered steps, each naming the file and line or identifier to change.
  For needs_context, say what to do IF the check confirms the issue.
- fix_example: a before/after snippet of at most 12 lines total in the occurrence's language,
  using the identifiers shown. Use an empty string when a snippet does not help (for example,
  a pure configuration value change). For a secret finding, the before part names its file,
  line and key or variable with the value written as [REDACTED]; the after part uses an
  environment or secret-store reference. Never include a credential value.
- verify_fix: a test to add, a request that must now be refused, or a setting to check to
  prove the fix works.
- For likely_true_positive, impact, fix_steps and verify_fix must be non-empty; fix_example
  is optional. For likely_false_positive, these new text fields stay empty and fix_steps is [].
  For needs_context, use empty strings for inapplicable text fields, and [] for absent steps.
- confidence: low, medium or high.
- Answer every id exactly once. Values shown as [REDACTED] were removed on purpose: each one is a
  real-looking literal in the code. A value you can still read (password, changeit, ${{DB_PASSWORD}})
  is exactly what the code contains, and is a placeholder or a reference, not a secret.
- Never write a credential value in your answer; say "the value on line N".

{blocks}
""")


def validate(answer: object, ids: set[str], paths: dict[str, str] | None = None,
             withheld: dict[str, set] | None = None) -> list[dict]:
    """Only well-formed results for ids we asked about; everything else is dropped.
    `withheld` maps an id to the values its excerpt removed; those never survive the answer."""
    if not isinstance(answer, dict) or not isinstance(answer.get("results"), list):
        raise ValueError("answer has no results list")
    out, seen = [], set()
    for item in answer["results"]:
        if not isinstance(item, dict):
            continue
        item_id = str(item.get("id", ""))
        if item_id not in ids or item_id in seen:
            continue
        if item.get("verdict") not in VERDICTS or item.get("confidence") not in CONFIDENCE:
            continue
        seen.add(item_id)
        parts = ("reason", "check", "suggested_fix") + GUIDANCE_TEXT + ("fix_steps", "fix_example")
        out.append(sanitise_review({"id": item_id, "verdict": item["verdict"], "confidence": item["confidence"],
                                    **{part: item[part] for part in parts if part in item}},
                                   (paths or {}).get(item_id, ""), (withheld or {}).get(item_id)))
    return out


TIER = re.compile(r"[A-Za-z0-9_-]{1,32}")  # a Codex service tier name ("fast", "flex"); anything else is ignored


def run_codex(codex: str, model: str, prompt: str, timeout: float, response_schema: dict | None = None) -> dict:
    """One non-interactive, read-only Codex call in an empty directory; its JSON answer."""
    with tempfile.TemporaryDirectory(prefix="sdt-triage-") as work:
        schema = Path(work) / "schema.json"
        answer = Path(work) / "answer.json"
        schema.write_text(json.dumps(response_schema or RESPONSE_SCHEMA))
        command = [codex, "exec", "--model", model, "--sandbox", "read-only", "--skip-git-repo-check",
                   "--ephemeral", "--cd", work]
        # Pin the reasoning depth to "medium" by default rather than inherit the agent's codex
        # config: at "high"/"max" a single call can exceed the per-call timeout and the review stalls.
        # SDT_CODEX_REASONING overrides it; "inherit" falls back to the codex config.
        effort = os.environ.get("SDT_CODEX_REASONING", "medium")
        if effort and effort != "inherit":
            command += ["-c", f"model_reasoning_effort={effort}"]
        # SDT_CODEX_SERVICE_TIER=fast asks for the model's faster tier. Codex leaves out a tier the model does
        # not offer, with a warning, so the call still runs. Unset: the agent's codex config decides.
        tier = os.environ.get("SDT_CODEX_SERVICE_TIER", "").strip()
        if tier and TIER.fullmatch(tier):
            command += ["-c", f"service_tier={tier}"]
        command += ["--output-schema", str(schema), "--output-last-message", str(answer), "-"]
        result = subprocess.run(command, input=prompt, capture_output=True, text=True, timeout=timeout, cwd=work)
        if result.returncode != 0:
            last = (result.stderr or result.stdout).strip().splitlines()[-3:]
            raise RuntimeError(f"codex exited {result.returncode}: {' | '.join(last)[:300]}")
        if not answer.is_file() or not answer.read_text().strip():
            raise RuntimeError("codex wrote no answer")
        return json.loads(answer.read_text())


def collect_reviews(group, src_root, model, max_per_rule, memory, report, evidence,
                    routes_by_file: dict[str, list[dict]] | None = None) -> tuple[list, dict, dict, dict]:
    """Collect unanswered occurrences; the memory identity includes scanner evidence, routes,
    and 1-hop callee context. `withheld` keeps each memory key's removed values, to scrub the
    model's answer too."""
    items, keys, shown, considered, withheld = [], {}, {}, 0, {}
    is_cred = bool(CREDENTIAL_RULE.search(group.rule))
    for occurrence in group.occurrences:
        hidden: set = set()
        code = context(src_root, occurrence, is_cred, hidden)
        if not code:
            continue
        considered += 1
        location = (sdt_to_docx.external_id(group.rule), occurrence.path, occurrence.line)
        base_code = code + evidence_context(src_root, evidence.get(location, []), hidden)
        legacy_key = memory_key(model, group.rule, occurrence.path, base_code)
        code = base_code + route_and_callee_context(src_root, occurrence, base_code, routes_by_file,
                                                    credential=is_cred, withheld=hidden)
        key = memory_key(model, group.rule, occurrence.path, code)
        withheld[key] = hidden
        entry = memory.get(key)
        migrated_from = None
        if not isinstance(entry, dict) and legacy_key != key and isinstance(memory.get(legacy_key), dict):
            entry = memory[legacy_key]
            migrated_from = legacy_key
        if isinstance(entry, dict):
            report["remembered"] += 1
            remembered = sanitise_review(entry, occurrence.path, hidden)
            memory[key] = remembered
            if migrated_from:
                memory.pop(migrated_from, None)
            result = {**remembered, "rule": group.rule, "path": occurrence.path,
                      "line": occurrence.line, "remembered": True}
            report["results"].append(result)
            shown[key] = (occurrence, code, result)
        else:
            shown[key] = (occurrence, code, None)
            item_id = f"o{len(items) + 1}"
            items.append((item_id, occurrence, code))
            keys[item_id] = key
        if considered >= max_per_rule:
            break
    return items, keys, shown, withheld


def review_batch(group, items, keys, shown, memory, report, codex, model, call, timeout,
                 withheld: dict | None = None) -> None:
    lookup = {item_id: occurrence for item_id, occurrence, _ in items}
    hidden = {item_id: (withheld or {}).get(keys[item_id]) for item_id in lookup}
    answer = call(codex, model, build_prompt(group, items, withheld=set().union(
        *(values for values in hidden.values() if values))), timeout)
    results = validate(answer, set(lookup), {key: o.path for key, o in lookup.items()}, hidden)
    for result in results:
        item_id = result.pop("id")
        occurrence, key = lookup[item_id], keys[item_id]
        memory[key] = dict(result)
        report["results"].append({"rule": group.rule, "path": occurrence.path, "line": occurrence.line, **result})
        shown[key] = (occurrence, shown[key][1], report["results"][-1])


class _Run:
    """What the rule reviews share: the clock, the budget and the failure count."""

    def __init__(self, budget: float, max_failures: int, clock):
        self.clock, self.budget, self.max_failures = clock, budget, max_failures
        self.started = clock()
        self.lock = threading.Lock()
        self.failures = 0
        self.stopped = ""

    def remaining(self) -> float:
        return self.budget - (self.clock() - self.started)

    def stop(self, reason: str) -> None:
        with self.lock:
            self.stopped = self.stopped or reason

    def failed(self, reason: str) -> None:
        with self.lock:
            self.failures += 1
            if self.failures >= self.max_failures:
                self.stopped = self.stopped or f"{self.failures} consecutive failed calls (last: {reason[:200]})"

    def succeeded(self) -> None:
        with self.lock:
            self.failures = 0


def review_group(group, run: _Run, src_root, codex, model, call, per_call_timeout, max_per_rule, memory,
                 evidence, confirm, routes_by_file: dict[str, list[dict]] | None = None) -> tuple[dict, dict, list[str], set]:
    """Review one rule. Returns its part of the report, the memory entries it added or
    changed, any legacy keys migrated away, and the values it withheld. ``memory`` is only
    read: rules run side by side."""
    part = {"calls": 0, "failed_calls": 0, "remembered": 0, "results": []}
    if run.stopped:
        return part, {}, [], set()
    if run.remaining() < 10:
        run.stop("time budget spent")
        return part, {}, [], set()
    local = dict(memory)
    items, keys, shown, withheld = collect_reviews(group, src_root, model, max_per_rule, local, part,
                                                   evidence, routes_by_file)
    hidden = set().union(*withheld.values())
    for offset in range(0, len(items), MAX_PER_CALL):
        if run.stopped:
            break
        # Account for time spent in every batch, even when a rule spans several calls.
        remaining = run.remaining()
        if remaining < 10:
            run.stop("time budget spent")
            break
        part["calls"] += 1
        try:
            review_batch(group, items[offset:offset + MAX_PER_CALL], keys, shown, local, part,
                         codex, model, call, min(per_call_timeout, remaining), withheld)
        except (subprocess.TimeoutExpired, RuntimeError, ValueError, OSError) as exc:
            part["failed_calls"] += 1
            reason = "timed out" if isinstance(exc, subprocess.TimeoutExpired) else str(exc)
            print(f"sdt_triage_codex: {group.rule}: {reason}", file=sys.stderr)
            run.failed(reason)
            continue
        run.succeeded()
    if confirm and not run.stopped:
        second_opinions(group, shown, local, part, codex, model, call,
                        min(per_call_timeout, run.remaining()), clock=run.clock, withheld=withheld)
    changed = {key: value for key, value in local.items() if memory.get(key) is not value}
    removed = [key for key in memory if key not in local]
    return part, changed, removed, hidden


DEFAULT_MAX_PER_ENDPOINT_RULE = 30


def is_endpoint_rule(rule: str) -> bool:
    """True when `rule` belongs to the endpoints analyser."""
    key = (rule or "").strip()
    return (
        key.startswith("external_sdt-endpoints:")
        or key.startswith("endpoints:")
        or key.startswith("scp.endpoints.")
        or ":scp.endpoints." in key
    )


def triage(groups: list[sdt_to_docx.Group], src_root: Path | None, codex: str, model: str, *,
           per_call_timeout: float, budget: float, max_rules: int, max_per_rule: int, max_failures: int,
           max_per_endpoint_rule: int = DEFAULT_MAX_PER_ENDPOINT_RULE,
           call=run_codex, clock=time.monotonic, memory: dict | None = None, confirm: bool = False,
           findings: dict | None = None, parallel: int = 1,
           endpoints_by_file: dict[str, list[dict]] | None = None) -> dict:
    """Review up to max_rules code rules, stopping on budget or repeated failure.

    ``memory`` holds earlier verdicts by memory_key: a question already answered for the same
    code is answered from it, so a rescan of unchanged code repeats the verdict instead of
    asking again; new answers are added to it.

    With ``confirm``, every high-confidence false positive is put to a second, sceptical review
    once; its verdict is kept as ``second_opinion`` (and remembered) for anything that acts on
    the advisory, such as sdt_sonar_autoclose.py.

    ``parallel`` rules are reviewed at a time. Each rule's results, memory entries and counts
    are kept apart and merged in rule order, so the report does not depend on which call
    finished first; a memory key names its rule, so two rules never write the same entry.
    """
    run = _Run(budget, max_failures, clock)
    report = {"engine": "codex", "model": model, "advisory": True,
              "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "calls": 0, "failed_calls": 0, "remembered": 0, "stopped": "", "results": []}
    memory = {} if memory is None else memory
    evidence = finding_evidence(findings or {})

    def one(group):
        limit = max_per_endpoint_rule if is_endpoint_rule(group.rule) else max_per_rule
        return review_group(group, run, src_root, codex, model, call, per_call_timeout, limit,
                            memory, evidence, confirm, endpoints_by_file)

    selected = groups[:max_rules]
    if parallel > 1 and len(selected) > 1:
        with ThreadPoolExecutor(max_workers=min(parallel, len(selected))) as pool:
            parts = list(pool.map(one, selected))
    else:
        parts = [one(group) for group in selected]
    all_hidden: set = set()
    for part, changed, removed, hidden in parts:
        for name in ("calls", "failed_calls", "remembered"):
            report[name] += part[name]
        report["results"].extend(part["results"])
        for old_key in removed:
            memory.pop(old_key, None)
        memory.update(changed)
        all_hidden |= hidden
    report["stopped"] = run.stopped
    safe_memory = redact_tree(memory, all_hidden)
    memory.clear()
    memory.update(safe_memory)
    return redact_tree(report, all_hidden)


def second_opinions(group, shown: dict, memory: dict, report: dict, codex: str, model: str, call, timeout: float,
                    clock=time.monotonic, withheld: dict | None = None) -> None:
    """Put this rule's high-confidence false positives to a sceptical second review, once each."""
    pending = [(key, occurrence, code, result) for key, (occurrence, code, result) in shown.items()
               if result and result.get("verdict") == "likely_false_positive" and result.get("confidence") == "high"
               and not result.get("second_opinion")]
    if not pending or timeout < 10:
        return
    deadline = clock() + timeout
    for offset in range(0, len(pending), MAX_PER_CALL):
        remaining = deadline - clock()
        if remaining < 10:
            return
        batch = pending[offset:offset + MAX_PER_CALL]
        items = [(f"o{n + 1}", occurrence, code) for n, (_, occurrence, code, _) in enumerate(batch)]
        hidden = {f"o{n + 1}": (withheld or {}).get(key) for n, (key, _, _, _) in enumerate(batch)}
        report["calls"] += 1
        try:
            answers = {r["id"]: r for r in validate(call(codex, model, build_prompt(
                group, items, second=True, withheld=set().union(*(v for v in hidden.values() if v))), remaining),
                {item_id for item_id, _, _ in items}, withheld=hidden)}
        except (subprocess.TimeoutExpired, RuntimeError, ValueError, OSError) as exc:
            report["failed_calls"] += 1
            print(f"sdt_triage_codex: {group.rule}: second opinion failed ({str(exc)[:120]})", file=sys.stderr)
            return
        for (item_id, _, _), (key, _, _, result) in zip(items, batch):
            if item_id in answers:
                result["second_opinion"] = answers[item_id]["verdict"]
                memory.setdefault(key, {})["second_opinion"] = answers[item_id]["verdict"]


def find_codex(explicit: str) -> str:
    candidate = explicit or os.environ.get("SDT_CODEX_BIN", "") or "codex"
    return shutil.which(candidate) or ""


def main() -> int:
    ap = argparse.ArgumentParser(description="Optional Codex review of code-security findings (advisory).")
    ap.add_argument("--out", type=Path, required=True, help="triage.json to write (only when Codex ran)")
    ap.add_argument("--sonar-url")
    ap.add_argument("--project-key")
    ap.add_argument("--branch", default="")
    ap.add_argument("--pull-request", default="")
    ap.add_argument("--findings", type=Path, help="SDT findings.json (also supplies scanner evidence for SonarQube)")
    ap.add_argument("--endpoints", type=Path, help="endpoints.json (optional route protection context; defaults to sibling of --findings when present)")
    ap.add_argument("--src-root", type=Path, required=True)
    ap.add_argument("--codex", default="", help="codex binary (default: $SDT_CODEX_BIN, else codex on PATH)")
    ap.add_argument("--model", default=os.environ.get("SDT_CODEX_MODEL", DEFAULT_MODEL))
    ap.add_argument("--per-call-timeout", type=float, default=float(os.environ.get("SDT_CODEX_TIMEOUT", 120)))
    ap.add_argument("--budget", type=float, default=float(os.environ.get("SDT_CODEX_BUDGET", 900)),
                    help="seconds for the whole review")
    ap.add_argument("--max-rules", type=int, default=15)
    ap.add_argument("--max-per-rule", type=int, default=6)
    ap.add_argument("--max-per-endpoint-rule", type=int, default=DEFAULT_MAX_PER_ENDPOINT_RULE,
                    help="max occurrences reviewed per endpoints rule (default %(default)s)")
    ap.add_argument("--max-failures", type=int, default=2, help="stop after this many consecutive failed calls")
    ap.add_argument("--parallel", type=int, default=int(os.environ.get("SDT_CODEX_PARALLEL", DEFAULT_PARALLEL)),
                    help="rules reviewed at a time (default: $SDT_CODEX_PARALLEL, else %(default)s)")
    ap.add_argument("--memory", type=Path, help="file of remembered verdicts (default: $SDT_TRIAGE_MEMORY, else "
                                                "$SDT_STATE_DIR/triage/<project>.json, else ~/.cache/sdt/triage/); "
                                                "unchanged code is not asked again")
    ap.add_argument("--refresh", action="store_true", help="ignore remembered verdicts and ask again")
    ap.add_argument("--confirm", action="store_true", default=os.environ.get("SDT_AI_AUTOCLOSE", "0") == "1",
                    help="second, sceptical review of high-confidence false positives (default: on with SDT_AI_AUTOCLOSE=1)")
    args = ap.parse_args()

    codex = find_codex(args.codex)
    if not codex or os.environ.get("SDT_AI_TRIAGE", "1") == "0":
        print("sdt_triage_codex: Codex not available (or SDT_AI_TRIAGE=0): normal report, no AI review")
        return 0
    try:
        findings = json.loads(args.findings.read_text()) if args.findings else {}
        if args.sonar_url:
            _, found = sdt_to_docx.from_sonar(sdt_to_docx.Sonar(args.sonar_url, os.environ.get("SONAR_TOKEN", "")),
                                              args.project_key, args.branch, args.pull_request)
        elif args.findings:
            found = sdt_to_docx.from_findings(findings, args.src_root)
        else:
            print("sdt_triage_codex: give --sonar-url or --findings", file=sys.stderr)
            return 0
    except (OSError, ValueError, KeyError) as exc:
        print(f"sdt_triage_codex: cannot read findings ({exc}): no AI review", file=sys.stderr)
        return 0
    ep_path = args.endpoints
    if ep_path is None and args.findings:
        sibling = args.findings.parent / "endpoints.json"
        if sibling.is_file():
            ep_path = sibling
    endpoints_by_file = sdt_code_context.load_endpoint_context(ep_path)
    groups = sdt_to_docx.merge(found, None)["code"]
    memory_path = args.memory or default_memory_path(args.project_key or "findings", os.environ)
    memory = {} if args.refresh else load_memory(memory_path)
    report = triage(groups, args.src_root, codex, args.model, per_call_timeout=args.per_call_timeout,
                    budget=args.budget, max_rules=args.max_rules, max_per_rule=args.max_per_rule,
                    max_per_endpoint_rule=args.max_per_endpoint_rule,
                    max_failures=args.max_failures, memory=memory, confirm=args.confirm, findings=findings,
                    parallel=args.parallel, endpoints_by_file=endpoints_by_file)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(redact_tree(report), indent=2) + "\n")
    try:
        save_memory(memory_path, memory)
    except OSError as exc:
        print(f"sdt_triage_codex: verdicts not remembered ({exc})", file=sys.stderr)
    print(f"sdt_triage_codex: {len(report['results'])} occurrences reviewed by {args.model} in {report['calls']} calls "
          f"({report['failed_calls']} failed, {report['remembered']} remembered from earlier scans)"
          f"{'; stopped: ' + report['stopped'] if report['stopped'] else ''}")
    return 0  # advisory: never fails the build


if __name__ == "__main__":
    sys.exit(main())
