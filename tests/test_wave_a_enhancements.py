"""Tests for Wave A enhancements: Trivy dev/CVSS/relationship prioritization and Codex triage context."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))

import sdt_code_context  # noqa: E402
import sdt_priority  # noqa: E402
import sdt_to_docx  # noqa: E402
import sdt_triage_codex  # noqa: E402
import sdt_upgrades  # noqa: E402


def test_priority_lowers_dev_dependency_unless_imported_by_shipped_code():
    prod = sdt_priority.dependency("High", "Unknown", "package-lock.json", dev=False)
    dev_unknown = sdt_priority.dependency("High", "Unknown", "package-lock.json", dev=True)
    dev_imported = sdt_priority.dependency("High", "Yes", "package-lock.json", dev=True)
    test_manifest = sdt_priority.dependency("High", "Unknown", "tests/package-lock.json", dev=True)

    assert prod.level == "P2"
    assert dev_unknown.level == "P3"
    assert "development or test dependency" in dev_unknown.why
    # Static reachability proving shipped code imports it overrides Trivy's dev flag.
    assert dev_imported.level == "P2"
    assert "development or test dependency" not in dev_imported.why
    # Test-folder manifest already lowers via manifest location; do not double-count.
    assert test_manifest.level == "P3"
    assert "manifest of a test or example" in test_manifest.why
    assert "development or test dependency" not in test_manifest.why


def test_from_findings_and_upgrades_preserve_trivy_metadata():
    doc = {
        "findings": [
            {
                "scanner": {"adapter": "trivy-fs"},
                "category": "dependency-vulnerability",
                "rule": {"id": "CVE-2026-1001"},
                "severity": {"canonical": "high"},
                "artifact": {
                    "package": "jest",
                    "installedVersion": "29.0.0",
                    "fixedVersion": "29.7.0",
                    "target": "package-lock.json",
                },
                "reachability": {"state": "unknown"},
                "metadata": {
                    "devDependency": True,
                    "dependencyRelationship": "direct",
                    "cvssScore": 7.5,
                },
            },
            {
                "scanner": {"adapter": "trivy-fs"},
                "category": "dependency-vulnerability",
                "rule": {"id": "CVE-2026-1002"},
                "severity": {"canonical": "high"},
                "artifact": {
                    "package": "axios",
                    "installedVersion": "1.6.0",
                    "fixedVersion": "1.7.0",
                    "target": "go.mod",
                },
                "reachability": {"state": "reachable"},
                "metadata": {
                    "devDependency": False,
                    "dependencyRelationship": "direct",
                    "cvssScore": 8.6,
                },
            },
        ]
    }
    found = sdt_to_docx.from_findings(doc)
    by_pkg = {r.package: r for r in found["dependency"]}
    assert by_pkg["jest"].dev is True
    assert by_pkg["jest"].relationship == "direct"
    assert by_pkg["jest"].cvss == 7.5
    assert by_pkg["axios"].dev is False
    assert by_pkg["axios"].cvss == 8.6

    actions = sdt_upgrades.group_upgrades(found["dependency"])
    by_manifest = {a.manifest: a for a in actions}
    assert by_manifest["package-lock.json"].priority.level == "P3"
    assert "development or test dependency" in by_manifest["package-lock.json"].priority.why
    assert by_manifest["go.mod"].priority.level == "P2"


def test_consolidate_merges_dev_flag_conservatively():
    dev_row = sdt_to_docx.DependencyRow("pkg", "1.0.0", "package-lock.json", advisories={"CVE-1": "High"}, dev=True, relationship="indirect", cvss=6.5)
    prod_row = sdt_to_docx.DependencyRow("pkg", "1.0.0", "package-lock.json", advisories={"CVE-2": "High"}, dev=False, relationship="direct", cvss=8.2)
    merged = sdt_to_docx.consolidate([dev_row, prod_row])
    assert len(merged) == 1
    assert merged[0].dev is False
    assert merged[0].relationship == "direct"
    assert merged[0].cvss == 8.2


def test_triage_includes_route_and_1hop_callee_context_and_invalidates_memory(tmp_path):
    src = tmp_path / "src"
    (src / "api").mkdir(parents=True)
    (src / "api" / "orders.py").write_text(
        "from helpers import sanitize_order_id\n\n"
        "def get_order(raw_id):\n"
        "    safe_id = sanitize_order_id(raw_id)\n"
        "    return db.execute(f'SELECT * FROM orders WHERE id = {safe_id}')\n"
    )
    (src / "api" / "helpers.py").write_text(
        "import re\n\n"
        "def sanitize_order_id(val):\n"
        "    if not re.fullmatch(r'[0-9]+', val):\n"
        "        raise ValueError('bad id')\n"
        "    return val\n"
    )
    ep_file = tmp_path / "endpoints.json"
    ep_file.write_text(json.dumps({
        "routes": [{
            "method": "GET",
            "path": "/api/orders/{id}",
            "protection": "authenticated",
            "roles": ["TRADER"],
            "handler": "get_order",
            "file": "api/orders.py",
            "line": 3,
        }]
    }))
    routes = sdt_code_context.load_endpoint_context(ep_file)
    group = sdt_to_docx.Group(
        "opengrep:scp.python.sqli", "SQL injection", "Finding", "High",
        ["SQL built from string"], ["Use parameterised queries"],
        [sdt_to_docx.Occurrence("api/orders.py", 5, "SQL string", "Not reviewed", "")],
    )
    prompts: list[str] = []

    def fake_codex(_bin, _model, prompt, _timeout):
        prompts.append(prompt)
        return {
            "results": [{
                "id": "o1",
                "verdict": "likely_false_positive",
                "confidence": "high",
                "reason": "sanitize_order_id restricts val to digits only.",
                "check": "confirm regex in helpers.py",
                "suggested_fix": "validated digits only",
                "impact": "",
                "fix_steps": [],
                "fix_example": "",
                "verify_fix": "",
            }]
        }

    memory: dict = {}
    res1 = sdt_triage_codex.triage(
        [group], src, "codex", "gpt-6.1-sol",
        per_call_timeout=30, budget=120, max_rules=5, max_per_rule=5, max_failures=2,
        call=fake_codex, memory=memory, endpoints_by_file=routes,
    )
    assert res1["calls"] == 1
    assert len(prompts) == 1
    assert "GET /api/orders/{id}" in prompts[0]
    assert "protection=authenticated" in prompts[0]
    assert "def sanitize_order_id(val):" in prompts[0]
    assert "api/helpers.py (sanitize_order_id)" in prompts[0]

    # Same routes + helper -> answered from memory (0 calls).
    res2 = sdt_triage_codex.triage(
        [group], src, "codex", "gpt-6.1-sol",
        per_call_timeout=30, budget=120, max_rules=5, max_per_rule=5, max_failures=2,
        call=fake_codex, memory=memory, endpoints_by_file=routes,
    )
    assert res2["calls"] == 0 and res2["remembered"] == 1

    # Route protection downgraded to public -> memory key changes -> re-reviewed.
    routes["api/orders.py"][0]["protection"] = "public"
    res3 = sdt_triage_codex.triage(
        [group], src, "codex", "gpt-6.1-sol",
        per_call_timeout=30, budget=120, max_rules=5, max_per_rule=5, max_failures=2,
        call=fake_codex, memory=memory, endpoints_by_file=routes,
    )
    assert res3["calls"] == 1 and "protection=public" in prompts[-1]


def test_dev_dependency_with_unreachable_gets_one_lowering_step_leaving_room_for_internal():
    ctx_unknown = sdt_priority.Context()
    ctx_internal = sdt_priority.Context("internal")

    dev_no = sdt_priority.dependency("High", "No", "package-lock.json", ctx=ctx_unknown, dev=True)
    assert len(dev_no.steps) == 1
    assert dev_no.level == "P3"
    assert "not imported by the code" in dev_no.why
    assert "development or test dependency" not in dev_no.why

    # Because only one lowering step was consumed by unreachable, the internal-service step still applies.
    dev_no_internal = sdt_priority.dependency("High", "No", "package-lock.json", ctx=ctx_internal, dev=True)
    assert len(dev_no_internal.steps) == 2
    assert dev_no_internal.level == "P4"
    assert "not imported by the code" in dev_no_internal.why
    assert "internal service" in dev_no_internal.why
    assert "development or test dependency" not in dev_no_internal.why


def test_triage_reuses_old_format_memory_entry_and_migrates_to_new_key(tmp_path):
    src = tmp_path / "src"
    (src / "api").mkdir(parents=True)
    (src / "api" / "orders.py").write_text(
        "from helpers import sanitize_order_id\n\n"
        "def get_order(raw_id):\n"
        "    safe_id = sanitize_order_id(raw_id)\n"
        "    return db.execute(f'SELECT * FROM orders WHERE id = {safe_id}')\n"
    )
    (src / "api" / "helpers.py").write_text(
        "def sanitize_order_id(val):\n"
        "    return str(int(val))\n"
    )
    ep_file = tmp_path / "endpoints.json"
    ep_file.write_text(json.dumps({
        "routes": [{
            "method": "GET",
            "path": "/api/orders/{id}",
            "protection": "authenticated",
            "handler": "get_order",
            "file": "api/orders.py",
            "line": 3,
        }]
    }))
    routes = sdt_code_context.load_endpoint_context(ep_file)
    occ = sdt_to_docx.Occurrence("api/orders.py", 5, "SQL string", "Not reviewed", "")
    group = sdt_to_docx.Group(
        "opengrep:scp.python.sqli", "SQL injection", "Finding", "High",
        ["SQL built from string"], ["Use parameterised queries"], [occ],
    )

    # Seed memory with the old-format key (code + evidence only, before route_and_callee_context).
    old_code = sdt_triage_codex.context(src, occ, False, set())
    old_key = sdt_triage_codex.memory_key("gpt-6.1-sol", group.rule, occ.path, old_code)
    new_code = old_code + sdt_triage_codex.route_and_callee_context(src, occ, old_code, routes)
    new_key = sdt_triage_codex.memory_key("gpt-6.1-sol", group.rule, occ.path, new_code)
    assert new_key != old_key

    saved_verdict = {
        "verdict": "likely_false_positive",
        "confidence": "high",
        "reason": "Previously reviewed safe.",
        "check": "confirm helper",
        "suggested_fix": "validated int",
        "impact": "",
        "fix_steps": [],
        "fix_example": "",
        "verify_fix": "",
    }
    memory = {old_key: dict(saved_verdict)}
    calls: list[str] = []

    def fail_if_called(_bin, _model, prompt, _timeout):
        calls.append(prompt)
        raise AssertionError("Codex must not be called when old-format memory entry matches")

    res = sdt_triage_codex.triage(
        [group], src, "codex", "gpt-6.1-sol",
        per_call_timeout=30, budget=120, max_rules=5, max_per_rule=5, max_failures=2,
        call=fail_if_called, memory=memory, endpoints_by_file=routes,
    )
    assert calls == []
    assert res["calls"] == 0
    assert res["remembered"] == 1
    assert len(res["results"]) == 1
    assert res["results"][0]["reason"] == "Previously reviewed safe."
    assert res["results"][0]["remembered"] is True
    assert new_key in memory
    assert old_key not in memory


def test_how_priority_is_set_mentions_dev_dependency_lowering(tmp_path):
    import zipfile
    from xml.etree import ElementTree

    lines = sdt_priority.rules_text(sdt_priority.Context())
    dep_line = next(line for line in lines if line.startswith("Dependencies:"))
    expected = "development or test dependency that the code is not shown to import"
    assert expected in dep_line

    out = tmp_path / "report.docx"
    report = sdt_to_docx.Report(
        "app", "example/app", "branch main", "", "abc1234",
        "OpenGrep + Gitleaks + Trivy", [], [], [], [],
        sdt_to_docx.date(2026, 12, 8),
    )
    sdt_to_docx.write_docx(report, None, out, logo=None)
    with zipfile.ZipFile(out) as archive:
        root = ElementTree.fromstring(archive.read("word/document.xml"))
    text = "".join(node.text or "" for node in root.iter("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}t"))
    assert "How Priority Is Set" in text
    assert expected in text[text.rindex("How Priority Is Set"):]

