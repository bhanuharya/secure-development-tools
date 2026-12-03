"""One report per pull request: the report of its whole source branch starts with what the pull request adds.

The pull request's own report writes pull-request-changes.json (sdt_to_docx --changes-out); the source branch's
report reads it (--pull-request-changes) and shows it first as a Pull Request section (reports.sh, sdtScan)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import sdt_to_docx  # noqa: E402

REPORTS = ROOT / "integrations" / "jenkins" / "resources" / "sdt" / "reports.sh"
W_NS = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
PR_URL = "https://bitbucket.org/ws/shop/pull-requests/42"


def _texts(path: Path) -> tuple[list[str], list[list[list[str]]]]:
    with zipfile.ZipFile(path) as zf:
        body = ET.fromstring(zf.read("word/document.xml")).find("w:body", W_NS)
    paras = ["".join(p.itertext()) for p in body.findall("w:p", W_NS)]
    tables = [[["".join(tc.itertext()).strip() for tc in tr.findall("w:tc", W_NS)] for tr in tbl.findall("w:tr", W_NS)]
              for tbl in body.findall("w:tbl", W_NS)]
    return paras, tables


def _pull_request_report() -> sdt_to_docx.Report:
    code = [sdt_to_docx.Group("go:S2077", "SQL query built with string formatting", "Vulnerability", "High",
                              occurrences=[sdt_to_docx.Occurrence("internal/repo.go", 38,
                                                                  "query built from request input", "Open", "")])]
    secrets = [sdt_to_docx.SecretRow("generic-api-key", "config/app.env", 3, "abc1234", "Current code", "High",
                                     match="PAYMENT_API_KEY")]
    packages = [sdt_to_docx.DependencyRow("golang.org/x/net", "0.1.0", "go.mod", fixed={"CVE-2026-0001": "0.2.0"},
                                          advisories={"CVE-2026-0001": "High"})]
    config = [sdt_to_docx.ConfigRow("DS-0002", "Dockerfile", 1, "Specify at least 1 USER command", "High")]
    return sdt_to_docx.Report("shop", "ws/shop", "pull request 42", PR_URL, "abc1234", "SDT", code, secrets,
                              packages, config, sdt_to_docx.date(2026, 12, 3))


def _branch_report(changes: dict | None) -> sdt_to_docx.Report:
    return sdt_to_docx.Report("shop", "ws/shop", "branch feature/pay (pull request 42)", "", "abc1234", "SDT",
                              [], [], [], [], sdt_to_docx.date(2026, 12, 3),
                              source_base="https://bitbucket.org/ws/shop/src/abc1234", pull_request=changes)


def test_pull_request_changes_list_what_it_adds_without_code_or_values(tmp_path):
    gate = tmp_path / "quality-gate.txt"
    gate.write_text("ERROR\nnew_vulnerabilities ERROR 1\n", encoding="utf-8")
    changes = sdt_to_docx.pull_request_changes(_pull_request_report(), None, "42", "feature/pay", "main", PR_URL, gate)
    assert {k: changes[k] for k in ("version", "pullRequest", "from", "into", "url", "commit", "gate")} == {
        "version": 1, "pullRequest": "42", "from": "feature/pay", "into": "main", "url": PR_URL, "commit": "abc1234",
        "gate": "ERROR"}
    assert changes["gateConditions"] == ["new_vulnerabilities ERROR 1"]
    rows = changes["rows"]
    assert {r["category"] for r in rows} == {"code", "secret", "dependency", "configuration"}
    assert [r["priority"] for r in rows] == sorted(r["priority"] for r in rows)  # most urgent first
    by = {r["category"]: r for r in rows}
    assert by["code"]["finding"] == "SQL query built with string formatting [S2077]"
    assert (by["code"]["path"], by["code"]["line"]) == ("internal/repo.go", 38)
    assert by["secret"]["finding"] == "Secret (generic-api-key), current code"
    assert by["dependency"]["finding"] == "golang.org/x/net 0.1.0: CVE-2026-0001; upgrade to 0.2.0"
    assert by["configuration"]["finding"] == "DS-0002"
    text = json.dumps(changes)
    assert "PAYMENT_API_KEY" not in text and "request input" not in text and "USER command" not in text


def test_source_branch_report_starts_with_what_the_pull_request_adds(tmp_path):
    changes = {"version": 1, "pullRequest": "42", "from": "feature/pay", "into": "main", "url": PR_URL,
               "commit": "abc1234", "gate": "ERROR", "gateConditions": ["new_vulnerabilities ERROR 1"],
               "rows": [{"category": "secret", "priority": "P1", "severity": "High",
                         "finding": "Secret (generic-api-key), current code", "path": "config/app.env", "line": 3},
                        {"category": "code", "priority": "P2", "severity": "High",
                         "finding": "SQL query built with string formatting [S2077]", "path": "internal/repo.go",
                         "line": 38}]}
    out = tmp_path / "combined.docx"
    sdt_to_docx.write_docx(_branch_report(changes), None, out)
    paras, tables = _texts(out)
    cover = {row[0]: row[1] for row in tables[0]}
    assert cover["Pull Request"] == "#42 adds 2 findings (P1 1, P2 1); quality gate failed"
    # First after the cover, before the whole branch; listed in Contents before Fix First.
    section = paras.index("Pull Request #42")
    assert section < paras.index("Executive Summary")
    contents = paras.index("Contents")
    assert paras.index("Pull Request #42", contents) < paras.index("Fix First", contents)
    assert "Pull request #42 merges feature/pay into main. This section lists only what the pull request adds " \
           "against main." in paras[section + 1]
    meta = {row[0]: row[1] for row in tables[1]}
    assert meta == {"Pull Request": "#42: feature/pay into main", "New Findings": "2 (P1 1, P2 1)",
                    "Quality Gate": "Failed: new_vulnerabilities ERROR 1"}
    rows = next(t for t in tables if t[0] == ["No.", "Priority", "Category", "Finding", "Where"])
    assert rows[1:] == [["1", "P1", "Secret", "Secret (generic-api-key), current code", "config/app.env:3"],
                        ["2", "P2", "Code", "SQL query built with string formatting [S2077]", "internal/repo.go:38"]]
    with zipfile.ZipFile(out) as zf:
        rels = zf.read("word/_rels/document.xml.rels").decode()
        document = zf.read("word/document.xml").decode()
    assert f'Id="rIdPullRequest" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" ' \
           f'Target="{PR_URL}"' in rels and 'r:id="rIdPullRequest"' in document
    assert "https://bitbucket.org/ws/shop/src/abc1234/internal/repo.go#lines-38" in rels


def test_pull_request_that_adds_nothing_says_so(tmp_path):
    changes = {"version": 1, "pullRequest": "42", "from": "feature/pay", "into": "main", "url": "", "commit": "abc",
               "gate": "OK", "gateConditions": [], "rows": []}
    out = tmp_path / "quiet.docx"
    sdt_to_docx.write_docx(_branch_report(changes), None, out)
    paras, tables = _texts(out)
    assert {row[0]: row[1] for row in tables[0]}["Pull Request"] == "#42 adds no findings; quality gate passed"
    assert "The pull request adds no findings." in paras
    assert not any(t[0] == ["No.", "Priority", "Category", "Finding", "Where"] for t in tables)
    out = tmp_path / "branch.docx"
    sdt_to_docx.write_docx(_branch_report(None), None, out)
    paras, tables = _texts(out)
    assert not any(p.startswith("Pull Request #") for p in paras) and "Pull Request" not in {r[0] for r in tables[0]}


def test_unusable_changes_file_gives_a_plain_branch_report(tmp_path):
    assert sdt_to_docx.load_pull_request_changes(None) is None
    assert sdt_to_docx.load_pull_request_changes(tmp_path / "missing.json") is None
    bad = tmp_path / "bad.json"
    for text in ("{", '{"version": 2, "pullRequest": "1", "rows": []}', '{"version": 1, "rows": []}',
                 '{"version": 1, "pullRequest": "1", "rows": {}}'):
        bad.write_text(text, encoding="utf-8")
        assert sdt_to_docx.load_pull_request_changes(bad) is None
    bad.write_text('{"version": 1, "pullRequest": "1", "rows": []}', encoding="utf-8")
    assert sdt_to_docx.load_pull_request_changes(bad)["pullRequest"] == "1"


def test_command_line_hands_the_changes_from_the_pull_request_report_to_the_branch_report(tmp_path):
    finding = {"rule": {"id": "sdt.go.string-formatted-query", "name": "SQL query built with string formatting"},
               "scanner": {"adapter": "opengrep"}, "category": "sast", "severity": {"canonical": "medium"},
               "message": "query built with fmt.Sprintf", "location": {"path": "internal/repo.go", "startLine": 38}}
    (tmp_path / "new.json").write_text(json.dumps({"findings": [finding]}), encoding="utf-8")
    (tmp_path / "branch.json").write_text(json.dumps({"findings": [finding, {**finding, "location": {
        "path": "internal/old.go", "startLine": 7}}]}), encoding="utf-8")
    tool = [sys.executable, str(ROOT / "tools" / "sdt_to_docx.py"), "--repository", "ws/shop", "--project-name", "shop",
            "--commit", "abc1234"]
    changes = tmp_path / "pull-request-changes.json"
    subprocess.run([*tool, "--findings", str(tmp_path / "new.json"), "--pull-request", "42", "--scope-url", PR_URL,
                    "--changes-out", str(changes), "--pull-request-from", "feature/pay", "--pull-request-into", "main",
                    "--out", str(tmp_path / "pr.docx")], check=True, capture_output=True)
    rows = json.loads(changes.read_text())["rows"]
    assert [(r["path"], r["line"]) for r in rows] == [("internal/repo.go", 38)]
    subprocess.run([*tool, "--findings", str(tmp_path / "branch.json"), "--pull-request-changes", str(changes),
                    "--out", str(tmp_path / "combined.docx")], check=True, capture_output=True)
    paras, tables = _texts(tmp_path / "combined.docx")
    cover = {row[0]: row[1] for row in tables[0]}
    assert cover["Scope"] == "branch feature/pay (pull request 42)"
    assert cover["Pull Request"] == "#42 adds 1 finding (P3 1); quality gate not completed"
    assert cover["Total Findings"].startswith("2 (code 2")  # the whole branch below


# Stands in for python3 in reports.sh: records each call and writes the --out file the real command would write.
FAKE_PYTHON = """#!/usr/bin/env bash
printf '%s\\n' "$*" >> "$CALLS"
args=("$@")
for i in "${!args[@]}"; do
  [ "${args[$i]}" = --out ] && printf 'docx' > "${args[$((i + 1))]}"
done
exit 0
"""


def _reports(tmp_path: Path, out: Path, **env) -> tuple[subprocess.CompletedProcess, str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    (bin_dir / "python3").write_text(FAKE_PYTHON, encoding="utf-8")
    (bin_dir / "python3").chmod(0o755)
    src = tmp_path / "src"
    src.mkdir(exist_ok=True)
    (out / "sdt").mkdir(parents=True, exist_ok=True)
    (out / "sdt" / "findings.json").write_text('{"findings": []}\n', encoding="utf-8")
    (out / "sdt" / "run-manifest.json").write_text('{"tasks": []}\n', encoding="utf-8")
    calls = tmp_path / "calls.log"
    calls.unlink(missing_ok=True)
    done = subprocess.run(["bash", str(REPORTS)], capture_output=True, text=True, check=False,
                          env={"PATH": f"{bin_dir}:{os.environ['PATH']}", "CALLS": str(calls), "SRC": str(src),
                               "OUT": str(out), "REPO_SLUG": "shop", "WORKSPACE_NAME": "ws", "SDT_HOME": str(ROOT),
                               **env})
    report = [line for line in (calls.read_text() if calls.exists() else "").splitlines() if "sdt_to_docx.py" in line]
    assert done.returncode == 0 and len(report) == 1, done.stdout + done.stderr
    return done, report[0]


def test_pull_request_scan_writes_its_changes_for_the_source_branch_report(tmp_path):
    out = tmp_path / "out"
    _done, call = _reports(tmp_path, out, PR_ID="42", PR_BRANCH="feature/pay", PR_BASE="main")
    assert f"--changes-out {out}/pull-request-changes.json --pull-request-from feature/pay --pull-request-into main " \
           f"--quality-gate {out}/quality-gate.txt" in call
    assert "--pull-request 42" in call and "--pull-request-changes" not in call


def test_source_branch_scan_of_a_pull_request_is_the_pull_requests_report(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / "pull-request-changes.json").write_text('{"version": 1}\n', encoding="utf-8")
    (out / "ai-change-review.json").write_text('{"findings": []}\n', encoding="utf-8")
    source = out / "source-branch"
    _done, call = _reports(tmp_path, source, BRANCH="feature/pay", SDT_PR_CHANGES=str(out / "pull-request-changes.json"),
                           SDT_PR_REPORT_ID="42")
    assert f"--pull-request-changes {out}/pull-request-changes.json" in call
    assert f"--ai-change-review {out}/ai-change-review.json" in call  # the pull request's own diff review
    assert f"--out {source}/SAST Report - shop - PR 42 - " in call
    assert "--changes-out" not in call and "--pull-request 42" not in call

    # The pull request's report failed, or one report is turned off: a plain source branch report.
    (out / "pull-request-changes.json").unlink()
    _done, call = _reports(tmp_path, source, BRANCH="feature/pay", SDT_PR_CHANGES=str(out / "pull-request-changes.json"),
                           SDT_PR_REPORT_ID="42")
    assert "--pull-request-changes" not in call and "--ai-change-review" not in call and " - PR 42 - " not in call
    _done, call = _reports(tmp_path, source, BRANCH="feature/pay")
    assert "--pull-request-changes" not in call and " - PR " not in call
