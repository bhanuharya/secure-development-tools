"""The AI Change Review section of a pull request's SAST report (sdt_to_docx.change_review and its section).

The change review (sdt_review_diff.py) lists every possible problem it sees; the report shows only the serious
ones, once each, and says where the rest are."""
from __future__ import annotations

import json
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import sdt_to_docx  # noqa: E402

W_NS = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}


def item(path, line, title, severity="high", abuse_class="bola-idor", data="none", confidence="medium", **extra):
    return {"path": path, "line": line, "title": title, "severity": severity, "confidence": confidence,
            "abuse_class": abuse_class, "data_exposed": data, "evidence": f"Evidence for {title}.",
            "check": f"Check for {title}.", "fix": f"Fix for {title}.",
            "attack_scenario": f"Attack for {title}.", **extra}


HANDLER = "internal/http/handler/orders.go"
SERVICE = "internal/service/orders.go"
PARTIAL = "internal/service/summaries.go"

REVIEW = {
    "model": "example-model", "reasoning": "low", "files_partial": [PARTIAL],
    "files_reviewed": [HANDLER, SERVICE, PARTIAL, "internal/search.go", "internal/auth.go"],
    "files_over_limit": ["internal/extra.go"], "stopped": "",
    "findings": [
        # The same missing owner check, flagged in the handler and in the service it calls: one item.
        item(HANDLER, 40, "Order history lookup lacks account-level authorization", data="financial"),
        item(SERVICE, 44, "Order history lookup uses an account number without a service-level access check",
             data="financial"),
        item("internal/search.go", 25, "Search filter can bypass request-key scoping", abuse_class="injection-or-ssrf",
             confidence="high"),
        # From a file the review read only in part: left out.
        item(PARTIAL, 148, "Request header overrides the employee scope for summaries", confidence="high"),
        item(PARTIAL, 215, "Area-manager match grants client report details", severity="medium",
             abuse_class="bfla-authz", data="personal"),
        # Medium, not about access control or sensitive data: left out (two of them, one problem).
        item("internal/auth.go", 243, "Impersonation accepts an unverified target identity on a cache miss",
             severity="medium", abuse_class="trust-boundary"),
        item("internal/auth.go", 160, "Impersonation accepts targets without a session", severity="medium",
             abuse_class="trust-boundary"),
        # Medium about access control, and medium about personal data: shown.
        item("internal/http/handler/team.go", 235, "Team report lookup no longer enforces employee scope",
             severity="medium", confidence="high"),
        item("internal/export.go", 12, "Export writes customer contact details to the log", severity="medium",
             abuse_class="other", data="personal"),
        item("internal/util.go", 3, "Low severity remark", severity="low"),
    ],
}


def test_report_shows_serious_items_once_each_and_counts_the_rest():
    shown = sdt_to_docx.change_review(REVIEW)
    assert [(f["path"], f["line"]) for f in shown["items"]] == [
        (HANDLER, 40),                          # high, financial data, access control
        ("internal/search.go", 25),             # high
        ("internal/export.go", 12),             # medium, personal data
        ("internal/http/handler/team.go", 235),  # medium, access control
    ]
    assert shown["items"][0]["also_at"] == [f"{SERVICE}:44"]
    assert (shown["total"], shown["duplicates"], shown["lower"], shown["partly"], shown["over_cap"]) == (10, 1, 3, 2, 0)
    assert shown["files_read"] == 5 and shown["over_limit"] == 1 and shown["model"] == "example-model"


def test_report_shows_at_most_five_items_most_severe_first():
    titles = ["Refund endpoint skips role check", "Export route open without login", "Admin panel reachable by staff",
              "Webhook handler trusts caller header", "Coupon apply needs no session", "Payout approval lacks permission",
              "Profile update ignores tenant", "Report download unauthenticated"]
    many = {"findings": [item(f"internal/f{n}.go", n, title, severity="medium" if n % 2 else "high",
                              abuse_class="bfla-authz") for n, title in enumerate(titles, 1)]}
    shown = sdt_to_docx.change_review(many)
    assert len(shown["items"]) == 5 and shown["over_cap"] == 3
    assert [f["severity"] for f in shown["items"]] == ["high"] * 4 + ["medium"]


def test_model_dashes_become_plain_hyphens():
    shown = sdt_to_docx.change_review({"findings": [item("a.go", 1, "Lookup \u2014 no owner check",
                                                         evidence="Lines 521\u2013525 take the id.")]})
    assert shown["items"][0]["title"] == "Lookup - no owner check"
    assert shown["items"][0]["evidence"] == "Lines 521-525 take the id."


def test_same_problem_needs_the_same_kind_of_abuse():
    a = item(HANDLER, 40, "Order history lookup lacks authorization")
    assert sdt_to_docx.same_problem(a, item(SERVICE, 9, "Order history lookup skips the owner check"))
    assert sdt_to_docx.same_problem(a, item(HANDLER, 40, "Something else entirely"))  # same place
    assert not sdt_to_docx.same_problem(a, item(SERVICE, 9, "Order history lookup lacks authorization",
                                                abuse_class="injection-or-ssrf"))
    assert not sdt_to_docx.same_problem(a, item(SERVICE, 9, "Team report lookup no longer enforces scope"))


def test_unreadable_or_missing_review_gives_no_section(tmp_path):
    assert sdt_to_docx.load_change_review(None) is None
    assert sdt_to_docx.load_change_review(tmp_path / "missing.json") is None
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert sdt_to_docx.load_change_review(bad) is None
    good = tmp_path / "ai-change-review.json"
    good.write_text(json.dumps(REVIEW))
    assert len(sdt_to_docx.load_change_review(good)["items"]) == 4


def _texts(path: Path) -> tuple[list[str], list[list[list[str]]]]:
    with zipfile.ZipFile(path) as zf:
        body = ET.fromstring(zf.read("word/document.xml")).find("w:body", W_NS)
    paras = ["".join(p.itertext()) for p in body.findall("w:p", W_NS)]
    tables = [[["".join(tc.itertext()).strip() for tc in tr.findall("w:tc", W_NS)] for tr in tbl.findall("w:tr", W_NS)]
              for tbl in body.findall("w:tbl", W_NS)]
    return paras, tables


def _report(change_review=None) -> sdt_to_docx.Report:
    return sdt_to_docx.Report("orders", "ws/orders", "pull request 7", "", "abc1234", "SDT", [], [], [], [],
                              sdt_to_docx.date(2026, 12, 2), change_review=change_review)


def test_pull_request_report_has_the_section_after_fix_first(tmp_path):
    out = tmp_path / "pr.docx"
    sdt_to_docx.write_docx(_report(sdt_to_docx.change_review(REVIEW)), None, out)
    paras, tables = _texts(out)
    cover = {row[0]: row[1] for row in tables[0]}
    assert cover["AI Change Review"] == "4 items to check, not verified"
    assert any(p.startswith("AI change review of the changed lines: 4 items to check") for p in paras)
    assert "AI Change Review" in paras[paras.index("Contents"):paras.index("Contents") + 4]
    fix_first = max(i for i, p in enumerate(paras) if p == "Fix First")
    section = paras.index("AI Change Review", fix_first)
    code = paras.index("1. Code Security", section)  # the heading, not the Contents entry
    rows = next(t for t in tables if t[0] == ["No.", "Severity", "Problem", "Data", "Where"])
    assert rows[1] == ["1", "High", "Order history lookup lacks account-level authorization", "Financial",
                       f"{HANDLER}:40"]
    assert rows[3][1:4] == ["Medium", "Export writes customer contact details to the log", "Personal"]
    text = "\n".join(paras[section:code])
    assert "These items are not verified" in text and "Model example-model (reasoning low), 5 changed files read." in text
    assert f"Also at: {SERVICE}:44" in text and "Check: Check for Order history lookup" in text
    assert ("The review listed 10 items: 4 shown, 1 duplicate merged under Also at, 3 at lower severity, "
            "2 from files the review read only in part.") in text
    assert "ai-change-review.md" in text and "1 changed code file was not read (more than the review's file limit): review it by hand." in text
    assert "Area-manager match" not in text and "Impersonation" not in text


def test_review_with_nothing_serious_says_so_and_branch_reports_have_no_section(tmp_path):
    quiet = sdt_to_docx.change_review({"files_reviewed": ["a.ts"], "findings": [item("a.ts", 1, "Minor", "low")]})
    out = tmp_path / "quiet.docx"
    sdt_to_docx.write_docx(_report(quiet), None, out)
    paras, tables = _texts(out)
    assert {row[0]: row[1] for row in tables[0]}["AI Change Review"].startswith("Nothing at high severity")
    assert any(p.startswith("Nothing to check: the review found no problem at high severity") for p in paras)
    out = tmp_path / "branch.docx"
    sdt_to_docx.write_docx(_report(None), None, out)
    paras, tables = _texts(out)
    assert "AI Change Review" not in paras and "AI Change Review" not in {row[0] for row in tables[0]}


def test_branch_review_is_called_ai_code_review(tmp_path):
    review = sdt_to_docx.change_review({**REVIEW, "mode": "branch"})
    out = tmp_path / "branch-ai.docx"
    report = sdt_to_docx.Report("orders", "ws/orders", "branch dev", "", "abc1234", "SDT", [], [], [], [],
                                sdt_to_docx.date(2026, 12, 2), change_review=review)
    sdt_to_docx.write_docx(report, None, out)
    paras, tables = _texts(out)
    assert {row[0]: row[1] for row in tables[0]}["AI Code Review"] == "4 items to check, not verified"
    assert any(p.startswith("AI code review of the branch: 4 items to check") for p in paras)
    assert "AI Change Review" not in paras
    section = paras.index("AI Code Review", max(i for i, p in enumerate(paras) if p == "Fix First"))
    text = "\n".join(paras[section:paras.index("1. Code Security", section)])
    assert "read the code of this branch, highest-risk files first," in text
    assert "5 code files read." in text and "1 code file was not read" in text
