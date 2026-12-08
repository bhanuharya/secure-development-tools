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
    full_table = next(t for t in tables if t[0] == ["Where", "Severity", "Abuse Class", "Data", "Description", "What to Check"])
    assert len(full_table) == 11  # header + all 10 items from REVIEW


def test_full_table_lists_all_seven_items_while_pr_summary_keeps_qualifying_top_five(tmp_path):
    # 7 distinct items: 4 high + 2 qualifying medium (6 qualifying -> capped at 5 in summary) + 1 low.
    findings = [
        item("internal/a.go", 10, "Account balance update skips owner check", severity="high",
             abuse_class="bola-idor", data="financial", verified=True,
             verifier_note="Confirmed cross-account balance write."),
        item("internal/b.go", 20, "Admin export skips permission gate", severity="high",
             abuse_class="bfla-authz", data="personal", verified=True),
        item("internal/c.go", 30, "Token reset trusts caller header", severity="high",
             abuse_class="trust-boundary", data="credentials"),
        item("internal/d.go", 40, "Webhook replay check missing", severity="high",
             abuse_class="replay-webhook-otp", data="none"),
        item("internal/e.go", 50, "Tenant filter omitted in report query", severity="medium",
             abuse_class="tenant-isolation", data="internal"),
        item("internal/f.go", 60, "Profile view lacks role check", severity="medium",
             abuse_class="bfla-authz", data="none"),
        item("internal/g.go", 70, "Low severity input remark", severity="low",
             abuse_class="other", data="none"),
    ]
    pr_changes = {"version": 1, "pullRequest": "9", "from": "feature/check", "into": "main",
                  "url": "", "commit": "abc1234", "gate": "OK", "gateConditions": [], "rows": []}
    review = sdt_to_docx.change_review({"model": "example-model", "files_reviewed": [f["path"] for f in findings],
                                        "findings": findings})
    report = sdt_to_docx.Report("orders", "ws/orders", "branch feature/check (pull request 9)", "", "abc1234", "SDT",
                                [], [], [], [], sdt_to_docx.date(2026, 12, 8),
                                change_review=review, pull_request=pr_changes)
    out = tmp_path / "seven.docx"
    sdt_to_docx.write_docx(report, None, out)
    paras, tables = _texts(out)

    cover = {row[0]: row[1] for row in tables[0]}
    assert cover["AI Change Review"] == "5 items to check, not verified"
    pr_meta = {row[0]: row[1] for row in tables[1]}
    assert pr_meta["AI Change Review"] == "5 items to check, not verified (see AI Change Review)"

    summary_table = next(t for t in tables if t[0] == ["No.", "Severity", "Problem", "Data", "Where"])
    assert len(summary_table) == 6  # header + top 5 qualifying items
    assert "Profile view lacks role check" not in "\n".join(" ".join(r) for r in summary_table)
    assert "Low severity input remark" not in "\n".join(" ".join(r) for r in summary_table)

    full_table = next(t for t in tables if t[0] == ["Where", "Severity", "Abuse Class", "Data", "Description", "What to Check"])
    assert len(full_table) == 8  # header + all 7 items
    # Sorted by _change_review_rank: high+credentials first, then high+financial, high+personal, high+none, mediums, low.
    assert [row[0] for row in full_table[1:]] == [
        "internal/c.go:30",
        "internal/a.go:10",
        "internal/b.go:20",
        "internal/d.go:40",
        "internal/e.go:50",
        "internal/f.go:60",
        "internal/g.go:70",
    ]
    # Verifier note and default verified wording appear in What to Check.
    assert "Verified: Confirmed cross-account balance write." in full_table[2][5]
    assert "Verified: a second, sceptical review agreed." in full_table[3][5]
    # Low item appears in the full table with its abuse class and check.
    assert full_table[7][1:4] == ["Low", "Other", "-"]
    assert "Low severity input remark" in full_table[7][4]
    assert "Check for Low severity input remark." in full_table[7][5]


def test_low_and_nonsensitive_medium_appear_in_full_table_not_summary(tmp_path):
    raw = {
        "model": "example-model",
        "files_reviewed": ["internal/calc.go", "internal/util.go"],
        "findings": [
            item("internal/calc.go", 18, "Rounding error on fee display", severity="medium",
                 abuse_class="numeric-integrity", data="internal"),
            item("internal/util.go", 5, "Unused debug branch", severity="low",
                 abuse_class="other", data="none"),
        ],
    }
    review = sdt_to_docx.change_review(raw)
    assert review["items"] == []
    assert len(review["all_items"]) == 2
    out = tmp_path / "low-med.docx"
    sdt_to_docx.write_docx(_report(review), None, out)
    paras, tables = _texts(out)

    assert not any(t[0] == ["No.", "Severity", "Problem", "Data", "Where"] for t in tables)
    full_table = next(t for t in tables if t[0] == ["Where", "Severity", "Abuse Class", "Data", "Description", "What to Check"])
    assert len(full_table) == 3  # header + 2 items
    assert full_table[1][0:4] == ["internal/calc.go:18", "Medium", "Amount or number abuse", "Internal"]
    assert full_table[2][0:4] == ["internal/util.go:5", "Low", "Other", "-"]
    assert "Rounding error on fee display" in full_table[1][4]
    assert "Unused debug branch" in full_table[2][4]


def test_incomplete_review_reports_coverage_gaps_and_never_says_nothing_found(tmp_path):
    raw = {
        "model": "example-model",
        "files_reviewed": ["internal/a.go"],
        "files_over_limit": ["internal/extra1.go", "internal/extra2.go"],
        "files_partial": ["internal/large.go"],
        "failed_calls": 2,
        "stopped": "time budget spent",
        "findings": [],
    }
    review = sdt_to_docx.change_review(raw)
    out = tmp_path / "incomplete.docx"
    sdt_to_docx.write_docx(_report(review), None, out)
    paras, tables = _texts(out)

    cover = {row[0]: row[1] for row in tables[0]}
    assert cover["Coverage Gaps"] == "4 (see Review Notes)"
    assert cover["Coverage Gaps"] != "None found"
    assert cover["AI Change Review"].startswith("Incomplete:")
    assert not cover["AI Change Review"].startswith("Nothing at high severity")

    all_text = "\n".join(paras)
    assert "Nothing to check:" not in all_text
    assert "Incomplete review:" in all_text
    assert "2 changed code files were not read (more than the review's file limit): review them by hand." in all_text
    assert "Only the first part of 1 changed code file was read: internal/large.go." in all_text
    assert "2 model calls failed: affected files were not fully reviewed." in all_text
    assert "The review stopped early (time budget spent): some changed files were not read." in all_text

    # Coverage Gaps bullets under Review Notes -> Coverage.
    cov_idx = paras.index("Coverage")
    cov_text = "\n".join(paras[cov_idx:])
    assert "AI Change Review: 2 changed code files were not read (over the file limit: internal/extra1.go, internal/extra2.go)." in cov_text
    assert "AI Change Review: 1 changed code file was read only in part (internal/large.go)." in cov_text
    assert "AI Change Review: 2 model calls failed; affected files were not fully reviewed." in cov_text
    assert "AI Change Review: review stopped early (time budget spent); remaining files were not read." in cov_text


def test_secret_values_in_ai_change_review_items_are_redacted(tmp_path):
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    fake_pw = "Sup3rS3cr3tPass99!"
    fake_url_pw = "DbS3cr3tVal88!"
    raw = {
        "model": "example-model",
        "files_reviewed": ["config/app.yaml", "internal/client.go"],
        "findings": [
            item(
                "internal/client.go", 14,
                f"Fallback token {fake_aws} embedded in client",
                severity="low", abuse_class="other",
                evidence=f'Sets password = "{fake_pw}" and connects to postgres://svc:{fake_url_pw}@db.internal/app.',
                check=f"Confirm {fake_pw} and {fake_aws} are removed from source.",
                verifier_note=f"Literal {fake_pw} still present in fallback.",
            ),
        ],
    }
    review = sdt_to_docx.change_review(raw)
    serialized = json.dumps(review)
    for secret in (fake_aws, fake_pw, fake_url_pw):
        assert secret not in serialized
    assert "[REDACTED]" in serialized

    out = tmp_path / "redacted.docx"
    sdt_to_docx.write_docx(_report(review), None, out)
    with zipfile.ZipFile(out) as zf:
        xml = zf.read("word/document.xml").decode("utf-8")
    for secret in (fake_aws, fake_pw, fake_url_pw):
        assert secret not in xml
    assert "[REDACTED]" in xml

