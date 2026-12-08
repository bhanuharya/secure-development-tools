"""A web framework whose routes the endpoint inventory does not read is a coverage gap in the report."""

import json
import subprocess
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import sdt_to_docx  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def inventory(tmp_path: Path, unsupported: list[str]) -> Path:
    path = tmp_path / "endpoints.json"
    path.write_text(json.dumps({"schema": "sdt-endpoints/v1", "root": ".", "routes": [], "summary": {},
                                **({"unsupported": unsupported} if unsupported else {})}))
    return path


def test_each_unsupported_framework_is_a_coverage_gap(tmp_path):
    inv = sdt_to_docx.load_endpoints(inventory(tmp_path, ["axum (Rust): src/main.rs and 2 other files", "Rocket (Rust): api/lib.rs"]))
    assert inv.coverage_gaps() == [
        "Endpoints: axum (Rust) routes are not read (src/main.rs and 2 other files), so the Endpoints section "
        "and the route checks do not cover them.",
        "Endpoints: Rocket (Rust) routes are not read (api/lib.rs), so the Endpoints section and the route "
        "checks do not cover them."]
    section = "".join(sdt_to_docx.endpoints_section(inv))
    assert "Not read: axum (Rust): src/main.rs and 2 other files; Rocket (Rust): api/lib.rs." in section


def test_an_inventory_without_the_field_has_no_gap(tmp_path):
    inv = sdt_to_docx.load_endpoints(inventory(tmp_path, []))
    assert inv.unsupported == [] and inv.coverage_gaps() == []
    assert "Not read:" not in "".join(sdt_to_docx.endpoints_section(inv))


def test_the_report_counts_the_gap_on_the_cover(tmp_path):
    findings = tmp_path / "findings.json"
    findings.write_text(json.dumps({"schemaVersion": "secure-dev/v1alpha1", "status": "completed", "findings": []}))
    inventory(tmp_path, ["axum (Rust): src/main.rs"])
    out = tmp_path / "report.docx"
    subprocess.run([sys.executable, str(ROOT / "tools" / "sdt_to_docx.py"), "--findings", str(findings),
                    "--project-name", "demo", "--out", str(out)], check=True, capture_output=True)
    text = zipfile.ZipFile(out).read("word/document.xml").decode()
    assert "1 (see Review Notes)" in text
    assert "Endpoints: axum (Rust) routes are not read (src/main.rs)" in text
