"""An example file that holds a real credential: the same value as a configuration file, now or in history."""

import hashlib
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import sdt_to_docx  # noqa: E402
from sdt_to_docx import SecretRow  # noqa: E402


def fake(label: str, n: int = 24) -> str:
    """A random-looking value derived from a label, so no credential-shaped literal is committed."""
    return hashlib.sha256(label.encode()).hexdigest()[:n]


def git(root: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, text=True).stdout.strip()


def repo(tmp_path: Path) -> tuple[Path, str]:
    """app.toml once held the real value and was then removed; docs/ keeps two examples."""
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q")
    git(root, "config", "user.email", "test@example.com")
    git(root, "config", "user.name", "test")
    (root / "app.toml").write_text(f'host = "db"\ncache_auth = "{fake("real")}"\n')
    git(root, "add", ".")
    git(root, "commit", "-qm", "config")
    commit = git(root, "rev-parse", "HEAD")
    git(root, "rm", "-q", "app.toml")
    (root / "docs").mkdir()
    (root / "docs" / "example.toml").write_text(f'cache_auth = "{fake("real")}"\n')
    (root / "docs" / "made_up.toml").write_text(f'cache_auth = "{fake("made up")}"\n')
    git(root, "add", ".")
    git(root, "commit", "-qm", "example")
    return root, commit


def rows(commit: str) -> list[SecretRow]:
    match = 'cache_auth = "[REDACTED]"'
    return [SecretRow("generic-api-key", "app.toml", 2, commit[:12], "Git history only", "High", match=match),
            SecretRow("generic-api-key", "docs/example.toml", 1, "", "Current code", "High", match=match),
            SecretRow("generic-api-key", "docs/made_up.toml", 1, "", "Current code", "High", match=match)]


def test_an_example_with_the_value_of_a_removed_config_file_is_not_lowered(tmp_path):
    root, commit = repo(tmp_path)
    secrets = rows(commit)
    sdt_to_docx.tag_secret_values(secrets, root)
    assert all(r.value_id for r in secrets)
    assert secrets[0].value_id == secrets[1].value_id != secrets[2].value_id
    groups = {g.path: g for g in sdt_to_docx.group_secrets(secrets)}
    assert groups["docs/example.toml"].real_copy == "app.toml"
    assert groups["docs/example.toml"].priority.level == "P2"
    assert "the same value as app.toml" in groups["docs/example.toml"].priority.why
    assert groups["docs/made_up.toml"].real_copy == ""
    assert groups["docs/made_up.toml"].priority.level == "P3"


def test_the_value_is_never_kept(tmp_path):
    root, commit = repo(tmp_path)
    secrets = rows(commit)
    sdt_to_docx.tag_secret_values(secrets, root)
    for row in secrets:
        assert fake("real") not in repr(row) and fake("made up") not in repr(row)


def test_placeholders_and_unreadable_places_get_no_digest(tmp_path):
    root, commit = repo(tmp_path)
    (root / "docs" / "placeholder.toml").write_text('cache_auth = "your-cache-password"\n')
    secrets = [SecretRow("generic-api-key", "docs/placeholder.toml", 1, "", "Current code", "High",
                         match='cache_auth = "[REDACTED]"'),
               SecretRow("generic-api-key", "gone.toml", 3, "0" * 12, "Git history only", "High",
                         match='cache_auth = "[REDACTED]"'),
               SecretRow("generic-api-key", "../outside.toml", 1, "", "Current code", "High",
                         match='cache_auth = "[REDACTED]"'),
               SecretRow("generic-api-key", "docs/example.toml", 1, "", "Current code", "High")]  # no match text
    sdt_to_docx.tag_secret_values(secrets, root)
    assert [r.value_id for r in secrets] == ["", "", "", ""]
    sdt_to_docx.tag_secret_values(secrets, None)  # no checkout: nothing to compare, no error
