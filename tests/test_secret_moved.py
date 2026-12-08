"""A secret a history scan reports at its old path, while the checkout still holds it in a renamed file."""

import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import sdt_to_docx  # noqa: E402
from sdt_to_docx import SecretRow  # noqa: E402
from test_secret_real_copy import fake, git  # noqa: E402

MATCH = 'feed_auth = "[REDACTED]"'


def renamed_repo(tmp_path: Path) -> tuple[Path, str]:
    """config/app.toml holds a real value, then moves unchanged to service/docs/example_app.toml
    (a pure rename: no line is added, so a history scan reports only the old path)."""
    root = tmp_path / "repo"
    (root / "config").mkdir(parents=True)
    git(root, "init", "-q")
    git(root, "config", "user.email", "test@example.com")
    git(root, "config", "user.name", "test")
    (root / "config" / "app.toml").write_text(f'host = "feed"\nfeed_auth = "{fake("feed")}"\n')
    git(root, "add", ".")
    git(root, "commit", "-qm", "config")
    commit = git(root, "rev-parse", "HEAD")
    (root / "service" / "docs").mkdir(parents=True)
    git(root, "mv", "config/app.toml", "service/docs/example_app.toml")
    git(root, "commit", "-qm", "move the config to the docs")
    return root, commit


def history_row(commit: str, path: str = "config/app.toml") -> SecretRow:
    return SecretRow("sdt-config-password", path, 2, commit[:12], "Git history only", "High", match=MATCH)


def test_a_renamed_file_keeps_its_secret_in_the_code(tmp_path):
    root, commit = renamed_repo(tmp_path)
    row = history_row(commit)
    assert sdt_to_docx._where(root, row.path, row.line, row.match) == "Git history only"  # the old path is gone
    sdt_to_docx.tag_secret_values([row], root)
    assert (row.where, row.now_path, row.now_line) == ("Current code", "service/docs/example_app.toml", 2)
    assert row.path == "config/app.toml" and row.line == 2  # identity unchanged: review states and scan comparisons
    assert fake("feed") not in repr(row)  # the value is never kept

    [group] = sdt_to_docx.group_secrets([row])
    assert group.path == "service/docs/example_app.toml" and group.lines == {2}
    assert group.first_paths == {"config/app.toml"}
    assert group.place == "service/docs/example_app.toml (renamed from config/app.toml)"
    assert group.action == "Rotate, then remove from the code"
    # A configuration file moved into the docs is still the real value: not ranked as an example.
    assert group.real_copy == "config/app.toml"
    assert "the same value as config/app.toml" in group.priority.why


def test_reports_under_each_earlier_name_become_one_place_and_a_copy_stays_apart(tmp_path):
    """config/app.toml -> docs/app.toml (edited on the way: the scan reports that name too) ->
    service/app.toml; tools/app.toml was a copy with the same value, later changed."""
    root = tmp_path / "repo"
    (root / "config").mkdir(parents=True)
    git(root, "init", "-q")
    git(root, "config", "user.email", "test@example.com")
    git(root, "config", "user.name", "test")
    body = "".join(f"setting_{i} = {i}\n" for i in range(8)) + f'feed_auth = "{fake("feed")}"\n'
    (root / "config" / "app.toml").write_text(body)
    (root / "tools").mkdir()
    (root / "tools" / "app.toml").write_text(f'feed_auth = "{fake("feed")}"\n')
    git(root, "add", ".")
    git(root, "commit", "-qm", "config and a copy")
    first = git(root, "rev-parse", "HEAD")
    (root / "docs").mkdir()
    git(root, "mv", "config/app.toml", "docs/app.toml")
    (root / "docs" / "app.toml").write_text("# example\n" + body)
    (root / "tools" / "app.toml").write_text('feed_auth = "changed-elsewhere-1"\n')
    git(root, "commit", "-qam", "move and edit")
    second = git(root, "rev-parse", "HEAD")
    (root / "service").mkdir()
    git(root, "mv", "docs/app.toml", "service/app.toml")
    git(root, "commit", "-qm", "move")
    rows = [SecretRow("sdt-config-password", "config/app.toml", 9, first[:12], "Git history only", "High", match=MATCH),
            SecretRow("sdt-config-password", "docs/app.toml", 10, second[:12], "Git history only", "High", match=MATCH),
            SecretRow("sdt-config-password", "tools/app.toml", 1, first[:12], "Git history only", "High", match=MATCH)]
    sdt_to_docx.locate_moved_secrets(rows, root)
    sdt_to_docx.locate_moved_secrets(rows, root)  # safe to call again
    assert [(r.where, r.now_path, r.now_line) for r in rows] == [
        ("Current code", "service/app.toml", 10), ("Current code", "service/app.toml", 10),
        ("Git history only", "", 0)]
    groups = {g.path: g for g in sdt_to_docx.group_secrets(rows)}
    assert groups["service/app.toml"].count == 2
    assert groups["service/app.toml"].first_paths == {"config/app.toml", "docs/app.toml"}
    assert groups["tools/app.toml"].where == "Git history only"


def test_a_place_already_reported_as_current_code_is_not_listed_twice(tmp_path):
    root, commit = renamed_repo(tmp_path)
    current = SecretRow("sdt-config-password", "service/docs/example_app.toml", 2, "", "Current code", "High",
                        match=MATCH)
    row = history_row(commit)
    sdt_to_docx.locate_moved_secrets([row, current], root)
    assert (row.where, row.now_path) == ("Git history only", "")


def test_a_value_that_is_gone_or_only_inside_a_longer_token_stays_history_only(tmp_path):
    root, commit = renamed_repo(tmp_path)
    moved = root / "service" / "docs" / "example_app.toml"
    moved.write_text(f'feed_auth = "x{fake("feed")}"\nother = "{fake("feed")}tail"\n')
    git(root, "commit", "-qam", "change the value")
    row = history_row(commit)
    sdt_to_docx.locate_moved_secrets([row], root)
    assert (row.where, row.now_path) == ("Git history only", "")


def test_without_a_checkout_or_a_readable_value_nothing_changes(tmp_path):
    row = history_row("0" * 40)
    sdt_to_docx.locate_moved_secrets([row], None)
    sdt_to_docx.locate_moved_secrets([row], tmp_path)  # not a git repository
    assert (row.where, row.now_path) == ("Git history only", "")
    placeholder = SecretRow("sdt-config-password", "a.toml", 1, "", "Git history only", "High", match=MATCH)
    root = tmp_path / "r"
    root.mkdir()
    git(root, "init", "-q")
    (root / "a.toml").write_text('feed_auth = "change-me-later"\n')
    git(root, "add", ".")
    sdt_to_docx.locate_moved_secrets([placeholder], root)
    assert placeholder.where == "Git history only"
