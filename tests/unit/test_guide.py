"""The analyst's guide stays in step with the code (task 4I.21), and the practice guides
(task 4I.22) cover every topic with a source and what AIRLOCK does.

``docs/guide/`` explains AIRLOCK in plain words and is the source the help chat (4I.20) answers
from. When a step, preset, carving level, menu entry, command, partition or AI choice is added or
renamed, these tests fail until the guide says so.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from airlock_ai import fallback
from forensic_analyze import presets
from forensic_analyze.modules import KNOWN_TITLES

REPO = Path(__file__).resolve().parents[2]
GUIDE = REPO / "docs" / "guide"
FILES = sorted(GUIDE.glob("*.md"))
TEXT = {p.name: p.read_text(encoding="utf-8") for p in FILES}
ALL = "\n".join(TEXT.values())
SESSION_TOOLS = REPO / "ansible" / "roles" / "session_tools" / "files"


def test_the_guide_has_its_sections() -> None:
    assert [p.name for p in FILES] == [
        "00-start-here.md",
        "01-the-drive.md",
        "02-session-start.md",
        "03-the-analysis.md",
        "04-the-results.md",
        "05-the-ai.md",
        "06-when-something-fails.md",
        "README.md",
        "practice-incident-response.md",
        "practice-law-enforcement.md",
    ]


@pytest.mark.parametrize("title", [t for n, t in KNOWN_TITLES.items() if n != "carve"])
def test_every_step_is_explained(title: str) -> None:
    assert f"| {title} |" in TEXT["03-the-analysis.md"], title


def test_presets_and_carving_levels() -> None:
    text = TEXT["03-the-analysis.md"]
    for name in presets.PRESET_NAMES:
        assert f"**{name.capitalize()}**" in text, name
    for level in presets.CARVE_LEVELS:
        assert f"| `{level}` |" in text, level
    for name in presets.QUICK:
        assert KNOWN_TITLES[name] in text.split("**Quick**", 1)[1].split("\n", 1)[0]


def test_every_menu_entry_is_named() -> None:
    names = [
        line.split("=", 1)[1]
        for p in sorted((SESSION_TOOLS / "desktop").glob("*.desktop"))
        for line in p.read_text(encoding="utf-8").splitlines()
        if line.startswith("Name=")
    ]
    assert names
    for name in names:
        assert f"**{name}**" in ALL, name


def test_every_analyst_command_is_listed() -> None:
    commands = sorted(p.name for p in (SESSION_TOOLS / "bin").iterdir() if p.is_file())
    table = TEXT["06-when-something-fails.md"].split("## Commands you may be told to run", 1)[1]
    for c in commands:
        assert f"`{c}`" in table, c


def test_every_partition_is_described() -> None:
    contract = (REPO / "docs" / "dev" / "contract.md").read_text(encoding="utf-8")
    layout = contract.split("## 3. Drive layout", 1)[1].split("\n## ", 1)[0]
    labels = re.findall(r"^\| \d \| `([A-Z_]+)`", layout, re.M)
    assert len(labels) == 6
    for label in labels:
        assert f"| `{label}` |" in TEXT["01-the-drive.md"], label


def test_ai_fallback_choices() -> None:
    for choice in fallback.CHOICES:
        assert f"| `{choice}`" in TEXT["02-session-start.md"], choice


def test_links_resolve_and_wording_rules_hold() -> None:
    for name, text in TEXT.items():
        for target in re.findall(r"\]\(([^)#]+)(?:#[^)]*)?\)", text):
            assert (GUIDE / target).is_file(), (name, target)
        low = text.lower()
        # Hard rule 7: the software layer is never called a write blocker.
        assert "software write blocker" not in low and "software write-blocker" not in low
        # The guide states rules; it never shortens them into a promise.
        assert "guaranteed" not in low and "100%" not in low


PRACTICE_TOPICS = (
    "Authority",
    "Preservation",
    "Triage or a full copy",
    "Chain of custody",
    "Documentation",
    "Contraband and escalation",
    "Reporting",
)


@pytest.mark.parametrize("name", ["practice-incident-response.md", "practice-law-enforcement.md"])
def test_practice_guides_cover_each_topic_with_a_source(name: str) -> None:
    text = TEXT[name]
    heads = re.findall(r"^## \d\. (.+)$", text, re.M)
    assert [h for h in heads if any(h.startswith(t) for t in PRACTICE_TOPICS)] == heads
    assert len(heads) == len(PRACTICE_TOPICS)
    for section in re.split(r"^## \d\. ", text, flags=re.M)[1:]:
        for part in ("* **Practice.**", "* **Source.**", "* **AIRLOCK.**"):
            assert part in section, (name, section.split("\n", 1)[0], part)
    assert "## Sources" in text and "not legal advice" in text
    assert "practice-" in TEXT["README.md"] and name in TEXT["README.md"]


# -- the guide as pages (task 4I.8) -------------------------------------------------------------


def test_every_guide_file_becomes_a_page_with_working_links(tmp_path: Path) -> None:
    from forensic_analyze import guidepage  # noqa: PLC0415

    start = guidepage.build(tmp_path, GUIDE)
    assert start == tmp_path / "00-start-here.html"
    pages = {p.name for p in tmp_path.glob("*.html")}
    assert pages == {f"{p.stem}.html" for p in FILES} | {"index.html"}
    for page in tmp_path.glob("*.html"):
        text = page.read_text(encoding="utf-8")
        for href in re.findall(r'href="([^"#]+)', text):
            assert (tmp_path / href).is_file(), (page.name, href)
        assert "<script" not in text and "default-src 'none'" in text
    first = start.read_text(encoding="utf-8")
    assert "<table>" in first and '<a href="README.html">guide</a>' in first


def test_page_text_is_escaped_and_outside_links_are_not_links() -> None:
    from forensic_analyze import guidepage  # noqa: PLC0415

    _t, body = guidepage.render(
        "# T\n\nA <b>tag</b> & [site](https://example.invalid/x) and [page](03-the-analysis.md#x)"
        " and `code <i>` and **bold**.\n\n| a | b |\n|---|---|\n| <x> | y |\n"
    )
    assert "<b>" not in body and "&lt;b&gt;" in body and "&amp;" in body
    assert "https://example.invalid/x" in body and 'href="https' not in body
    assert '<a href="03-the-analysis.html#x">page</a>' in body
    assert "<code>code &lt;i&gt;</code>" in body and "<strong>bold</strong>" in body
    assert "<td>&lt;x&gt;</td>" in body


def test_the_viewer_opens_the_start_here_page(
    airlock_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from forensic_analyze import viewer  # noqa: PLC0415

    del airlock_env
    monkeypatch.setenv("AIRLOCK_REPO_DIR", str(REPO))
    page = viewer.guide_page()
    assert page.name == "00-start-here.html" and page.parent.name == "guide"
    user = type("U", (), {"pw_uid": 1000, "pw_gid": 1000})()
    argv = viewer.unit_argv(page, user, {"DISPLAY": ":0"})  # type: ignore[arg-type]
    assert f"ReadOnlyPaths={page.parent}" in argv and "PrivateNetwork=yes" in argv
    assert argv[-1] == page.as_uri()
