"""CODE_OF_CONDUCT.md: the Contributor Covenant 2.1 as published, with the contact filled in."""

from __future__ import annotations

from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CONTACT = (
    "The Von Terra Project, Inc., 17533 Redland Rd. #5582, Derwood, MD 20855, United States "
    '(by post, marked "AIRLOCK code of conduct")'
)


def test_code_of_conduct_is_the_covenant_with_a_contact() -> None:
    text = (REPO / "CODE_OF_CONDUCT.md").read_text(encoding="utf-8")
    assert text.startswith("# Contributor Covenant Code of Conduct\n")
    assert "[INSERT CONTACT METHOD]" not in text
    assert f"responsible for enforcement at {CONTACT}." in text
    # The licence (CC BY 4.0) asks for attribution: the covenant's own section stays.
    assert "adapted from the [Contributor Covenant][homepage], version 2.1" in text
    for page in ("README.md", "CONTRIBUTING.md"):
        assert "](CODE_OF_CONDUCT.md)" in (REPO / page).read_text(encoding="utf-8"), page
