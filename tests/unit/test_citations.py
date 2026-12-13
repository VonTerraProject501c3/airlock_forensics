"""Cited text is the source's own words, the same everywhere (contract section 12).

``airlock_common.citations`` holds each quotation as printed in the official publication; the
docs that quote it must carry the same words and the citation.
"""

from __future__ import annotations

import re
from pathlib import Path

from airlock_common.citations import NIST_IR_8354_CITATION, NIST_IR_8354_LIMITATIONS

REPO = Path(__file__).resolve().parents[2]
QUOTING_DOCS = ("docs/known-limitations.md", "docs/workflows/report.md")
# Pages that quote one of the limitations where it applies: page -> index of the quotation.
PARTIAL_QUOTES = {"docs/workflows/windows-external-drive.md": 1}


def flat(rel: str) -> str:
    """The page as one line of text, without Markdown emphasis."""
    text = (REPO / rel).read_text(encoding="utf-8")
    return " ".join(re.sub(r"[*_]", "", text).split())


def test_each_nist_quotation_is_one_sentence_of_the_report() -> None:
    assert len(NIST_IR_8354_LIMITATIONS) == 3
    for quote in NIST_IR_8354_LIMITATIONS:
        assert quote[0].isupper() and quote.endswith(".") and quote.count(".") == 1


def test_docs_quote_nist_word_for_word() -> None:
    for rel in QUOTING_DOCS:
        text = flat(rel)
        for quote in NIST_IR_8354_LIMITATIONS:
            assert f'"{quote}"' in text, (rel, quote)
    for rel, index in PARTIAL_QUOTES.items():
        assert f'"{NIST_IR_8354_LIMITATIONS[index]}"' in flat(rel), rel


def test_known_limitations_cites_the_source_in_full() -> None:
    assert re.sub(r"[*_]", "", NIST_IR_8354_CITATION) in flat("docs/known-limitations.md")


def test_no_doc_keeps_an_old_paraphrase_as_nist_wording() -> None:
    old = (
        "Not all evidence may be found.",
        "Recovered deleted files may include extraneous material.",
        "Artifact meaning changes between OS versions.",
        "material that did not belong to them",
    )
    for path in (REPO / "docs").rglob("*.md"):
        if path.name in {"build-plan.md", "decision-log.md"}:
            continue  # historical records
        text = " ".join(path.read_text(encoding="utf-8").split())
        for phrase in old:
            assert phrase not in text, (path.name, phrase)
