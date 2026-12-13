"""AIRLOCK help (task 4I.20): answers only from the guides, quoting the section used.

The model is a fake. These tests check what code decides: which guide sections the model is
given, that every input is in a data block, that an answer is shown only when it cites a section
it was given, that quotes come from the guide itself, and what happens with the AI off.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from airlock_ai import helpchat, llm

REPO = Path(__file__).resolve().parents[2]
SECTIONS = helpchat.load_sections(REPO / "docs" / "guide")
RESUME = "03-the-analysis.md#During the run"


class FakeClient:
    def __init__(self, reply: str) -> None:
        self.reply = reply
        self.calls: list[dict[str, Any]] = []

    def chat(self, system_prompt: str, *, text: str | None = None, **_kw: Any) -> llm.Reply:
        self.calls.append({"system": system_prompt, "text": text or ""})
        r = self.reply
        return llm.Reply(r, llm.is_refusal(r), "stop", r[:40], garbled=llm.garbled(r))


@pytest.fixture
def model_env(airlock_env: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    model = airlock_env / "model.gguf"
    model.write_bytes(b"GGUF test")
    run = airlock_env / "run-llama"
    run.mkdir()
    (run / "effective.json").write_text(
        f'{{"model_path": "{model}", "model_id": "Test model", "tier": "tier2"}}', encoding="utf-8"
    )
    monkeypatch.setenv(llm.RUN_DIR_ENV, str(run))


def test_every_guide_file_becomes_sections_with_unique_names() -> None:
    files = {s.file for s in SECTIONS}
    assert files == {p.name for p in (REPO / "docs" / "guide").glob("*.md")}
    refs = [s.ref for s in SECTIONS]
    assert len(refs) == len(set(refs)) and RESUME in refs
    assert all(s.text for s in SECTIONS)


def test_search_finds_the_section_that_answers() -> None:
    got = [s.ref for s in helpchat.search(SECTIONS, "how do I continue a stopped run?")]
    assert RESUME in got
    chain = [s.ref for s in helpchat.search(SECTIONS, "chain of custody")]
    assert chain[0].endswith("#4. Chain of custody")
    assert helpchat.search(SECTIONS, "zzqx") == []


def test_an_answer_citing_a_given_section_is_shown_with_a_quote_from_the_guide(
    model_env: None,
) -> None:
    client = FakeClient(f"Continue it from the menu; finished steps are kept. [{RESUME}]")
    a = helpchat.answer(client, SECTIONS, "how do I continue a stopped run?")
    assert a.covered and a.cited == [RESUME]
    section = next(s for s in SECTIONS if s.ref == RESUME)
    assert a.quotes[0][1].split(" ...")[0] in " ".join(section.text.split())
    assert len(a.model_sha256) == 64 and len(a.prompt_sha256) == 64
    sent = client.calls[0]["text"]
    assert sent.count("<<<DATA ") == 2 and "kind=analyst question" in sent
    assert "kind=guide sections" in sent and f"[{RESUME}]" in sent
    out = helpchat.render(a)
    assert helpchat.AI_LABEL in out and "From the guide, 03-the-analysis.md, section During" in out


@pytest.mark.parametrize(
    "reply",
    [
        "NOT_COVERED",
        "You can do that from the settings menu.",  # no section named
        "See [01-the-drive.md#No such heading] for it.",  # a section it was not given
    ],
)
def test_anything_not_tied_to_a_given_section_is_not_shown_as_an_answer(
    model_env: None, reply: str
) -> None:
    a = helpchat.answer(FakeClient(reply), SECTIONS, "how do I continue a stopped run?")
    assert not a.covered and a.text.startswith("The guides do not cover this question")
    assert RESUME in a.text and a.quotes  # the closest sections, quoted from the guide
    assert reply not in helpchat.render(a)


def test_follow_ups_carry_the_conversation_in_a_data_block(model_env: None) -> None:
    conv = helpchat.Conversation()
    client = FakeClient(f"From the menu. [{RESUME}]")
    helpchat.answer(client, SECTIONS, "how do I continue a stopped run?", conv)
    helpchat.answer(client, SECTIONS, "and if the power went off during the run?", conv)
    sent = client.calls[-1]["text"]
    assert "kind=earlier questions and answers" in sent and sent.count("<<<DATA ") == 3
    assert "Question: how do I continue a stopped run?" in sent
    assert len(conv.turns) == 2


def test_with_the_ai_off_the_closest_sections_are_shown() -> None:
    a = helpchat.answer(None, SECTIONS, "how do I continue a stopped run?")
    assert not a.covered and "the AI is off" in a.text and RESUME in a.given


def test_a_garbled_reply_is_never_an_answer(model_env: None) -> None:
    with pytest.raises(helpchat.HelpError):
        helpchat.answer(FakeClient("[]([]([]([]([]([]([]([]([]([]"), SECTIONS, "carving levels")


def test_the_command_answers_one_question_without_ai(tmp_path: Path) -> None:
    env = {
        "AIRLOCK_REPO_DIR": str(REPO),
        "AIRLOCK_PYLIB": str(REPO / "ansible/roles/session_tools/files/pylib"),
        "AIRLOCK_SESSION_DIR": str(tmp_path),
        "PATH": "/usr/bin:/bin",
    }
    cp = subprocess.run(
        [sys.executable, str(REPO / "ansible/roles/session_tools/files/bin/airlock-help"),
         "--no-ai", "--question", "what does carving keep?"],
        capture_output=True, text=True, env=env, check=True,
    )  # fmt: skip
    assert "The guides do not cover this question (the AI is off" in cp.stdout
    assert "03-the-analysis.md" in cp.stdout
