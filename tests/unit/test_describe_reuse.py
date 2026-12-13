"""Model answers reused by content (task 4K.10).

Following screening reuse (4K.9): the same picture or text, sent with the same model and projector
files, prompt file, decoding settings and (for a picture flagged as sexual) output rules, gets the
same answer at temperature 0 with a fixed seed, so it is asked once, in a run or a later run of
the case. Only finished answers are kept; an error is asked again. Generated neutral pictures
only.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from test_module_images import NEUTRAL, LlamaStub, run_dir, sha, stub_llm
from test_screen_reuse import CASE_RUN, _run, _sign

from airlock_ai import config as cfgmod
from airlock_ai import describe, llm
from forensic_analyze import media

__all__ = ["run_dir", "stub_llm"]  # fixtures from the images tests


def _descriptions(rows: list[dict]) -> dict[str, str]:
    return {r["path"]: r["message"] for r in rows if r["artifact_type"] == "ai_image"}


def _pictures_sent(stub: LlamaStub) -> list[str]:
    return [i for r in stub.requests() for i in r["images"]]


def test_the_same_picture_is_described_once_in_a_run(
    run_dir: Path, stub_llm: LlamaStub, monkeypatch: pytest.MonkeyPatch
) -> None:
    run, rows = _run(run_dir.parent, "R-20261202T000000Z-111111", monkeypatch)
    msgs = _descriptions(rows)
    assert "given to the model in this run" in msgs["/Users/u/Pictures/b.png"]
    assert "given to the model" not in msgs["/Users/u/Pictures/a.png"]
    sent = _pictures_sent(stub_llm)
    assert sent.count(sha(NEUTRAL / "landscape.png")) == 1  # a and b are the same picture
    kept = (run / "modules/images" / media.DESCRIBE_MEMO).read_text(encoding="utf-8").splitlines()
    first = json.loads(kept[0])
    assert "path" not in first and first["status"] == "described"
    assert first["key"][0] in {sha(NEUTRAL / "landscape.png"), sha(NEUTRAL / "shapes-circle.png")}


def test_a_later_run_uses_what_an_earlier_run_described(
    run_dir: Path, stub_llm: LlamaStub, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, _rows = _run(run_dir.parent, CASE_RUN, monkeypatch)
    _sign(first)
    asked = len(_pictures_sent(stub_llm))
    _later, rows = _run(run_dir.parent, "R-20261203T000000Z-222222", monkeypatch)
    msgs = _descriptions(rows)
    assert f"given to the model in run {CASE_RUN}" in msgs["/Users/u/Pictures/a.png"]
    assert f"given to the model in run {CASE_RUN}" in msgs["/Users/u/Pictures/c.png"]
    assert len(_pictures_sent(stub_llm)) == asked  # nothing sent again


class _Model:
    """A model that counts its calls and answers with each text in turn."""

    def __init__(self, *answers: str) -> None:
        self.answers, self.calls = list(answers), 0

    def chat(self, *_a: Any, **_kw: Any) -> llm.Reply:
        text = self.answers[min(self.calls, len(self.answers) - 1)]
        self.calls += 1
        garbled = set(text) == {"#"}
        return llm.Reply(text, llm.is_refusal(text), "stop", text[:40], garbled=garbled)


def _describer(model: _Model, **llama: Any) -> describe.Describer:
    cfg = cfgmod.load_ai_config()
    cfg["llama"] = {**cfg["llama"], **llama}
    d = describe.Describer(model, info=llm.ModelInfo("M", "/m", "0" * 64, "", "tier2", "vulkan"),
                           ai_config=cfg)  # fmt: skip
    return d


def test_only_the_same_model_prompt_and_settings_give_an_answer_again(
    airlock_env: Path, tmp_path: Path
) -> None:
    pic = tmp_path / "x.png"
    pic.write_bytes((NEUTRAL / "landscape.png").read_bytes())
    memo = describe.DescribeMemo()
    model = _Model("A landscape with hills.")
    d = _describer(model)
    d.memo = memo
    assert d.image(pic, sha(pic)).reused_from == ""
    again = d.image(pic, sha(pic), kind="page")
    assert again.reused_from == "this run" and again.kind == "page" and model.calls == 1
    assert again.description == "A landscape with hills."
    d.image(pic, sha(pic), prompt_id="ocr_page")  # another prompt is asked
    assert model.calls == 2
    other = _describer(model, max_tokens=99)  # other decoding settings are asked
    other.memo = memo
    other.image(pic, sha(pic))
    assert model.calls == 3
    text = "A short note about a meeting."
    d.text(text, "n.txt", "1" * 64, kind="document_summary", prompt_id="summarize_document",
           data_kind="document text")  # fmt: skip
    assert d.text(text, "m.txt", "2" * 64, kind="document_summary", prompt_id="summarize_document",
                  data_kind="document text").reused_from == "this run"  # fmt: skip
    assert model.calls == 4
    # Task 4M.7: the picture token limit changes what the model sees of a picture, so a
    # picture is asked again; a text answer does not depend on it and is used again.
    smaller = _describer(model, image_max_tokens=256)
    smaller.memo = memo
    assert smaller.image(pic, sha(pic)).reused_from == ""
    assert smaller.text(text, "o.txt", "3" * 64, kind="document_summary",
                        prompt_id="summarize_document",
                        data_kind="document text").reused_from == "this run"  # fmt: skip
    assert model.calls == 5 and smaller.settings_sha256 == d.settings_sha256


def test_an_answer_that_failed_is_asked_again(airlock_env: Path, tmp_path: Path) -> None:
    pic = tmp_path / "x.png"
    pic.write_bytes((NEUTRAL / "landscape.png").read_bytes())
    model = _Model("#" * 40, "A landscape.")
    d = _describer(model)
    d.memo = describe.DescribeMemo()
    assert d.image(pic, sha(pic)).status == "error"
    assert d.image(pic, sha(pic)).status == "described" and model.calls == 2
    assert [e["status"] for e in d.memo.drain()] == ["described"]
