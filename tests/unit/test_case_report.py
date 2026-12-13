"""The case report over every run of a case (task 4K.6).

Built from the runs laid together (4K.5): what each run gives, how the drive was checked in each,
and every run left out. Each run's own checked paragraphs are reused, never drafted again
(review asked on 2026-12-03 to build off what was already done); only the case's interpretation and
conclusions are drafted, against case-local IDs that map back to each run's rows. Generated
neutral pictures only.
"""

from __future__ import annotations

import contextlib
import json
import shutil
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from test_case_view import AGAIN_RUN, LIST_RUN, PICS_RUN, _list_rows, _run
from test_case_view import _pics_run as _pics_layer

from evidence_report import casereport, cli, llm, render

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")


def _provenance(case: Path, run_id: str, key: str, text: str, status: str = "drafted") -> None:
    """The run's own report record, as evidence-report writes it before the run is signed."""
    prov = case / run_id / render.PROVENANCE_NAME
    prov.parent.mkdir(parents=True, exist_ok=True)
    sentences = [{"text": text, "ids": ["F-000001"]}] if status == "drafted" else []
    prov.write_text(json.dumps({
        "generated_utc": "2026-12-01T16:00:00Z",
        "model": {"model_id": "test-model", "model_sha256": "d" * 64},
        "prompts": {"results_map.txt": "e" * 64, "conclusions.txt": "f" * 64},
        "sections": [{"key": key, "status": status, "sentences": sentences}],
    }), encoding="utf-8")  # fmt: skip


@pytest.fixture
def case(tmp_path: Path, airlock_env: Path) -> Path:
    del airlock_env
    d = tmp_path / "out" / "cases" / "CASE-1"
    _provenance(d, LIST_RUN, "inventory", "The inventory lists the file [F-000001].")
    _run(d, LIST_RUN, "inventory", _list_rows())
    return d


def _pics_run(case: Path, run_id: str, flag_b: bool) -> Path:
    _provenance(case, run_id, "images", "One picture was screened [F-000001].")
    return _pics_layer(case, run_id, flag_b)


def _report(case: Path) -> str:
    out = casereport.build(case, use_model=False)
    assert out is not None
    html_path, md_path = out
    assert html_path == case.parents[1] / "review" / "CASE-1" / "report.html"
    assert md_path.is_file()
    return html_path.read_text(encoding="utf-8")


def test_one_run_is_its_own_report(case: Path) -> None:
    assert casereport.build(case, use_model=False) is None
    assert not (casereport.out_dir(case) / "report.html").exists()


def test_the_case_report_says_where_each_part_comes_from_and_reuses_the_runs_drafts(
    case: Path,
) -> None:
    _pics_run(case, PICS_RUN, flag_b=True)
    page = _report(case)
    # Every run, how the drive was checked in it, and what the report takes from it.
    assert f"hashed in full (after the steps): SHA-256 {'a' * 64}" in page
    assert f"not hashed: shown to be the drive of run {LIST_RUN}" in page
    assert "No run was left out." in page
    # Each run's own checked paragraph, with its IDs carrying the run and linking to the page.
    assert "The inventory lists the file" in page and "One picture was screened" in page
    qid = f"{PICS_RUN}/F-000001"
    assert f'<a href="review.html#{qid}">{qid}</a>' in page
    assert f"Drafted for run {LIST_RUN}&#x27;s own report" in page or (
        f"Drafted for run {LIST_RUN}'s own report" in page
    )
    assert f"Category &#x27;inventory&#x27;: 2 row(s) from run {LIST_RUN}." in page
    assert f"Category &#x27;images&#x27;: 2 row(s) from run {PICS_RUN}." in page
    # Counts of screening, no media; the case's own drafts need the model.
    assert "<td>nudity</td><td>1</td><td>1</td>" in page.replace("\n", "")
    assert "No AI draft" in page
    prov = json.loads((casereport.out_dir(case) / casereport.PROVENANCE_NAME).read_text())
    assert [(r["run_id"], r["key"], r["sentences"]) for r in prov["reused"]] == [
        (LIST_RUN, "inventory", 1), (PICS_RUN, "images", 1)]  # fmt: skip
    assert prov["model"] is None and prov["model_calls"] == 0


def test_a_run_whose_steps_were_done_again_is_listed_as_left_out(case: Path) -> None:
    _pics_run(case, PICS_RUN, flag_b=True)
    _provenance(case, AGAIN_RUN, "images", "Nothing was flagged [F-000002].", status="no_model")
    _pics_layer(case, AGAIN_RUN, flag_b=False)
    page = _report(case)
    assert f"{PICS_RUN}: every step it ran has a later result" in page
    assert "One picture was screened" not in page  # the older run's paragraph is out of date
    assert f"No AI draft from run {AGAIN_RUN}: no local model was available" in page


def test_a_changed_report_record_is_not_reused(case: Path) -> None:
    pics = _pics_run(case, PICS_RUN, flag_b=True)
    prov = pics / render.PROVENANCE_NAME
    prov.write_text(prov.read_text().replace("screened", "seen"), encoding="utf-8")
    page = _report(case)
    assert "One picture was" not in page and "One picture was seen" not in page
    assert f"No AI draft from run {PICS_RUN}: its report&#x27;s record does not verify" in page


def test_a_step_done_again_makes_the_earlier_paragraph_out_of_date() -> None:
    lay = casereport.Layer("R-1", {}, ["images"], by_step={"images": {"images"},
                           "carve": {"images", "carve"}})  # fmt: skip
    assert lay.out_of_date("images") == ["carve"] and lay.out_of_date("carve") == ["carve"]


class _Model:
    """A stand-in local model: its reply cites case-local IDs, as a real one is given."""

    def __init__(self, *_a: Any, **_k: Any) -> None:
        self.asked: list[str] = []

    def probe(self) -> llm.ModelRecord:
        return llm.ModelRecord("http://127.0.0.1:9", model_id="stub", model_sha256="c" * 64,
                               n_ctx=8192)  # fmt: skip

    def complete(self, _system: str, user: str) -> str:
        self.asked.append(user)
        return "The inventory lists a file [F-000001]. A file is listed [F-000009]."

    def count_tokens(self, _system: str, _user: str) -> int | None:
        return None


def test_the_case_conclusions_cite_the_runs_rows(
    case: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _pics_run(case, PICS_RUN, flag_b=True)
    model = _Model()
    monkeypatch.setattr(casereport.llm, "LocalModel", lambda *_a, **_k: model)

    @contextlib.contextmanager
    def server(m: Any, **_k: Any) -> Iterator[Any]:
        yield m

    monkeypatch.setattr(casereport.llm, "server", server)
    out = casereport.build(case, use_model=True)
    assert out is not None
    # The model saw case-local IDs only, each mapped to one run's finding.
    assert all(f"{LIST_RUN}/" not in u and "F-000001" in u for u in model.asked)
    prov = json.loads((casereport.out_dir(case) / casereport.PROVENANCE_NAME).read_text())
    concl = {s["key"]: s for s in prov["sections"]}["conclusions"]
    assert concl["sentences"] == [
        {
            "text": f"The inventory lists a file [{LIST_RUN}/F-000001].",
            "ids": [f"{LIST_RUN}/F-000001"],
        }
    ]
    assert concl["removed"] == 1  # F-000009 maps to no finding the model was given
    assert prov["model"]["model_id"] == "stub" and prov["model_calls"] == 2


def test_the_command_and_the_case_page(case: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from forensic_analyze import casepage, caseview  # noqa: PLC0415

    assert cli.main(["--case", str(case), "--no-model"]) == 0
    assert "fewer than two runs" in capsys.readouterr().out
    _pics_run(case, PICS_RUN, flag_b=True)
    caseview.build_all(case)
    assert cli.main(["--case", str(case), "--no-model"]) == 0
    assert capsys.readouterr().out.splitlines()[0].endswith("review/CASE-1/report.html")
    home = casepage.build(case).read_text(encoding="utf-8")
    assert '<a class=big href="report.html">The case report</a>' in home
    assert not list(case.glob(f"*/{render.HTML_NAME}"))  # no run was given a report
