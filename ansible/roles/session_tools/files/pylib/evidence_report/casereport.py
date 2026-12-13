"""The case report (task 4K.6): one report over every run of a case, laid together.

A case builds up over runs (decision log 2026-12-02), and its runs are laid one over another
(``forensic_analyze.caseview``, 4K.5): each step's findings come from the run with that step's
latest result. ``build(case_dir)`` writes ``report.html``, ``report.md`` and
``report-provenance.json`` into ``<output>/review/<case>/``, beside the case page and the
combined database, outside every signed run. Each run's own report is not changed.

What it says, made by code: every run of the case, when it ran (with any clock correction), what
it gives the case, how the drive was checked in it (hashed in full, checked against the anchor,
or hashed again to close the case), and every run left out with the reason; then, per category,
how many rows come from which run.

Nothing is drafted again that a run's report already drafted (review asked on 2026-12-03 to
build off what was already done). A category's paragraph is the one the run's own report wrote,
its sentences already checked by code against the rows they cite; it is reused only when the
run's ``logs/report-provenance.json`` and ``findings.jsonl`` still verify against its signed list,
and only when every step of that run that wrote rows of the category is one the case takes from
it (a step done again later makes the earlier paragraph out of date, so it is left out and said
so). Finding IDs carry their run (``R-.../F-000123``) and link to the combined review page.

Only the interpretation and the conclusions are drafted for the case, from those reused
statements, with the same prompts and the same code verifier. The model is given case-local
IDs (``F-000001`` ...) that map back to each run's row, so the verifier checks every cited ID
against the run that holds it. Without a model those two sections say so.
"""

from __future__ import annotations

import contextlib
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from airlock_common import hashing, jsonio, sessionlog, timeutil
from evidence_report import TOOL_NAME, __version__, inputs, llm, mapreduce, render, verify
from forensic_analyze import caserecord, caseview, signing

HTML_NAME = render.HTML_NAME
MD_NAME = render.MD_NAME
PROVENANCE_NAME = "report-provenance.json"
LOG_NAME = render.LOG_NAME
RUN_PROVENANCE = render.PROVENANCE_NAME
SCREEN_CATEGORIES = ("images", "video", "audio", "documents")
QID_RE = re.compile(r"R-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}/F-[0-9]{6,}")
_BARE_ID = re.compile(r"(?<![/\w])F-[0-9]{6,}")


def out_dir(case_dir: Path) -> Path:
    return caseview.db_path(case_dir).parent


@dataclass
class Layer:
    """One laid-on run: what the case takes from it and what its own report drafted."""

    run_id: str
    doc: dict[str, Any]
    steps: list[str]
    rows: dict[str, int] = field(default_factory=dict)  # category -> rows the case takes
    by_step: dict[str, set[str]] = field(default_factory=dict)  # step -> categories it wrote
    screening: dict[tuple[str, str], list[Any]] = field(default_factory=dict)
    prov: dict[str, Any] | None = None
    prov_why: str = ""

    def section(self, category: str) -> dict[str, Any] | None:
        for s in (self.prov or {}).get("sections") or []:
            if s.get("key") == category:
                return s
        return None

    def out_of_date(self, category: str) -> list[str]:
        """Steps of this run that wrote rows of ``category`` but whose result the case takes
        from a later run."""
        return sorted(
            s for s, cats in self.by_step.items() if category in cats and s not in self.steps
        )


def _scan(case: Path, x: dict[str, Any], doc: dict[str, Any]) -> Layer:
    lay = Layer(x["run_id"], doc, list(x["steps"]))
    take = set(lay.steps)
    for step, row in caseview.step_rows(case, x):
        cat = str(row.get("category") or "")
        lay.by_step.setdefault(step, set()).add(cat)
        if step not in take:
            continue
        lay.rows[cat] = lay.rows.get(cat, 0) + 1
        kind = str(row.get("artifact_type") or "")
        if cat in SCREEN_CATEGORIES and (
            kind.startswith("screen_") or kind == "carved_media_removed"
        ):
            agg = lay.screening.setdefault((cat, str(row.get("label") or "")), [0, 0, None])
            agg[0] += 1
            agg[1] += 1 if row.get("sensitive_flag") else 0
            score = row.get("score")
            if isinstance(score, int | float) and (agg[2] is None or score > agg[2]):
                agg[2] = score
    run = case / x["run_id"]
    try:
        problems = signing.verify_files(run, [RUN_PROVENANCE])
    except (OSError, ValueError) as exc:
        problems = [str(exc)]
    if problems:
        lay.prov_why = "its report's record does not verify: " + "; ".join(problems)
        return lay
    try:
        lay.prov = jsonio.load_json(run / RUN_PROVENANCE)
    except (OSError, ValueError) as exc:
        lay.prov_why = f"its report's record cannot be read: {exc}"
    return lay


def _qualify(run_id: str, text: str) -> str:
    return _BARE_ID.sub(lambda m: f"{run_id}/{m.group(0)}", text)


def reused(lay: Layer, category: str) -> mapreduce.Draft:
    """The run's own checked paragraph on ``category``, with IDs carrying the run."""
    title = mapreduce.CATEGORY_PLAN.get(category, ("", category, False))[1]
    draft = mapreduce.Draft(category, title, "no_rows")
    sec = lay.section(category)
    if lay.prov is None:
        draft.note = lay.prov_why or "its report has no record of its drafts"
        return draft
    if sec is None:
        draft.note = "its report drafted nothing on this category"
        return draft
    draft.status = str(sec.get("status") or "no_rows")
    draft.sentences = [
        verify.Sentence(
            _qualify(lay.run_id, str(s.get("text") or "")),
            [f"{lay.run_id}/{i}" for i in s.get("ids") or []],
        )
        for s in sec.get("sentences") or []
    ]
    if draft.status == "no_model":
        draft.note = "no local model was available for that run's report"
    elif not draft.sentences:
        draft.note = "no drafted sentence of that run's report passed the code check"
    return draft


def _reused_line(lay: Layer) -> str:
    prov = lay.prov or {}
    model = prov.get("model") or {}
    prompts = "; ".join(
        f"{f} SHA-256 {s}"
        for f, s in sorted((prov.get("prompts") or {}).items())
        if f.startswith("results_")
    )
    quant = f", {model.get('quantization')}" if model.get("quantization") else ""
    return (
        f"Drafted for run {lay.run_id}'s own report ({prov.get('generated_utc')}): model "
        f"{model.get('model_id')}{quant}, SHA-256 {model.get('model_sha256')}; prompts: "
        f"{prompts}. Each sentence was checked by code then against the rows it cites; those "
        "rows and that record are unchanged (they verify against the run's signed list)."
    )


class CaseRows:
    """Rows by case-local ID for the verifier: ``F-000001`` maps to one run's finding."""

    def __init__(self, case: Path) -> None:
        self.case = case
        self.alias: dict[str, str] = {}
        self.back: dict[str, str] = {}
        self._dbs: dict[str, inputs.CaseDB | None] = {}

    def local(self, qid: str) -> str:
        if qid not in self.alias:
            a = f"F-{len(self.alias) + 1:06d}"
            self.alias[qid], self.back[a] = a, qid
        return self.alias[qid]

    def to_local(self, s: verify.Sentence) -> verify.Sentence:
        return verify.Sentence(
            QID_RE.sub(lambda m: self.local(m.group(0)), s.text), [self.local(i) for i in s.ids]
        )

    def to_case(self, text: str) -> str:
        return verify.ID_RE.sub(lambda m: self.back.get(m.group(0), m.group(0)), text)

    def row(self, local_id: str) -> dict[str, Any] | None:
        qid = self.back.get(local_id)
        if qid is None:
            return None
        run_id, fid = qid.split("/", 1)
        if run_id not in self._dbs:
            db = self.case / run_id / inputs.SQLITE_NAME
            try:
                self._dbs[run_id] = inputs.CaseDB(db) if db.is_file() else None
            except inputs.InputError:
                self._dbs[run_id] = None
        db = self._dbs[run_id]
        return db.row(fid) if db is not None else None

    def close(self) -> None:
        for db in self._dbs.values():
            if db is not None:
                db.close()


def _back(rows: CaseRows, d: mapreduce.Draft) -> mapreduce.Draft:
    d.sentences = [
        verify.Sentence(rows.to_case(s.text), [rows.back.get(i, i) for i in s.ids])
        for s in d.sentences
    ]
    for r in d.removed:
        r.text = rows.to_case(r.text)
        r.ids = [rows.back.get(i, i) for i in r.ids]
    return d


def _draft(
    rows: CaseRows,
    statements: list[verify.Sentence],
    values: list[Any],
    prompts: dict[str, mapreduce.Prompt],
    *,
    use_model: bool,
    model_url: str | None,
    start_server: bool,
    seed: int,
    log: Callable[[dict[str, Any]], None],
) -> render.ModelOutcome:
    """The case's interpretation and conclusions, from the reused statements."""
    local = [rows.to_local(s) for s in statements]
    keys = (("interpretation", "Interpretation and limitations"), ("conclusions", "Conclusions"))

    def run(drafter: mapreduce.Drafter) -> dict[str, Any]:
        out: dict[str, Any] = {"results": []}
        for key, title in keys:
            if local:
                d = drafter.draft_from_statements(
                    key, title, key, statements=local, values=values, rows=[]
                )
            else:
                d = mapreduce.Draft(
                    key,
                    title,
                    "no_rows",
                    note="no checked statement in the runs' reports to draw on",
                )
            out[key] = _back(rows, d)
        return out

    reason = "model use was turned off for this report (--no-model)"
    if not local:
        reason = "the runs' reports hold no checked statement to draw on"
    elif use_model:
        try:
            model = llm.LocalModel(model_url, seed=seed)
            with llm.server(model, start=start_server):
                record = model.probe()
                log({"event": "model_probe", **record.to_dict()})
                drafter = mapreduce.Drafter(
                    rows,  # type: ignore[arg-type] - only .row() is used for statements
                    model.complete,
                    prompts,
                    settings=render._settings_for(record, None),
                    log=log,
                    count=model.count_tokens,
                )
                drafts = run(drafter)
                return render.ModelOutcome(drafts, record, "", drafter.calls, drafter.errors)
        except llm.LlmError as exc:
            reason = f"no local model server could be used ({exc})"
            log({"event": "model_unavailable", "reason": reason})
    drafter = mapreduce.Drafter(rows, None, prompts, log=log, unavailable_reason=reason)  # type: ignore[arg-type]
    return render.ModelOutcome(run(drafter), None, reason, 0, [])


# --------------------------------------------------------------------------------------------
# Sections, made by code
# --------------------------------------------------------------------------------------------


def _corrected(doc: dict[str, Any]) -> str:
    fixes = [f for f in doc.get("followups") or [] if f.get("kind") == "clock_correction"]
    if not fixes:
        return ""
    f = fixes[-1]
    return (
        f"; clock corrected by {float(f.get('offset_seconds') or 0):+.0f} s: "
        f"{(f.get('corrected') or {}).get('finished_utc')}"
    )


def drive_check(entry: dict[str, Any], doc: dict[str, Any]) -> str:
    """How the drive was checked in a run, in words."""
    hashes = doc.get("hashes") or {}
    how = entry.get("drive_check")
    if how == "closing":
        closing = doc.get("closing") or {}
        anchor = (closing.get("anchor") or {}).get("run_id")
        if closing.get("match"):
            return f"hashed in full to close the case; the same as the anchor (run {anchor})"
        if anchor:
            return f"hashed in full to close the case; DIFFERENT from the anchor (run {anchor})"
        return "hashed in full to close the case; there was no anchor to compare with"
    if how == "full_hash":
        h = caserecord.full_hash(doc) or {}
        return f"hashed in full ({h.get('which')} the steps): SHA-256 {h.get('sha256')}"
    if how == "anchor":
        anchor, check = hashes.get("anchor") or {}, hashes.get("check") or {}
        run = anchor.get("run_id") if isinstance(anchor, dict) else anchor
        sample = (
            f" and its first and last {check['bytes_each_end']} bytes (SHA-256 "
            f"{check.get('sample_sha256')})"
            if check.get("bytes_each_end")
            else ""
        )
        return f"not hashed: shown to be the drive of run {run} by its serial, size{sample}"
    return "not hashed in this run" if entry.get("used") else "not known (run not used)"


def _runs_section(
    case: Path, record: dict[str, Any], lay: list[dict[str, Any]], docs: dict[str, Any]
) -> render.Section:
    rows = []
    for entry, x in zip(record.get("runs") or [], lay, strict=True):
        doc = docs.get(entry["run_id"]) or {}
        given = ", ".join(x["steps"]) if x["layer"] else f"nothing: {x['why']}"
        report = case / entry["run_id"] / render.HTML_NAME
        rows.append(
            [
                entry["run_id"],
                f"{entry.get('finished_utc') or 'not finished'}{_corrected(doc)}",
                drive_check(entry, doc),
                given,
                f"cases/{case.name}/{entry['run_id']}/{render.HTML_NAME}"
                if report.is_file()
                else "none",
            ]
        )
    return render.Section(
        "1. The runs of the case",
        "runs",
        [
            render.Para(
                "Each run is a signed examination of its own, with its own report; none was "
                "changed to make this one. A step's results come from the latest run in which "
                "it finished, so a step done again replaces the earlier run's results for that "
                "step only."
            ),
            render.Table(
                [
                    "Run",
                    "Finished (UTC, as recorded)",
                    "How the drive was checked",
                    "What this report takes from it",
                    "Its own report",
                ],
                rows,
                note="Times are as each run recorded them; a clock correction is shown where "
                "one was signed on the run (add it to that run's times).",
            ),
        ],
    )


def _drives_section(record: dict[str, Any]) -> render.Section:
    blocks: list[render.Block] = []
    for d in record.get("drives") or []:
        ident = d.get("identity") or {}
        anchor = d.get("anchor") or {}
        closed = d.get("closed")
        rows: list[tuple[str, Any]] = [
            (
                "Drive",
                f"{ident.get('model') or ident.get('name') or '?'}, serial "
                f"{ident.get('serial') or 'none'}, {ident.get('size_bytes')} bytes",
            ),
            (
                "Anchor (first full hash)",
                f"run {anchor.get('run_id')}: SHA-256 {anchor.get('sha256')}"
                + (f", MD5 {anchor['md5']}" if anchor.get("md5") else "")
                if anchor
                else "none: no run of the case hashed this drive in full",
            ),
            ("Runs of this drive", ", ".join(d.get("runs") or [])),
        ]
        if closed:
            rows.append(
                (
                    "Case closed",
                    f"run {closed.get('run_id')} at {closed.get('utc')}: "
                    + (
                        "the drive matches the anchor"
                        if closed.get("match")
                        else "the drive does NOT match the anchor"
                    ),
                )
            )
        else:
            rows.append(
                (
                    "Case closed",
                    "not yet: closing hashes the drive in full once more "
                    "and compares it with the anchor (menu: AIRLOCK close a case)",
                )
            )
        blocks.append(render.KeyValue(rows))
    if not blocks:
        blocks.append(render.Para("No usable run recorded a drive."))
    blocks.append(
        render.Para(
            "A run checked against the anchor shows it read the same drive, not that the "
            "drive's contents were unchanged; only a full hash shows that.",
            css="muted",
        )
    )
    return render.Section("2. The drive and how it was checked", "drives", blocks)


def _left_out(lay: list[dict[str, Any]]) -> render.Section:
    items = [f"{x['run_id']}: {x['why']}" for x in lay if not x["layer"]]
    blocks: list[render.Block] = (
        [render.Bullets(items)] if items else [render.Para("No run was left out.")]
    )
    return render.Section("3. Runs left out", "left-out", blocks)


def _results(
    layers: list[Layer], blocks_for: Callable[[Layer, str], list[render.Block]]
) -> render.Section:
    cats = sorted(
        {c for lay in layers for c in lay.rows},
        key=lambda c: (
            mapreduce.CATEGORY_ORDER.index(c) if c in mapreduce.CATEGORY_ORDER else 99,
            c,
        ),
    )
    blocks: list[render.Block] = [
        render.Para(
            "Each part starts with counts made by code: how many rows of the category come "
            "from which run. The paragraph after each is the one that run's own report drafted "
            "and checked; it is not drafted again."
        )
    ]
    for n, cat in enumerate(cats, 1):
        title = mapreduce.CATEGORY_PLAN.get(cat, ("", cat, False))[1]
        blocks.append(render.Heading(f"4.{n} {title}"))
        from_runs = [lay for lay in layers if lay.rows.get(cat)]
        blocks.append(
            render.Para(
                f"Category '{cat}': "
                + "; ".join(f"{lay.rows[cat]} row(s) from run {lay.run_id}" for lay in from_runs)
                + ".",
                css="muted",
            )
        )
        for lay in from_runs:
            if len(from_runs) > 1:
                blocks.append(render.Para(f"From run {lay.run_id}:"))
            blocks.extend(blocks_for(lay, cat))
    if len(blocks) == 1:
        blocks.append(render.Para("The runs laid together hold no findings."))
    return render.Section("4. Results by category", "results", blocks)


def _screening(layers: list[Layer]) -> render.Section:
    total: dict[tuple[str, str], list[Any]] = {}
    for lay in layers:
        for key, (n, flagged, top) in lay.screening.items():
            agg = total.setdefault(key, [0, 0, None])
            agg[0] += n
            agg[1] += flagged
            if top is not None and (agg[2] is None or top > agg[2]):
                agg[2] = top
    blocks: list[render.Block] = [
        render.Para(
            "No media is shown in this report, and no description of media content.", css="muted"
        )
    ]
    if total:
        blocks.append(
            render.Table(
                ["Category", "Label", "Rows", "Flagged", "Highest score"],
                [[c, lbl or "(none)", v[0], v[1], v[2]] for (c, lbl), v in sorted(total.items())],
                note="Scores are triage. A flag means a classifier score passed the examiner's "
                "threshold; it does not prove what a file shows.",
            )
        )
    else:
        blocks.append(render.Para("No classifier results in the runs laid together.", css="muted"))
    return render.Section("5. Media screening: counts and scores only", "screening", blocks)


def _header(case: Path, docs: list[dict[str, Any]], generated: str, has_ai: bool) -> render.Section:
    case_doc = (docs[-1].get("case") if docs else None) or {}
    examiners = sorted({str((d.get("case") or {}).get("examiner") or "") for d in docs} - {""})
    return render.Section(
        f"Case report: case {case.name}",
        "top",
        [
            render.Para(
                f"Report over every run of the case, laid together. Draft produced by AIRLOCK "
                f"evidence-report {__version__}. It is rebuilt from the signed runs after each "
                "run and is not itself part of any signed run: each run's own report is the "
                "signed record of that run."
            ),
            render.Notice(render.NOT_FINAL_AI if has_ai else render.NOT_FINAL_PLAIN),
            render.KeyValue(
                [
                    ("Case ID", case.name),
                    ("Exhibit ID", case_doc.get("exhibit_id")),
                    ("Examiner(s)", ", ".join(examiners)),
                    ("Agency", case_doc.get("agency")),
                    ("Runs laid together", len(docs)),
                    ("Every file with all its findings", "review.html, beside this report"),
                    ("Report generated (UTC)", generated),
                ]
            ),
        ],
        level=1,
    )


def _appendices(
    outcome: render.ModelOutcome,
    prompts: dict[str, mapreduce.Prompt],
    removed: list[tuple[str, verify.Rejected]],
) -> list[render.Section]:
    """The run report's appendices on AI provenance, removed sentences and terms, lettered for
    this report and saying where the case's drafts came from."""
    ai = render._appendix_ai(outcome, prompts)
    ai.blocks[-1] = render.Para(
        "The case's interpretation and conclusions were drafted only from the checked "
        "sentences reused from the runs' reports (section 4), with case-local finding IDs "
        "mapped back to each run's rows for the code check; every model call and reply is in "
        f"{LOG_NAME} beside this report. The paragraphs in section 4 carry their own run's "
        "model and prompts."
    )
    out = [ai, render._appendix_removed(removed), render._appendix_glossary()]
    for letter, sec in zip("ABC", out, strict=True):
        sec.title = f"Appendix {letter}." + sec.title.split(".", 1)[1]
    return out


def _values(layers: list[Layer]) -> list[Any]:
    """Counts made by code, which drafted sentences may state."""
    out: list[Any] = [len(layers)]
    for lay in layers:
        out.extend(lay.rows.values())
        out.append(sum(lay.rows.values()))
    return out


def remove(case_dir: Path) -> None:
    d = out_dir(case_dir)
    for name in (HTML_NAME, MD_NAME, PROVENANCE_NAME):
        (d / name).unlink(missing_ok=True)


def build(
    case_dir: str | Path,
    *,
    use_model: bool,
    model_url: str | None = None,
    start_server: bool = True,
    seed: int = llm.DEFAULT_SEED,
) -> tuple[Path, Path] | None:
    """Write the case report; None (and an older one removed) when fewer than two runs can be
    laid together, as for the combined review page."""
    case = Path(case_dir).resolve()
    record = caserecord.build(case)
    lay = caseview.layers(case, record)
    on = [x for x in lay if x["layer"]]
    if len(on) < 2:
        remove(case)
        return None
    target = out_dir(case)
    target.mkdir(parents=True, exist_ok=True)
    (target / LOG_NAME).parent.mkdir(parents=True, exist_ok=True)
    generated = timeutil.iso(micro=False)

    def log(rec: dict[str, Any]) -> None:
        with contextlib.suppress(OSError):
            jsonio.append_line(
                target / LOG_NAME, {"ts": timeutil.iso(), "case_id": case.name, **rec}
            )

    log({"event": "case_report_start", "use_model": use_model, "version": __version__})
    docs = {
        r["run_id"]: jsonio.load_json(case / r["run_id"] / caserecord.RUN_JSON)
        for r in record.get("runs") or []
        if r.get("used")
    }
    layers = [_scan(case, x, docs[x["run_id"]]) for x in on]
    prompts = mapreduce.load_prompts()
    used: list[tuple[Layer, mapreduce.Draft]] = []

    def blocks_for(layer: Layer, cat: str) -> list[render.Block]:
        stale = layer.out_of_date(cat)
        if stale:
            return [
                render.Para(
                    f"Run {layer.run_id}'s own paragraph on this category also covered "
                    f"{', '.join(stale)}, done again in a later run, so it is not repeated here; "
                    "the counts above are of the rows this report takes.",
                    css="muted",
                )
            ]
        d = reused(layer, cat)
        used.append((layer, d))
        if not d.sentences:
            return [render.Para(f"No AI draft from run {layer.run_id}: {d.note}.", css="muted")]
        return [render.AiBlock(d, _reused_line(layer))]

    results = _results(layers, blocks_for)
    statements = [s for _l, d in used for s in d.sentences]
    rows = CaseRows(case)
    try:
        outcome = _draft(
            rows,
            statements,
            _values(layers),
            prompts,
            use_model=use_model,
            model_url=model_url,
            start_server=start_server,
            seed=seed,
            log=log,
        )
    finally:
        rows.close()
    line = render._prov_line(outcome, prompts)
    new_blocks = {
        k: render.AiBlock(d, line(d.prompts or [k]), len(d.removed))
        for k in ("interpretation", "conclusions")
        for d in [outcome.drafts[k]]
    }
    removed = [
        (d.title, r)
        for d in (outcome.drafts["interpretation"], outcome.drafts["conclusions"])
        for r in d.removed
    ]
    has_ai = bool(statements) or any(b.has_text for b in new_blocks.values())
    sections = [
        _header(case, [docs[x["run_id"]] for x in on], generated, has_ai),
        _runs_section(case, record, lay, docs),
        _drives_section(record),
        _left_out(lay),
        results,
        _screening(layers),
        render.Section(
            "6. Interpretation and limitations",
            "interpretation",
            [
                new_blocks["interpretation"],
                render.Para(
                    "Each run's own report lists the limitations of that run (its section "
                    "6); they all apply here.",
                    css="muted",
                ),
            ],
        ),
        render.Section("7. Conclusions", "conclusions", [new_blocks["conclusions"]]),
        render._declaration(has_ai),
        *_appendices(outcome, prompts, removed),
    ]
    title = f"Case report: case {case.name}"
    html_text = link_case_findings(render._render_html(title, sections), "review.html")
    html_path = render._write(target / HTML_NAME, html_text)
    md_path = render._write(target / MD_NAME, render._render_md(title, sections))
    prov = {
        "schema": 1,
        "tool": TOOL_NAME,
        "version": __version__,
        "kind": "case report",
        "generated_utc": generated,
        "case_id": case.name,
        "runs": [
            {
                "run_id": layer.run_id,
                "steps": layer.steps,
                "signed_list_sha256": hashing.sha256_file(case / layer.run_id / signing.LIST_NAME),
                "report_record": "used" if layer.prov is not None else layer.prov_why,
            }
            for layer in layers
        ],
        "left_out": [{"run_id": x["run_id"], "why": x["why"]} for x in lay if not x["layer"]],
        "reused": [
            {
                "run_id": layer.run_id,
                "key": d.key,
                "status": d.status,
                "sentences": len(d.sentences),
            }
            for layer, d in used
        ],
        "model": outcome.record.to_dict() if outcome.record else None,
        "model_unavailable_reason": outcome.reason,
        "model_calls": outcome.calls,
        "prompts": {p.file: p.sha256 for p in prompts.values()},
        "sections": [
            {
                "key": d.key,
                "status": d.status,
                "sentences": [{"text": s.text, "ids": s.ids} for s in d.sentences],
                "removed": len(d.removed),
            }
            for d in (outcome.drafts["interpretation"], outcome.drafts["conclusions"])
        ],
        "outputs": {
            HTML_NAME: hashing.sha256_file(html_path),
            MD_NAME: hashing.sha256_file(md_path),
        },
    }
    jsonio.dump_json(target / PROVENANCE_NAME, prov)
    log({"event": "case_report_written", **prov["outputs"]})
    with contextlib.suppress(OSError):
        sessionlog.log_event(
            TOOL_NAME,
            "case_report_written",
            case_id=case.name,
            runs=[layer.run_id for layer in layers],
            model_used=outcome.record is not None,
            **prov["outputs"],
        )
    return html_path, md_path


def link_case_findings(body: str, href: str) -> str:
    """Each run-qualified finding ID links to its file in the combined review page."""
    parts = render._TAG.split(body)
    for i in range(0, len(parts), 2):  # even parts are text, odd parts are tags
        parts[i] = QID_RE.sub(lambda m: f'<a href="{href}#{m.group(0)}">{m.group(0)}</a>', parts[i])
    return "".join(parts)
