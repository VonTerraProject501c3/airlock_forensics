"""``evidence-report RUN_DIR``: write the run report (Milestone 4E; docs/workflows/report.md).

The runner (``forensic-analyze``) calls this before it writes ``outputs.sha256`` and its
signature, so the report is hashed and signed with the run. Run by hand on a finished run
folder, it re-hashes and re-signs the folder afterwards (unless ``--no-resign``), so the
signed list never goes stale. Before writing anything it checks the run as ``forensic-analyze
--verify`` does: if any file other than the ones the report replaces (report.html, report.md,
logs/report-provenance.json) has changed, is missing or is unlisted, or the signature does not
verify, it refuses, so a changed file is never given a fresh signature. ``--force`` re-signs
anyway; that is recorded in the run log and the session log, and the previous list and
signature are kept as ``outputs.sha256.prev-<n>`` either way.

``--case-accounts`` (task 4I.25) first rebuilds ``case.sqlite`` from ``findings.jsonl`` and the
other signed runs of the case, so accounts named by a run made later (a computer's system drive
examined after a storage drive) are named in this run's database and report; ``case.sqlite``
is then one of the files the re-run replaces and re-signs.
"""

from __future__ import annotations

import argparse
import contextlib
import sys
from pathlib import Path

from airlock_common import sessionlog
from evidence_report import TOOL_NAME, inputs, llm, mapreduce, render


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="Write report.html and report.md for one forensic-analyze run folder, or "
        "with --case the case report over all of a case's runs.",
    )
    p.add_argument("run_dir", nargs="?", help="the run folder (<output>/cases/<case>/<run_id>)")
    p.add_argument(
        "--case",
        metavar="CASE_DIR",
        help="write the case report (<output>/review/<case>/report.html) over every run of "
        "the case folder (<output>/cases/<case>) instead; no run is changed",
    )
    p.add_argument(
        "--no-model",
        action="store_true",
        help="do not use the local model; the AI sections say 'No AI draft'",
    )
    p.add_argument(
        "--model-url",
        default=None,
        help=f"llama-server address on 127.0.0.1 (default: ${llm.URL_ENV} or the AI config)",
    )
    p.add_argument(
        "--no-start",
        action="store_true",
        help="use the model server only if it is already running; never start it",
    )
    p.add_argument("--seed", type=int, default=llm.DEFAULT_SEED, help="fixed decoding seed")
    p.add_argument(
        "--data-chars",
        type=int,
        default=None,
        help="characters of row data per model call (default: from the model's context size)",
    )
    p.add_argument("--max-calls", type=int, default=None, help="limit on model calls")
    p.add_argument(
        "--case-accounts",
        action="store_true",
        help="rebuild case.sqlite first, taking in account names from the case's other runs",
    )
    p.add_argument(
        "--no-resign",
        action="store_true",
        help="do not re-hash and re-sign a run folder that already has outputs.sha256",
    )
    p.add_argument(
        "--force",
        action="store_true",
        help="re-sign even if the run folder already fails verification (recorded in the logs)",
    )
    return p.parse_args(argv)


# Files build() replaces outright: an earlier edit to them is overwritten, not signed.
REPLACED_BEFORE = frozenset({"report.html", "report.md", "logs/report-provenance.json"})
# After build(): the same, plus the report log it appends to.
REPLACED_AFTER = REPLACED_BEFORE | {"logs/report.jsonl"}
# With --case-accounts, case.sqlite is rebuilt from the signed findings.jsonl first.
CASE_SQLITE = frozenset({"case.sqlite"})


class _NoResign(Exception):
    """The run is signed but cannot be re-signed here; the message says why."""


def _output_root(run_dir: Path) -> Path:
    real = run_dir.resolve()
    if len(real.parents) < 3 or real.parents[1].name != "cases":
        raise _NoResign(
            "the run folder is not under <output>/cases/, so it cannot be re-signed; "
            "use --no-resign to write the report without re-signing"
        )
    return real.parents[2]


def _precheck(run_dir: Path, force: bool, extra: frozenset[str] = frozenset()) -> None:
    """Refuse before writing anything when the signed run has changed (or cannot be signed)."""
    try:
        from forensic_analyze import signing  # noqa: PLC0415
    except ImportError as exc:
        raise _NoResign(
            "forensic_analyze is not installed to check and re-sign the run; "
            "use --no-resign to write the report without re-signing"
        ) from exc
    try:
        signing.check_before_resign(
            run_dir,
            _output_root(run_dir),
            (REPLACED_BEFORE | extra).__contains__,
            force=force,
            tool=TOOL_NAME,
        )
    except signing.ResignRefused as exc:
        raise _NoResign(f"{exc}. Explain the change first, or use --force (logged)") from exc
    except (signing.SigningError, OSError) as exc:
        raise _NoResign(
            f"the run cannot be re-signed ({exc}); run it with sudo, "
            "or use --no-resign to write the report without re-signing"
        ) from exc


def _resign(run_dir: Path, force: bool, extra: frozenset[str] = frozenset()) -> tuple[bool, str]:
    """Re-hash and re-sign a finished run after the report changed. Returns (ok, status)."""
    from forensic_analyze import signing  # noqa: PLC0415

    try:
        res = signing.resign(
            run_dir,
            _output_root(run_dir),
            (REPLACED_AFTER | extra).__contains__,
            force=force,
            tool=TOOL_NAME,
            reason="case accounts rebuilt and report re-rendered"
            if extra
            else "report re-rendered",
        )
    except (signing.SigningError, OSError, _NoResign) as exc:
        return False, f"outputs.sha256 was not rewritten: {exc}"
    if res.error:
        return False, f"outputs.sha256 was rewritten but not signed: {res.error}"
    status = "outputs.sha256 and its signature were rewritten to include the new report"
    if force:
        status += " (--force given; recorded in logs/run.jsonl and the session log)"
    return True, status


def _rebuild_case_sqlite(run_dir: Path) -> None:
    """Rebuild case.sqlite with the case's account table (``--case-accounts``)."""
    try:
        from forensic_analyze import export_sqlite, findings  # noqa: PLC0415
    except ImportError as exc:
        raise render.ReportError(
            "forensic_analyze is not installed to rebuild case.sqlite"
        ) from exc
    try:
        export_sqlite.build(run_dir)
    except findings.SchemaError as exc:
        raise render.ReportError(f"case.sqlite could not be rebuilt ({exc})") from exc
    with contextlib.suppress(OSError):
        sessionlog.log_event(TOOL_NAME, "case_accounts_rebuilt", run_dir=str(run_dir))


def _case(args: argparse.Namespace) -> int:
    """Task 4K.6: the case report, beside the case page; the runs are only read."""
    from evidence_report import casereport  # noqa: PLC0415 - only for --case

    if not args.case:
        print(f"{TOOL_NAME}: give a run folder, or --case CASE_DIR.", file=sys.stderr)
        return 2
    case = Path(args.case)
    if not case.is_dir():
        print(f"{TOOL_NAME}: {case} is not a case folder (<output>/cases/<case>).", file=sys.stderr)
        return 2
    try:
        out = casereport.build(
            case,
            use_model=not args.no_model,
            model_url=args.model_url,
            start_server=not args.no_start,
            seed=args.seed,
        )
    except (render.ReportError, inputs.InputError, llm.LlmError, OSError, ValueError) as exc:
        with contextlib.suppress(OSError):
            sessionlog.log_event(TOOL_NAME, "case_report_failed", case=str(case), error=str(exc))
        print(f"{TOOL_NAME}: the case report was not written: {exc}", file=sys.stderr)
        return 1
    if out is None:
        print(f"{TOOL_NAME}: case {case.name} has fewer than two runs to lay together; each "
              "run's own report is its report.")  # fmt: skip
        return 0
    print(out[0])
    print(out[1])
    return 0


def main(argv: list[str] | None = None) -> int:  # noqa: PLR0911 - one exit per outcome
    args = parse_args(argv)
    if args.case or not args.run_dir:
        return _case(args)
    run_dir = Path(args.run_dir)
    if not run_dir.is_dir():
        print(
            f"{TOOL_NAME}: {run_dir} is not a folder. Give the run folder that holds run.json.",
            file=sys.stderr,
        )
        return 2
    settings = None
    if args.data_chars or args.max_calls:
        settings = mapreduce.Settings()
        if args.data_chars:
            settings.data_chars = max(500, args.data_chars)
        if args.max_calls:
            settings.max_calls = max(0, args.max_calls)
    resign = (run_dir / "outputs.sha256").exists() and not args.no_resign
    extra = CASE_SQLITE if args.case_accounts else frozenset()
    if resign:
        try:
            _precheck(run_dir, args.force, extra)
        except _NoResign as exc:
            with contextlib.suppress(OSError):
                sessionlog.log_event(
                    TOOL_NAME, "report_refused", run_dir=str(run_dir), reason=str(exc)
                )
            print(f"{TOOL_NAME}: the report was not written: {exc}.", file=sys.stderr)
            return 1
    try:
        if args.case_accounts:
            _rebuild_case_sqlite(run_dir)
        html_path, md_path = render.build(
            run_dir,
            use_model=not args.no_model,
            model_url=args.model_url,
            start_server=not args.no_start,
            seed=args.seed,
            settings=settings,
        )
    except (render.ReportError, inputs.InputError, llm.LlmError) as exc:
        with contextlib.suppress(OSError):
            sessionlog.log_event(TOOL_NAME, "report_failed", run_dir=str(run_dir), error=str(exc))
        print(f"{TOOL_NAME}: the report was not written: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        with contextlib.suppress(OSError):
            sessionlog.log_event(TOOL_NAME, "report_failed", run_dir=str(run_dir), error=str(exc))
        print(
            f"{TOOL_NAME}: the report was not written ({exc.strerror or exc}). "
            "Check that the output drive is writable and has free space, then run it again.",
            file=sys.stderr,
        )
        return 1
    print(html_path)
    print(md_path)
    if resign:
        ok, status = _resign(run_dir, args.force, extra)
        with contextlib.suppress(OSError):
            sessionlog.log_event(
                TOOL_NAME, "report_resigned", run_dir=str(run_dir), status=status, ok=ok
            )
        print(status, file=sys.stderr)
        if not ok:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
