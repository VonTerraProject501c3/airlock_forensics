"""The "ask the database" window (task 4H.13): GTK 4, on the analyst's desktop, no listener.

``forensic-askdb [RUN_DIR]`` opens it for a finished run (default: the newest), and
``forensic-analyze`` opens it by itself when a run ends on a desktop. It is started by systemd
in a transient unit, as the analyst (``forensic_analyze.viewer`` finds the desktop session):

* ``IPAddressDeny=any`` with ``IPAddressAllow=localhost``: it can reach only the local model
  server (127.0.0.1); it opens no port of its own;
* ``ReadOnlyPaths=`` on the run folder: the signed run cannot change; questions are recorded
  beside it, under ``<OUTPUT>/review/`` (``airlock_ai.askdb.record``).

In the window: a question, the query the model wrote (it can be edited and run again), the row
count and the rows; then, on request, an AI summary labelled as AI output and not a finding,
with the model and prompt SHA-256, how many rows it saw, and a warning for any finding ID it
cites that was not among them. The questions of one window are one conversation (task 4I.19):
a follow-up is written with the earlier questions and queries in view, and each answer with the
earlier answers; the "Conversation" pane lists every turn, and "New conversation" starts afresh.
"Larger model" loads the largest tier this PC can hold with
system memory for this window only (an expiring override, removed when the window closes).
Test: tests/unit/test_askdb_window.py
"""

from __future__ import annotations

import argparse
import contextlib
import os
import re
import sys
import threading
import traceback
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from airlock_ai import askdb, benchmark, llm, probe
from airlock_ai import config as cfgmod
from airlock_common import paths, proc, sessionlog, timeutil

TOOL = "forensic-askdb"
COMMAND = "/usr/local/bin/forensic-askdb"
APP_ID = "org.airlock.AskDatabase"
DATABASE = "case.sqlite"
NO_WINDOW_ENV = "AIRLOCK_NO_REVIEW_WINDOW"
QUIT_AFTER_ENV = "AIRLOCK_ASKDB_QUIT_AFTER_S"  # tests: close the window after this many seconds
_ISOLATION = ("IPAddressDeny=any", "IPAddressAllow=localhost")
NOTICE = (
    "The model writes a query; the rows come straight from case.sqlite, read-only. "
    "An answer is AI output: it is not a finding and not evidence. Check every row it cites. "
    "Follow-up questions keep the earlier ones in mind until you start a new conversation."
)


def conversation_text(conv: Any) -> str:
    """The conversation pane: one block per turn (question, query, rows, AI answer)."""
    blocks = []
    for t in conv.turns:
        lines = [f"{t.turn}. {t.question}"]
        if t.error:
            lines.append(f"   Not answered: {t.error}")
        elif t.result is not None:
            cut = f" (first {len(t.result.rows)})" if t.result.truncated else ""
            lines.append(f"   {len(t.result.rows)} rows{cut} from: {t.sql}")
        if t.summary is not None:
            label = t.summary.label
            lines.append(f"   AI answer [{label}]: {t.summary.text or '(declined)'}")
            if t.summary.unknown_cited:
                lines.append(
                    f"   WARNING: cited but not in the rows: {', '.join(t.summary.unknown_cited)}"
                )
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks) or "No questions yet."


def in_worker(
    work: Callable[[], Any], done: Callable[[Any], None], post: Callable[[Callable[[], None]], Any]
) -> threading.Thread:
    """Run ``work`` in a thread and hand its result, or the exception it raised, to ``done``
    through ``post`` (the window's main loop). Task 4J.7: an error the worker did not expect
    once ended the thread silently and the window waited for ever; now every failure reaches
    the window as an error with its reason, and its traceback goes to the journal."""

    def body() -> None:
        try:
            out: Any = work()
        except Exception as exc:
            traceback.print_exc()
            out = (
                exc
                if isinstance(exc, KNOWN_ERRORS)
                else WindowError(f"{type(exc).__name__}: {exc}")
            )
        post(lambda: done(out))

    thread = threading.Thread(target=body, daemon=True)
    thread.start()
    return thread


class WindowError(Exception):
    """Refused; the text says why and what to do."""


# Errors whose own text is shown as it is; any other is shown with its type (task 4J.7).
KNOWN_ERRORS = (askdb.AskError, llm.LlmError, benchmark.BenchmarkError, WindowError, OSError)


# ---------------------------------------------------------------------------------------------
# launching (as root or the analyst; the window itself never runs as root)
# ---------------------------------------------------------------------------------------------


def database_of(run_dir: Path) -> Path:
    db = run_dir / DATABASE
    if not db.is_file():
        raise WindowError(f"{run_dir} has no {DATABASE}; the run has not finished its exports")
    return db


def unit_argv(run_dir: Path, user: Any, env: dict[str, str], *, wait: bool) -> list[str]:
    argv = ["systemd-run", "--collect", "--quiet", "--service-type=exec"]
    if wait:
        argv.append("--wait")
    argv += [f"--uid={user.pw_uid}", f"--gid={user.pw_gid}"]
    for prop in (*_ISOLATION, f"ReadOnlyPaths={run_dir}"):
        argv += ["-p", prop]
    env = {**env, "AIRLOCK_PYLIB": os.environ.get("AIRLOCK_PYLIB", "/opt/airlock/lib/python")}
    for name in sorted(env):
        argv += ["-E", f"{name}={env[name]}"]
    # The installed command puts AIRLOCK_PYLIB on sys.path, as every AIRLOCK command does.
    return [*argv, "--", COMMAND, "--show", str(run_dir)]


def launch(
    run_dir: Path, *, wait: bool, run: Callable[[Sequence[str]], proc.Result] | None = None
) -> None:
    """Open the window for ``run_dir`` on the analyst's desktop."""
    from forensic_analyze import viewer  # noqa: PLC0415 - the launcher's desktop helpers

    database_of(run_dir)
    try:
        user = viewer.desktop_user()
        env = viewer.session_env(user, os.environ)
    except viewer.ViewError as exc:
        raise WindowError(str(exc)) from exc
    argv = unit_argv(run_dir, user, env, wait=wait)
    res = (run or (lambda a: proc.run(a, check=False)))(argv)
    if res.returncode != 0:
        raise WindowError(
            f"the window did not start (systemd-run exit {res.returncode}): "
            f"{res.stderr.strip()[:200]}"
        )
    with contextlib.suppress(OSError):
        sessionlog.log_event(TOOL, "askdb_window_opened", run=str(run_dir))


def offer_after_run(run_dir: Path, *, interactive: bool, say: Callable[[str], None]) -> None:
    """Called by forensic-analyze when a run ends: open the window on a desktop, else say how."""
    if os.environ.get(NO_WINDOW_ENV) or not interactive or not (run_dir / DATABASE).is_file():
        return
    try:
        launch(run_dir, wait=False)
    except WindowError as exc:
        say(f"Ask the database: not opened ({exc}). Open it later with: forensic-askdb {run_dir}")
        return
    say("Ask the database: a window has opened for this run (forensic-askdb).")


# ---------------------------------------------------------------------------------------------
# opening the file of a row (task 4H.14)
# ---------------------------------------------------------------------------------------------

FORENSIC_ANALYZE = "/usr/local/bin/forensic-analyze"
_ID = re.compile(r"\bF-[0-9]{6,}\b")


def row_finding_id(columns: Sequence[str], values: Sequence[Any]) -> str:
    """The first finding ID in a row's finding_id, ai_finding_id or finding_ids cell, or ""."""
    for name in ("finding_id", "ai_finding_id", "finding_ids"):
        if name in columns:
            m = _ID.search(str(values[list(columns).index(name)] or ""))
            if m:
                return m.group(0)
    return ""


def open_argv(run_dir: Path, finding_id: str) -> list[str]:
    """``forensic-analyze --open`` as root (it reads the target); the viewer runs as the analyst."""
    if not _ID.fullmatch(finding_id):
        raise WindowError(f"{finding_id!r} is not a finding ID")
    return ["sudo", "-n", FORENSIC_ANALYZE, "--open", str(run_dir), "--finding", finding_id]


FORENSIC_ESCALATE = "/usr/local/bin/forensic-escalate"


def escalation_reason(run_dir: Path, finding_id: str) -> str:
    """Why opening this finding's file should offer escalation instead (task 4H.16), or ""."""
    from airlock_ai import escalate  # noqa: PLC0415
    from forensic_analyze import opener  # noqa: PLC0415

    for hit in escalate.case_hits(run_dir):
        if hit["finding_id"] == finding_id:
            return f"{hit['path']} is on the case hash list {hit['list']!r}"
    try:
        info = opener.locate(run_dir, finding_id)
    except opener.OpenRefused:
        return ""
    on_list = {h["path"] for h in escalate.case_hits(run_dir)}
    if info.path in on_list:
        return f"{info.path} is on a case hash list"
    if info.sensitive_flag == 1:
        return f"{info.path} was flagged by screening"
    return ""


def escalate_argv(run_dir: Path, finding_id: str) -> list[str]:
    if not _ID.fullmatch(finding_id):
        raise WindowError(f"{finding_id!r} is not a finding ID")
    return [
        "sudo",
        "-n",
        FORENSIC_ESCALATE,
        "--run",
        str(run_dir),
        "--finding",
        finding_id,
        "--yes",
    ]


def open_finding(
    run_dir: Path, finding_id: str, run: Callable[[Sequence[str]], proc.Result] | None = None
) -> str:
    """Open the file of ``finding_id``; returns the opener's last line for the status bar."""
    res = (run or (lambda a: proc.run(a, check=False, timeout=None)))(
        open_argv(run_dir, finding_id)
    )
    lines = [ln for ln in (res.stdout + "\n" + res.stderr).splitlines() if ln.strip()]
    last = lines[-1] if lines else f"forensic-analyze exited {res.returncode}"
    if res.returncode != 0:
        raise WindowError(last.removeprefix("forensic-analyze: "))
    return last


# ---------------------------------------------------------------------------------------------
# the model for this window
# ---------------------------------------------------------------------------------------------


def larger_run() -> benchmark.Run | None:
    """The largest tier this PC can run, split across card and memory if need be."""
    cfg = cfgmod.load_ai_config()
    choice = probe.choose_tier(config=cfg)
    runs = [r for r in benchmark.plan_runs(choice, cfg) if r.tier != choice.tier]
    best = max(runs, key=lambda r: probe.TIER_ORDER.index(r.tier), default=None)
    if best is None or probe.TIER_ORDER.index(best.tier) <= probe.TIER_ORDER.index(choice.tier):
        return None
    return best


def use_larger(client: llm.LlamaClient, run: benchmark.Run) -> None:
    choice = probe.choose_tier()
    benchmark.stop_server(client)
    benchmark.write_override(benchmark.override_doc(choice, run, timeutil.utcnow()))


def drop_larger(client: llm.LlamaClient) -> None:
    benchmark.stop_server(client)
    with contextlib.suppress(benchmark.BenchmarkError):
        benchmark.remove_override()


# ---------------------------------------------------------------------------------------------
# the window (GTK 4; imported only when shown)
# ---------------------------------------------------------------------------------------------


def show(run_dir: Path) -> int:  # noqa: PLR0915 - one window built in one place
    import gi  # noqa: PLC0415 - only the window needs GTK

    gi.require_version("Gtk", "4.0")
    from gi.repository import Gio, GLib, GObject, Gtk  # noqa: PLC0415

    if os.geteuid() == 0:
        print(f"{TOOL}: the window never runs as root.", file=sys.stderr)
        return 2
    db = database_of(run_dir)
    conn, schema = askdb.open_db(db)
    conn.close()  # task 4J.7: each query opens its own connection in the thread that runs it
    client = llm.LlamaClient(timeout=900)
    state: dict[str, Any] = {
        "server": None,
        "asked": None,
        "larger": None,
        "conversation": askdb.Conversation(),
    }

    class RowItem(GObject.Object):
        def __init__(self, values: list[Any]) -> None:
            super().__init__()
            self.values = values

    def background(work: Callable[[], Any], done: Callable[[Any], None]) -> None:
        in_worker(work, done, lambda f: GLib.idle_add(lambda: (f(), False)[1]))

    def on_activate(app: Gtk.Application) -> None:  # noqa: PLR0915 - the whole window
        win = Gtk.ApplicationWindow(application=app, title=f"Ask the database: {run_dir.name}")
        win.set_default_size(1100, 760)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        for side in ("top", "bottom", "start", "end"):
            getattr(box, f"set_margin_{side}")(12)
        win.set_child(box)

        notice = Gtk.Label(label=NOTICE, wrap=True, xalign=0)
        notice.add_css_class("dim-label")
        box.append(notice)

        row = Gtk.Box(spacing=6)
        question = Gtk.Entry(hexpand=True, placeholder_text="Ask a question about this run")
        ask_btn = Gtk.Button(label="Ask")
        larger = Gtk.CheckButton(label="Larger model (slower)")
        row.append(question)
        row.append(ask_btn)
        row.append(larger)
        box.append(row)

        status = Gtk.Label(label="Loading the model ...", xalign=0)
        box.append(status)

        sql_view = Gtk.TextView(monospace=True, wrap_mode=Gtk.WrapMode.WORD_CHAR)
        sql_view.set_size_request(-1, 70)
        sql_row = Gtk.Box(spacing=6)
        sql_frame = Gtk.Frame(label="Query (read-only; you may edit it)", hexpand=True)
        sql_frame.set_child(sql_view)
        run_btn = Gtk.Button(label="Run this query")
        sql_row.append(sql_frame)
        sql_row.append(run_btn)
        box.append(sql_row)

        store = Gio.ListStore(item_type=RowItem)
        selection = Gtk.SingleSelection(model=store, autoselect=False, can_unselect=True)
        columns = Gtk.ColumnView(model=selection, show_column_separators=True)
        scroller = Gtk.ScrolledWindow(vexpand=True, hexpand=True)
        scroller.set_child(columns)
        box.append(scroller)

        sum_btn = Gtk.Button(label="Answer from these rows (AI)")
        new_btn = Gtk.Button(label="New conversation")
        new_btn.set_tooltip_text("Forget the earlier questions; the next one starts afresh.")
        open_btn = Gtk.Button(label="Open the file of the selected row")
        open_btn.set_tooltip_text(
            "Copies the file out of the target read-only, checks it against the run's hash and "
            "shows it with no network. Files that screening flagged are not opened."
        )
        actions = Gtk.Box(spacing=6)
        actions.append(sum_btn)
        actions.append(open_btn)
        actions.append(new_btn)
        summary = Gtk.TextView(editable=False, wrap_mode=Gtk.WrapMode.WORD)
        summary.set_size_request(-1, 120)
        sum_frame = Gtk.Frame(label="AI answer: not a finding, not evidence", hexpand=True)
        sum_frame.set_child(summary)
        history = Gtk.TextView(editable=False, wrap_mode=Gtk.WrapMode.WORD)
        history.get_buffer().set_text("No questions yet.")
        hist_scroll = Gtk.ScrolledWindow(hexpand=True)
        hist_scroll.set_size_request(-1, 120)
        hist_scroll.set_child(history)
        hist_frame = Gtk.Frame(label="Conversation", hexpand=True)
        hist_frame.set_child(hist_scroll)
        lower = Gtk.Box(spacing=6)
        lower.append(sum_frame)
        lower.append(hist_frame)
        box.append(actions)
        box.append(lower)

        def show_history() -> None:
            history.get_buffer().set_text(conversation_text(state["conversation"]))

        def busy(on: bool) -> None:
            for w in (ask_btn, run_btn, sum_btn, open_btn, new_btn, larger, question):
                w.set_sensitive(not on)

        def show_rows(rows: askdb.Rows) -> None:
            for col in list(columns.get_columns()):
                columns.remove_column(col)
            store.remove_all()
            for i, name in enumerate(rows.columns):
                factory = Gtk.SignalListItemFactory()
                factory.connect(
                    "setup", lambda _f, item: item.set_child(Gtk.Label(xalign=0, selectable=True))
                )
                factory.connect(
                    "bind",
                    lambda _f, item, i=i: item.get_child().set_text(
                        "" if item.get_item().values[i] is None else str(item.get_item().values[i])
                    ),
                )
                columns.append_column(
                    Gtk.ColumnViewColumn(title=name, factory=factory, resizable=True)
                )
            for values in rows.rows:
                store.append(RowItem(values))
            cut = f" (only the first {askdb.MAX_ROWS} shown)" if rows.truncated else ""
            status.set_text(f"{len(rows.rows)} rows{cut} in {rows.seconds} s")

        def asked_done(out: Any) -> None:
            busy(False)
            if isinstance(out, Exception):
                status.set_text(f"Not answered: {out}")
                return
            state["asked"] = out
            sql_view.get_buffer().set_text(out.sql)
            summary.get_buffer().set_text("")
            if out.error:
                status.set_text(f"Not answered: {out.error}")
            elif out.result is not None:
                show_rows(out.result)
            show_history()
            with contextlib.suppress(OSError):
                askdb.record(run_dir, out)

        def on_ask(*_a: Any) -> None:
            text = question.get_text().strip()
            if not text:
                return
            busy(True)
            status.set_text("The model is writing a query ...")
            conv = state["conversation"]
            background(
                lambda: askdb.in_own_connection(
                    db, lambda c: askdb.ask(client, c, schema, text, conv)
                ),
                asked_done,
            )

        def on_run(*_a: Any) -> None:
            buf = sql_view.get_buffer()
            sql = buf.get_text(buf.get_start_iter(), buf.get_end_iter(), False).strip()
            base = state["asked"] or askdb.Asked(question=question.get_text().strip())

            def work() -> askdb.Asked:
                out = askdb.Asked(question=base.question, sql=sql)
                try:
                    out.result = askdb.in_own_connection(db, lambda c: askdb.run_sql(c, sql))
                except askdb.AskError as exc:
                    out.error = str(exc)
                conv = state["conversation"]
                if base in conv.turns:  # the edited query replaces that turn's query
                    out.conversation, out.turn = base.conversation, base.turn
                    conv.turns[conv.turns.index(base)] = out
                else:
                    conv.add(out)
                return out

            busy(True)
            background(work, asked_done)

        def summary_done(out: Any) -> None:
            busy(False)
            if isinstance(out, Exception):
                summary.get_buffer().set_text(f"No summary: {out}")
                return
            a = state["asked"]
            a.summary = out
            lines = [f"[{askdb.AI_LABEL}]"]
            lines.append(out.text or "The model declined to summarise these rows.")
            lines.append(
                f"Rows seen: {out.rows_given} of {out.rows_total}"
                + (" (rows were left out to fit the model)" if out.rows_left_out else "")
            )
            lines.append(f"Cited: {', '.join(out.cited) or 'no finding IDs'}")
            if out.unknown_cited:
                lines.append(f"WARNING: cited but not in the rows: {', '.join(out.unknown_cited)}")
            lines.append(
                f"Model {out.model_id} SHA-256 {out.model_sha256}; "
                f"prompt SHA-256 {out.prompt_sha256}"
            )
            summary.get_buffer().set_text("\n".join(lines))
            show_history()
            with contextlib.suppress(OSError):
                askdb.record(run_dir, a)

        def open_done(out: Any) -> None:
            busy(False)
            status.set_text(f"Not opened: {out}" if isinstance(out, Exception) else str(out))

        def on_open(*_a: Any) -> None:
            a = state["asked"]
            item = selection.get_selected_item()
            if a is None or a.result is None or item is None:
                status.set_text("Select a row first.")
                return
            fid = row_finding_id(a.result.columns, item.values)
            if not fid:
                status.set_text("This row has no finding ID, so there is no file to open.")
                return
            why = escalation_reason(run_dir, fid)
            if why:
                offer_escalation(fid, why)
                return
            busy(True)
            status.set_text(f"Copying and checking the file of {fid} ...")
            background(lambda: open_finding(run_dir, fid), open_done)

        def escalated(out: Any) -> None:
            busy(False)
            if isinstance(out, Exception):
                status.set_text(f"Not escalated: {out}")
            else:
                status.set_text("Escalated. Read the guidance below and follow it.")
                summary.get_buffer().set_text(out)

        def run_escalate(fid: str) -> str:
            res = proc.run(escalate_argv(run_dir, fid), check=False, timeout=None)
            if res.returncode != 0:
                raise WindowError((res.stderr or res.stdout).strip()[-300:] or "it failed")
            return res.stdout

        def offer_escalation(fid: str, why: str) -> None:
            from airlock_ai import escalate  # noqa: PLC0415

            dialog = Gtk.AlertDialog(
                message=f"{why} (finding {fid}). It is not opened here.",
                detail=escalate.WHAT_IT_DOES,
                buttons=["Not now", "Escalate now"],
                cancel_button=0,
                default_button=0,
            )

            def chosen(dlg: Gtk.AlertDialog, result: Any) -> None:
                try:
                    pick = dlg.choose_finish(result)
                except GLib.Error:
                    pick = 0
                with contextlib.suppress(OSError):
                    sessionlog.log_event(
                        TOOL, "escalation_offered", run=str(run_dir), finding_id=fid,
                        answer="yes" if pick == 1 else "no",
                    )  # fmt: skip
                if pick == 1:
                    busy(True)
                    status.set_text("Escalating ...")
                    background(lambda: run_escalate(fid), escalated)
                else:
                    status.set_text(f"Not opened: {why}. You can escalate later: forensic-escalate")

            dialog.choose(win, None, chosen)

        def on_summary(*_a: Any) -> None:
            a = state["asked"]
            if a is None or a.result is None or not a.result.rows:
                summary.get_buffer().set_text("Run a query with some rows first.")
                return
            busy(True)
            conv = state["conversation"]
            background(lambda: askdb.answer(client, a, conv), summary_done)

        def on_new(*_a: Any) -> None:
            state["conversation"] = askdb.Conversation()
            state["asked"] = None
            summary.get_buffer().set_text("")
            show_history()
            status.set_text("New conversation: the next question starts afresh.")

        def start_server() -> Any:
            srv = llm.LlamaServer(client)
            srv.__enter__()
            state["server"] = srv
            return llm.model_info(client)

        def server_done(out: Any) -> None:
            busy(False)
            if isinstance(out, Exception):
                status.set_text(f"The model did not load: {out}")
            else:
                status.set_text(f"Model ready: {out.model_id} ({out.tier or 'tier unknown'})")

        def on_larger(btn: Gtk.CheckButton) -> None:
            busy(True)
            status.set_text("Switching the model ...")

            def work() -> Any:
                if btn.get_active():
                    run = larger_run()
                    if run is None:
                        raise askdb.AskError("no larger tier is staged that this PC can run")
                    use_larger(client, run)
                    state["larger"] = run
                else:
                    drop_larger(client)
                    state["larger"] = None
                return start_server()

            background(work, server_done)

        def on_close(*_a: Any) -> bool:
            if state["larger"] is not None:
                drop_larger(client)
            elif state["server"] is not None:
                state["server"].__exit__(None, None, None)
            return False

        question.connect("activate", on_ask)
        ask_btn.connect("clicked", on_ask)
        run_btn.connect("clicked", on_run)
        sum_btn.connect("clicked", on_summary)
        open_btn.connect("clicked", on_open)
        new_btn.connect("clicked", on_new)
        larger.connect("toggled", on_larger)
        win.connect("close-request", on_close)
        busy(True)
        background(start_server, server_done)
        win.present()
        quit_after = os.environ.get(QUIT_AFTER_ENV)
        if quit_after:  # tests only: build, show, close
            print(f"{TOOL}: window shown with {len(schema.names)} tables and views", flush=True)
            GLib.timeout_add(
                int(float(quit_after) * 1000), lambda: (on_close(), app.quit(), False)[2]
            )

    app = Gtk.Application(application_id=APP_ID, flags=Gio.ApplicationFlags.NON_UNIQUE)
    app.connect("activate", on_activate)
    return app.run([sys.argv[0]])


# ---------------------------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    from forensic_analyze import viewer  # noqa: PLC0415

    ap = argparse.ArgumentParser(
        prog=TOOL,
        description="Open the 'ask the database' window for a finished run (default: the newest).",
    )
    ap.add_argument("run_dir", nargs="?", type=Path, help="the run folder (cases/<case>/<run>)")
    ap.add_argument("--show", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--no-wait", action="store_true", help="return once the window is open")
    ap.add_argument(
        "--pause-on-error", action="store_true", help="wait for Enter after a refusal (menu use)"
    )
    args = ap.parse_args(argv)

    def fail(msg: str, code: int) -> int:
        print(f"{TOOL}: {msg}.", file=sys.stderr)
        if args.pause_on_error and sys.stdin.isatty():
            with contextlib.suppress(EOFError, KeyboardInterrupt):
                input("Press Enter to close this window. ")
        return code

    run_dir = args.run_dir or viewer.latest_run()
    if run_dir is None:
        return fail(f"no finished run under {paths.output_dir() / 'cases'}", 2)
    run_dir = run_dir.resolve()
    try:
        if args.show:
            return show(run_dir)
        launch(run_dir, wait=not args.no_wait)
    except (WindowError, askdb.AskError) as exc:
        return fail(str(exc), 1)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
