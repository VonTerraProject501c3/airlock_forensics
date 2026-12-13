"""forensic-view (task 4H.2): open a finished run's ``report.html`` in GNOME Web or its
``case.sqlite`` in DB Browser for SQLite, on this computer only. ``--review`` (task 4I.27)
first builds the review page (``forensic_analyze.review``) beside the run and opens it in GNOME
Web, with the review folder and the run folder read-only. ``--home`` (task 4J.4) builds the
run's home page (``forensic_analyze.homepage``, and the review page when it is missing) and
opens it the same way. ``--guide`` (task 4I.8) renders the
analyst's guide (``forensic_analyze.guidepage``) to ``/run/airlock/guide/`` and opens its
Start-here page the same way; it needs no run.

The viewer is started by systemd in a transient unit, as the analyst, with:

* ``PrivateNetwork=yes``: a network namespace of its own that holds only a loopback device,
  so no address can load whatever is typed or clicked. AIRLOCK has no network in any case;
  this keeps the viewer cut off even from a service on the same machine;
* ``ReadOnlyPaths=`` on the run folder: the viewer cannot change the run, whatever its menus
  offer. DB Browser is also started with ``--read-only``.

Only four file names are opened, ``report.html``, ``case.sqlite``, ``review.html`` and the home
page ``index.html``, and
only as files: an
argument that is an address (``http:``, ``file:``, anything with a scheme) is refused. Text
from evidence is never part of a command line here: the only argument that reaches the viewer
is the path of a file AIRLOCK wrote.

``--self-test`` starts a probe with the same network setting and checks that it sees no
device but loopback, in a namespace that is not the system's.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import pwd
import re
import shutil
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from airlock_common import paths, proc, sessionlog

TOOL = "forensic-view"
REPORT = "report.html"
DATABASE = "case.sqlite"
REVIEW = "review.html"
BROWSER = "epiphany"
DB_BROWSER = "sqlitebrowser"
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
# Session variables the desktop gives the analyst; sudo passes only some of them on.
_PASS_ENV = ("DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY", "LANG", "XDG_SESSION_TYPE")
_ISOLATION = ("PrivateNetwork=yes",)
_PROBE = (
    "import json, os, socket\n"
    "print(json.dumps({'ns': os.readlink('/proc/self/ns/net'),"
    " 'devices': sorted(n for _i, n in socket.if_nameindex())}))\n"
)

Runner = Callable[[Sequence[str]], proc.Result]


class ViewError(Exception):
    """Refused. The text says why and what to do."""


def latest_run() -> Path | None:
    """The run folder (``cases/<case>/<run>``) whose ``run.json`` was written last."""
    runs = [p.parent for p in (paths.output_dir() / "cases").glob("*/*/run.json")]
    return max(runs, key=lambda p: (p.joinpath("run.json").stat().st_mtime, str(p)), default=None)


def resolve(target: str | None, *, database: bool, review: bool = False) -> Path:
    """The file to open: ``report.html`` or ``case.sqlite`` of a run folder, as a real path;
    with ``review``, the run folder itself (the page is built from it)."""
    wanted = DATABASE if database else REPORT
    if review:
        wanted = DATABASE  # the review page is built from the run's database
    if target is None:
        run = latest_run()
        if run is None:
            raise ViewError(
                f"no finished run under {paths.output_dir() / 'cases'}. Run forensic-analyze first"
            )
        path = run / wanted
    else:
        if _SCHEME.match(target) or "://" in target:
            raise ViewError(
                f"{TOOL} opens a file on this computer, never an address. Give a run folder, "
                f"or its {REPORT} or {DATABASE}"
            )
        path = Path(target)
        if path.is_dir():
            path = path / wanted
    if path.name not in (REPORT, DATABASE):
        raise ViewError(f"{TOOL} opens only {REPORT} and {DATABASE} of a run folder")
    if path.is_symlink() or not path.is_file():
        what = "the report" if path.name == REPORT else "the case database"
        raise ViewError(
            f"{what} is not there: {path}. A run writes it when it finishes; "
            "evidence-report RUN_FOLDER writes the report again"
        )
    return path.resolve(strict=True)


def desktop_user() -> pwd.struct_passwd:
    """The analyst whose desktop shows the window: the user who called sudo."""
    uid = int(os.environ.get("SUDO_UID") or os.getuid())
    if uid == 0:
        raise ViewError(
            "a viewer never runs as root. Start it from the analyst's desktop (the AIRLOCK "
            f"menu entries), or as that user with 'sudo {TOOL}'"
        )
    try:
        return pwd.getpwuid(uid)
    except KeyError as exc:
        raise ViewError(f"user {uid} is not known on this system") from exc


def session_env(user: pwd.struct_passwd, environ: Mapping[str, str]) -> dict[str, str]:
    runtime = Path(environ.get("AIRLOCK_VIEW_RUNTIME_DIR") or f"/run/user/{user.pw_uid}")
    env = {
        "HOME": user.pw_dir,
        "USER": user.pw_name,
        "LOGNAME": user.pw_name,
        "XDG_RUNTIME_DIR": str(runtime),
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus",
        # Task 4J.14: on 2026-12-01 and 02 GNOME Web's web process crashed twice on the
        # test laptop (two graphics chips) with an idle page open; WebKit's DMA-BUF
        # renderer is the known cause on such laptops, and this turns it off.
        "WEBKIT_DISABLE_DMABUF_RENDERER": "1",
    }
    for name in _PASS_ENV:
        if environ.get(name):
            env[name] = environ[name]
    if "WAYLAND_DISPLAY" not in env:
        sockets = sorted(p.name for p in runtime.glob("wayland-[0-9]*") if p.is_socket())
        if sockets:
            env["WAYLAND_DISPLAY"] = sockets[0]
    if "WAYLAND_DISPLAY" not in env and "DISPLAY" not in env:
        raise ViewError(
            "no desktop session found for the viewer window. Start it from the AIRLOCK menu "
            "on the analyst's desktop"
        )
    return env


def review_page(run_dir: Path) -> tuple[Path, Path]:
    """Build the review page for ``run_dir``; ``(review.html, run folder)``."""
    from forensic_analyze import review  # noqa: PLC0415 - only for --review

    try:
        return review.build(run_dir), run_dir
    except (review.ReviewError, OSError, ValueError) as exc:
        raise ViewError(f"the review page could not be built: {exc}") from exc


def home_page(run_dir: Path) -> tuple[Path, Path]:
    """Build the run's home page (and its review page if missing); ``(index.html, run)``."""
    from forensic_analyze import homepage, review  # noqa: PLC0415 - only for --home

    try:
        if not (review.review_dir(run_dir) / review.REVIEW_NAME).is_file():
            review.build(run_dir)
        return homepage.build(run_dir), run_dir
    except (review.ReviewError, OSError, ValueError) as exc:
        raise ViewError(f"the results page could not be built: {exc}") from exc


def guide_page() -> Path:
    """Render the guide to the run directory; the Start-here page."""
    from forensic_analyze import guidepage  # noqa: PLC0415 - only for --guide

    try:
        return guidepage.build(paths.run_dir() / "guide").resolve()
    except OSError as exc:
        raise ViewError(f"the guide could not be shown: {exc}") from exc


def viewer_argv(path: Path) -> list[str]:
    if path.name == DATABASE:
        return [DB_BROWSER, "--read-only", str(path)]
    # A private instance keeps no history or profile from one look to the next.
    return [BROWSER, "--private-instance", path.as_uri()]


def unit_argv(
    path: Path,
    user: pwd.struct_passwd,
    env: Mapping[str, str],
    also_ro: Sequence[Path] = (),
    *,
    wait: bool = True,
) -> list[str]:
    argv = ["systemd-run", "--collect", "--quiet", *(["--wait"] if wait else []),
            "--service-type=exec"]  # fmt: skip
    argv += [f"--uid={user.pw_uid}", f"--gid={user.pw_gid}"]
    read_only = [f"ReadOnlyPaths={p}" for p in (path.parent, *also_ro)]
    for prop in (*_ISOLATION, *read_only):
        argv += ["-p", prop]
    for name in sorted(env):
        argv += ["-E", f"{name}={env[name]}"]
    return [*argv, "--", *viewer_argv(path)]


def open_detached(page: Path, also_ro: Sequence[Path] = (), run: Runner | None = None) -> None:
    """Task 4J.4: open a page AIRLOCK wrote in the viewer and return at once (a run's end)."""
    user = desktop_user()
    for tool in ("systemd-run", BROWSER):
        if shutil.which(tool) is None:
            raise ViewError(f"{tool} is not installed on this system")
    argv = unit_argv(page, user, session_env(user, os.environ), also_ro, wait=False)
    res = (run or _run)(argv)
    if res.returncode != 0:
        raise ViewError(f"the viewer did not start (exit {res.returncode}): {res.stderr[:200]}")
    with contextlib.suppress(OSError):
        sessionlog.log_event(TOOL, "viewer_opened", file=str(page), viewer=BROWSER)


def self_test(run: Runner) -> str:
    """Start a probe with the viewer's network setting; raise unless it is cut off."""
    argv = ["systemd-run", "--collect", "--quiet", "--wait", "--pipe"]
    for prop in _ISOLATION:
        argv += ["-p", prop]
    res = run([*argv, "--", sys.executable, "-I", "-c", _PROBE])
    try:
        seen = json.loads(res.stdout.strip().splitlines()[-1])
        namespace, devices = str(seen["ns"]), list(seen["devices"])
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        raise ViewError(
            f"the network check did not run (systemd-run exit {res.returncode}): "
            f"{res.stderr.strip()[:200]}"
        ) from exc
    own = os.readlink("/proc/self/ns/net")
    if res.returncode != 0 or namespace == own or devices != ["lo"]:
        raise ViewError(
            f"the viewer would not be cut off from the network (devices: {devices}; "
            f"own namespace: {namespace == own}). Do not use the viewers; report this"
        )
    return "the viewer runs with no network device but loopback, in a namespace of its own"


def _run(argv: Sequence[str]) -> proc.Result:
    return proc.run(argv, check=False)


def _fail(msg: str, *, pause: bool = False) -> int:
    print(f"{TOOL}: refused: {msg}.", file=sys.stderr)
    with contextlib.suppress(OSError):
        sessionlog.log_event(TOOL, "refused", message=msg)
    if pause and sys.stdin.isatty():
        # Started from the menu: keep the terminal open until the message has been read.
        with contextlib.suppress(EOFError, KeyboardInterrupt):
            input("Press Enter to close this window. ")
    return 1


def main(argv: list[str] | None = None, *, run: Runner = _run) -> int:
    ap = argparse.ArgumentParser(
        prog=TOOL,
        description="Open a finished run's report, or its case database read-only, in a "
        "window that has no network. With no argument: the newest run.",
    )
    ap.add_argument("target", nargs="?", help=f"a run folder, or its {REPORT} or {DATABASE}")
    ap.add_argument("--database", action="store_true", help=f"open {DATABASE}, not the report")
    ap.add_argument(
        "--guide", action="store_true", help="open the analyst's guide at its Start-here page"
    )
    ap.add_argument(
        "--review",
        action="store_true",
        help="build and open the review page: files by category, details, cleared pictures",
    )
    ap.add_argument(
        "--home",
        action="store_true",
        help="build and open the run's results page: report, review page, files, steps",
    )
    ap.add_argument("--self-test", action="store_true", help="check the network cut-off and exit")
    ap.add_argument(
        "--pause-on-error", action="store_true", help="wait for Enter after a refusal (menu use)"
    )
    args = ap.parse_args(argv)
    pause = args.pause_on_error
    if os.geteuid() != 0 and not os.environ.get("AIRLOCK_ALLOW_NONROOT"):
        sudo = shutil.which("sudo")
        if sudo is None:
            return _fail(f"must run as root. Run it as 'sudo {TOOL}'", pause=pause)
        keep = ",".join(_PASS_ENV)
        raw = sys.argv[1:] if argv is None else argv
        os.execv(sudo, [sudo, "-n", f"--preserve-env={keep}", "--", sys.argv[0], *raw])  # noqa: S606
    try:
        if args.self_test:
            print(f"{TOOL}: ok: {self_test(run)}")
            return 0
        also_ro: list[Path] = []
        path = (
            guide_page()
            if args.guide
            else resolve(args.target, database=args.database, review=args.review or args.home)
        )
        if args.home and not args.guide:
            path, run_dir = home_page(path.parent)
            also_ro.append(run_dir)
        elif args.review and not args.guide:
            path, run_dir = review_page(path.parent)
            also_ro.append(run_dir)
        user = desktop_user()
        for tool in ("systemd-run", viewer_argv(path)[0]):
            if shutil.which(tool) is None:
                raise ViewError(f"{tool} is not installed on this system")
        command = unit_argv(path, user, session_env(user, os.environ), also_ro)
    except ViewError as exc:
        return _fail(str(exc), pause=pause)
    with contextlib.suppress(OSError):
        sessionlog.log_event(TOOL, "viewer_opened", file=str(path), viewer=viewer_argv(path)[0])
    print(f"{TOOL}: opening {path} (no network; the run folder is read-only in this window)")
    res = run(command)
    if res.returncode != 0:
        return _fail(
            f"the viewer stopped with exit {res.returncode}: {res.stderr.strip()[:300]}",
            pause=pause,
        )
    return 0
