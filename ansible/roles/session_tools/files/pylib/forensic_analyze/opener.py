"""Open the file behind a finding in a sandboxed viewer (task 4H.14).

``forensic-analyze --open RUN_DIR --finding F-000123`` (and the "Open the file" button of the
review window, ``airlock_ai.askdb_window``):

1. ``locate``: the finding's file in the run's ``case.sqlite`` (``files``: path, hashes,
   screening flag) and in the inventory index (``modules/inventory/files.jsonl``: The Sleuth
   Kit address), or its carved copy in the run folder.
2. ``check_openable``: unflagged files only. A file flagged by screening is refused (deliberate
   viewing of a flagged file is task 4H.15), so is a picture or video that was not screened,
   and so is a file the run did not hash (its copy could not be checked).
3. The runner (``Run.open_file``) shows the target is the one the run was made from, copies the
   file out with ``icat`` through the read-only evidence handle (write tracer on), into a
   scratch folder outside the run, checks the copy's SHA-256 (else MD5) against the run's,
   records the opening in ``run.json`` (``followups``, kind ``open``: who, when, finding ID,
   hash) and signs the run again with the earlier signed list kept.
4. ``unit_argv``: the viewer runs as the analyst in a transient unit with no network
   (``PrivateNetwork=yes``), the whole filesystem read-only except the scratch folder
   (``ProtectSystem=strict``, an empty ``/home``, ``ReadWritePaths=`` the scratch folder),
   and its own ``/tmp`` and ``/var/tmp`` (private, gone with the unit). A PDF is shown as page
   pictures that ``pdftoppm`` renders in the same kind of unit, and an office document is
   first turned into PDF there. (evince is not used: its AppArmor profile refuses the display
   socket from inside the unit's mount namespace.) When the viewer closes, the scratch folder
   is deleted.

Test: tests/unit/test_opener.py, tests/functional/test_open_file.sh
"""

from __future__ import annotations

import contextlib
import csv
import os
import pwd
import re
import shutil
import sqlite3
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from forensic_analyze import findings, inventory_index

FINDING_ID_RE = findings.FINDING_ID_RE
DATABASE = "case.sqlite"
SCRATCH_ROOT_ENV = "AIRLOCK_OPEN_SCRATCH"
DEFAULT_SCRATCH_ROOT = "/run/airlock/open"
PICTURES = frozenset(
    [
        ".jpg",
        ".jpeg",
        ".png",
        ".gif",
        ".bmp",
        ".webp",
        ".tif",
        ".tiff",
        ".heic",
        ".heif",
        ".avif",
        ".ico",
        ".jfif",
        ".svg",
    ]
)
VIDEOS = frozenset(
    [".mp4", ".mov", ".avi", ".mkv", ".wmv", ".webm", ".m4v", ".mpg", ".mpeg", ".3gp", ".flv"]
)
AUDIO = frozenset([".mp3", ".wav", ".m4a", ".aac", ".flac", ".ogg", ".wma", ".opus"])
PDF = frozenset({".pdf"})
OFFICE = frozenset(
    [".doc", ".docx", ".odt", ".rtf", ".xls", ".xlsx", ".ods", ".csv", ".ppt", ".pptx", ".odp"]
)
TEXT = frozenset(
    [
        ".txt",
        ".log",
        ".ini",
        ".cfg",
        ".conf",
        ".xml",
        ".json",
        ".htm",
        ".html",
        ".md",
        ".ps1",
        ".bat",
        ".sh",
        ".py",
    ]
)
# Viewer per kind; the image installs each (session_tools_packages) and hides its own menu
# entry (harden_desktop), so it starts only from here.
VIEWERS: dict[str, list[str]] = {
    "picture": ["eog", "--new-instance"],
    "pages": ["eog", "--new-instance"],  # a folder of rendered PDF pages
    "video": ["totem"],
    "audio": ["totem"],
    "text": ["gnome-text-editor", "--standalone"],
}
_ISOLATION = (
    "PrivateNetwork=yes",
    "PrivateDevices=yes",
    "ProtectSystem=strict",
    "ProtectHome=tmpfs",
    "PrivateTmp=yes",
    "NoNewPrivileges=yes",
)
# Never the desktop's session bus: a viewer that a crafted file took over could ask the desktop
# to start something outside this unit. The conversion step gets no bus at all; a viewer gets a
# private bus of its own (some GNOME applications hang without one) that can start no service.
NO_BUS = "unix:path=/nonexistent/airlock-no-session-bus"
BUS_CONFIG = """<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:tmpdir=/tmp</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
"""


class OpenRefused(Exception):
    """The file is not opened; the text says why."""


@dataclass(frozen=True)
class FileInfo:
    finding_id: str
    evidence_id: str
    path: str
    filename: str
    volume_index: int
    inode: str  # The Sleuth Kit metadata address, "" for a carved copy
    inode_ref: str
    sha256: str
    md5: str
    size_bytes: int | None
    sensitive_flag: int | None
    carved_path: str  # relative to the run folder, for a carved copy

    @property
    def suffix(self) -> str:
        return Path(self.filename or self.path).suffix.lower()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def kind_of(suffix: str) -> str:
    for kind, exts in (
        ("picture", PICTURES),
        ("video", VIDEOS),
        ("audio", AUDIO),
        ("pdf", PDF),
        ("office", OFFICE),
        ("text", TEXT),
    ):
        if suffix in exts:
            return kind
    return "other"


# ---------------------------------------------------------------------------------------------
# which file
# ---------------------------------------------------------------------------------------------


def _finding(run_dir: Path, finding_id: str) -> dict[str, Any]:
    for row in findings.iter_findings(run_dir):
        if row.get("finding_id") == finding_id:
            return row
    raise OpenRefused(f"{finding_id} is not a finding of this run")


def locate(run_dir: Path, finding_id: str) -> FileInfo:
    """The file a finding belongs to, with the run's hashes, flag and address for it."""
    if not FINDING_ID_RE.match(finding_id):
        raise OpenRefused(f"{finding_id!r} is not a finding ID (F-000123)")
    row = _finding(run_dir, finding_id)
    db = run_dir / DATABASE
    if not db.is_file():
        raise OpenRefused("the run has no case.sqlite, so its files cannot be looked up")
    conn = sqlite3.connect(f"{db.resolve().as_uri()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        cands = conn.execute(
            "SELECT * FROM files WHERE evidence_id IS ? AND path IS ?",
            (row.get("evidence_id"), row.get("path")),
        ).fetchall()
    finally:
        conn.close()
    hit = [c for c in cands if finding_id in str(c["finding_ids"] or "").split()]
    if not hit:
        raise OpenRefused(f"{finding_id} does not belong to a file the run listed")
    f = dict(hit[0])
    ref = str(f.get("inode_ref") or row.get("inode_ref") or "")
    vol = int(ref[1:].split(":", 1)[0]) if re.match(r"^v\d+:", ref) else -1
    inode, carved = "", ""
    for entry in inventory_index.iter_files(run_dir, include_carved=True):
        if f.get("kind") == "carved" and entry.get("volume_index") == -1:
            if entry.get("path") == f["path"] and not entry.get("removed"):
                carved = str(entry.get("carved_path") or "")
                break
        elif (entry.get("volume_index"), entry.get("inode_ref"), entry.get("path")) == (
            vol,
            ref,
            f["path"],
        ):
            inode = str(entry.get("inode") or "")
            break
    if not inode and not carved:
        raise OpenRefused(f"{finding_id}: the run's file index has no address for {f['path']}")
    sha256, md5 = str(f.get("sha256") or ""), str(f.get("md5") or "")
    if not sha256 and not md5:
        sha256, md5 = triage_hashes(run_dir, str(f["path"]), f.get("size_bytes"))
    return FileInfo(
        finding_id=finding_id,
        evidence_id=str(f.get("evidence_id") or ""),
        path=str(f["path"]),
        filename=str(f.get("filename") or ""),
        volume_index=vol,
        inode=inode,
        inode_ref=ref,
        sha256=sha256,
        md5=md5,
        size_bytes=f.get("size_bytes"),
        sensitive_flag=f.get("sensitive_flag"),
        carved_path=carved,
    )


def triage_hashes(run_dir: Path, path: str, size: int | None) -> tuple[str, str]:
    """The SHA-256 and MD5 hash triage computed for ``path`` during the run, or ("", "").

    The triage lists (``modules/malware/triage/batch-*.csv``) name a file by its path and
    size only; two different files with the same path and size (on two volumes) are not
    told apart, so then nothing is returned.
    """
    found: set[tuple[str, str]] = set()
    for csv_path in sorted((run_dir / "modules" / "malware" / "triage").glob("batch-*.csv")):
        try:
            with csv_path.open(encoding="utf-8-sig", newline="") as fh:  # the lists open with a BOM
                for r in csv.DictReader(fh):
                    if r.get("path") != path:
                        continue
                    if size is not None and str(r.get("size_bytes") or "") != str(size):
                        continue
                    found.add((str(r.get("sha256") or "").lower(), str(r.get("md5") or "").lower()))
        except (OSError, csv.Error):
            continue
    return next(iter(found)) if len(found) == 1 else ("", "")


FLAGGED_WARNING = (
    "This file was flagged by screening as sexual or violent. You are about to view it on "
    "purpose. AIRLOCK cannot tell whether the people in it are adults. If it may show child "
    "sexual abuse material, stop now and follow your escalation procedure (forensic-escalate). "
    "This view is recorded in the run: who, when, the finding ID and the file's SHA-256."
)


def check_openable(info: FileInfo, *, allow_flagged: bool = False) -> None:
    """Unflagged files (a flagged one only when ``allow_flagged``), whose copy can be checked."""
    if info.sensitive_flag == 1 and not allow_flagged:
        raise OpenRefused(
            f"{info.finding_id} is a file screening flagged; it is not opened here. Deliberate "
            "viewing of a flagged file is for law-enforcement sessions only: forensic-analyze "
            "--open RUN_DIR --finding ID --view-flagged (task 4H.15)"
        )
    if kind_of(info.suffix) in ("picture", "video") and info.sensitive_flag is None:
        raise OpenRefused(
            f"{info.finding_id} is a picture or video that screening did not clear, so it is "
            "not opened (run the analysis with media screening first)"
        )
    if not info.sha256 and not info.md5:
        raise OpenRefused(
            f"{info.finding_id}: the run did not hash this file, so a copy could not be "
            "checked against it. Run the hash triage on the target first"
        )


def expected_hash(info: FileInfo) -> tuple[str, str]:
    return ("sha256", info.sha256) if info.sha256 else ("md5", info.md5)


def safe_name(info: FileInfo) -> str:
    """A file name for the copy: the original's characters that are safe, its extension."""
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(info.filename or "file").stem)[:80].strip("._")
    ext = info.suffix if re.fullmatch(r"\.[a-z0-9]{1,8}", info.suffix) else ""
    return f"{info.finding_id}_{stem or 'file'}{ext}"


# ---------------------------------------------------------------------------------------------
# where and how it is shown
# ---------------------------------------------------------------------------------------------


def scratch_root() -> Path:
    return Path(os.environ.get(SCRATCH_ROOT_ENV) or DEFAULT_SCRATCH_ROOT)


def make_scratch(user: pwd.struct_passwd, finding_id: str) -> Path:
    """``<root>/<finding>-<random>/`` owned by the analyst, 0700, with ``home/`` for the viewer."""
    root = scratch_root()
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o711)  # noqa: S103 - others may enter only a folder whose name they know
    folder = root / f"{finding_id}-{os.urandom(6).hex()}"
    (folder / "home").mkdir(parents=True)
    for p in (folder, folder / "home"):
        os.chmod(p, 0o700)
        with contextlib.suppress(PermissionError):
            os.chown(p, user.pw_uid, user.pw_gid)
    return folder


def drop_scratch(folder: Path) -> None:
    if folder.parent == scratch_root() and folder.name.startswith("F-"):
        shutil.rmtree(folder, ignore_errors=True)


PAGES_DIR = "pages"
MAX_PAGES = 50


def viewer_argv(copy: Path) -> list[str]:
    kind = kind_of(copy.suffix.lower())
    target = copy
    if kind in ("pdf", "office"):
        kind, target = "pages", copy.parent / PAGES_DIR
    if kind not in VIEWERS:
        raise OpenRefused(
            f"no viewer for {copy.suffix or 'files without an extension'}; nothing was opened"
        )
    return [*VIEWERS[kind], str(target)]


def prepare_argvs(copy: Path) -> list[list[str]]:
    """What runs before the viewer: office to PDF, then PDF pages to pictures (at most 50)."""
    kind = kind_of(copy.suffix.lower())
    steps = []
    pdf = copy
    if kind == "office":
        steps.append(convert_argv(copy))
        pdf = copy.with_suffix(".pdf")
    if kind in ("pdf", "office"):
        pages = copy.parent / PAGES_DIR
        steps.append(["mkdir", "-p", str(pages)])
        steps.append(
            ["pdftoppm", "-png", "-r", "110", "-l", str(MAX_PAGES), str(pdf), str(pages / "page")]
        )
    return steps


def convert_argv(copy: Path) -> list[str]:
    """An office document becomes a PDF beside it (LibreOffice with no GUI)."""
    return [
        "soffice",
        f"-env:UserInstallation={(copy.parent / 'home' / 'lo').as_uri()}",
        "--headless",
        "--norestore",
        "--convert-to",
        "pdf",
        "--outdir",
        str(copy.parent),
        str(copy),
    ]


def hidden_paths() -> list[str]:
    """What the viewer may not even read: the drives' data, AIRLOCK's state, other mounts."""
    from airlock_common import paths  # noqa: PLC0415

    return [str(p) for p in (paths.output_dir(), paths.assets_dir(), paths.state_dir())] + [
        "/media",
        "/mnt",
    ]


def private_bus(program: Sequence[str], scratch: Path) -> list[str]:
    """``program`` on a bus of its own with no services to start (``BUS_CONFIG``)."""
    conf = scratch / "home" / "bus.conf"
    conf.write_text(BUS_CONFIG, encoding="utf-8")
    return ["/usr/bin/dbus-run-session", f"--config-file={conf}", "--", *program]


def unit_argv(
    program: Sequence[str], scratch: Path, user: pwd.struct_passwd, env: Mapping[str, str]
) -> list[str]:
    argv = ["systemd-run", "--collect", "--quiet", "--wait", "--service-type=exec"]
    argv += [f"--uid={user.pw_uid}", f"--gid={user.pw_gid}"]
    props = [*_ISOLATION, f"ReadWritePaths={scratch}"]
    props += [f"InaccessiblePaths=-{p}" for p in hidden_paths()]  # "-": absent is fine
    for prop in props:
        argv += ["-p", prop]
    full = {
        **env,
        "HOME": str(scratch / "home"),
        "TMPDIR": "/tmp",  # noqa: S108 - the unit's own /tmp (PrivateTmp=yes)
        "DBUS_SESSION_BUS_ADDRESS": NO_BUS,
        "NO_AT_BRIDGE": "1",
        "GTK_A11Y": "none",
    }
    for name in sorted(full):
        argv += ["-E", f"{name}={full[name]}"]
    return [*argv, "--", *program]
