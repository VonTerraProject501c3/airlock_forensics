#!/usr/bin/env python3
"""Keep a private archive of every pinned download, so builds and staging survive a publisher
going away (decision log 2026-11-20).

Usage:
  archive_assets.py sync   --archive DIR [--only ID[,ID...]] [--no-clamav] [--cvd-state DIR]
  archive_assets.py verify --archive DIR

Layout of DIR (``build.sh --mirror DIR`` and ``fetch-assets --mirror DIR`` read the same):

  pins/<pin id>/<file>         every pin with a SHA-256 (stages build, image and assets); <file>
                               is the last part of the pin's URL
  pypi/<file>                  every hashed requirement in ansible/roles/*/files/*requirements.txt
                               and scripts/cvdupdate-requirements.txt
  clamav/<YYYY-MM-DD>/<name>   ClamAV databases fetched with Cisco's cvdupdate on that day (they
                               have no pinned hash; ClamAV's signature is their check).
                               cvdupdate's venv and state stay on this computer (--cvd-state,
                               default ~/.cache/airlock/archive-cvdupdate): a venv needs symlinks,
                               which an exFAT archive drive does not have
  SHA256SUMS                   rewritten by every run: the files that matched their pins
  archive.json                 what the last run checked, and what is missing or wrong

``sync`` downloads what is missing or wrong (https only, resumed with an HTTP Range request),
checks the SHA-256 before moving the file into place, and then verifies the whole archive.
``verify`` only re-hashes. Both exit 1 while anything is missing or does not match.

Not archived: pins with no SHA-256 other than ClamAV's (MalwareBazaar, off in every profile and
needing the abuse.ch key), and apt packages (the image build reads the dated snapshot.ubuntu.com).
Files that no pin names any more are listed as ``unreferenced`` and left alone.

The archive is for the project's own builds. What each file's licence allows is in
docs/licenses.md ("Licence vetting"); the archive is never published.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import importlib.util
import json
import os
import re
import shutil
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from types import ModuleType
from typing import Any

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
PINS = REPO / "ansible" / "group_vars" / "all" / "pins.yml"
USER_AGENT = "airlock-archive-assets/1"
CHUNK = 1024 * 1024
TIMEOUT = float(os.environ.get("AIRLOCK_FETCH_TIMEOUT", "60"))
PYPI_JSON = os.environ.get("AIRLOCK_PYPI_JSON", "https://pypi.org/pypi")
REQ_RE = re.compile(r"^([A-Za-z0-9_.\-]+)==([^\s\\;]+)")
HASH_RE = re.compile(r"--hash=sha256:([0-9a-f]{64})")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")


def _load(name: str, filename: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    if spec is None or spec.loader is None:  # pragma: no cover - shipped beside this file
        raise SystemExit(f"archive-assets: cannot load {filename}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod  # dataclasses look their module up there
    spec.loader.exec_module(mod)
    return mod


CP = _load("airlock_check_pins", "check-pins.py")
FA = _load("airlock_fetch_assets", "fetch_assets.py")


class ArchiveError(Exception):
    """One file could not be archived; the run goes on with the next."""


def say(msg: str) -> None:
    print(f"archive-assets: {msg}", flush=True)


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def url_name(url: str) -> str:
    """The file name an archive keeps for a URL: the last part of its path."""
    name = PurePosixPath(urllib.parse.urlsplit(url).path).name
    if not name or name in (".", "..") or "/" in name or "\\" in name:
        raise ArchiveError(f"no usable file name in {url}")
    return name


def pin_path(archive: Path, pin_id: str, url: str) -> Path:
    return archive / "pins" / pin_id / url_name(url)


# --------------------------------------------------------------------------- what to archive


@dataclass(frozen=True)
class Want:
    key: str  # pin id, or "pypi:<name>==<version>"
    url: str  # https URL, or "" for PyPI files until looked up
    sha256: str
    path: Path
    pypi: tuple[str, str] | None = None  # (name, version) for PyPI files


def pinned(archive: Path, pins: dict[str, Any]) -> tuple[list[Want], dict[str, str]]:
    """Every pin with a SHA-256, and the ones skipped with the reason."""
    wants: list[Want] = []
    skipped: dict[str, str] = {}
    for pid, pin in sorted(pins.items()):
        sha = pin.get("sha256")
        if pin.get("verify") == "vendor_signature":
            continue  # ClamAV: archived by date through cvdupdate
        if not (isinstance(sha, str) and SHA_RE.match(sha)):
            skipped[pid] = "no pinned SHA-256 (changes daily, or not pinned)"
            continue
        url = str(pin.get("url") or "")
        if not url.startswith("https://"):
            skipped[pid] = "the pin's URL is not https"
            continue
        wants.append(Want(pid, url, sha, pin_path(archive, pid, url)))
    return wants, skipped


def requirement_files() -> list[Path]:
    return [
        *sorted((REPO / "ansible" / "roles").glob("*/files/*requirements.txt")),
        HERE / "cvdupdate-requirements.txt",
    ]


def requirements(archive: Path) -> list[Want]:
    """One entry per hash in every hashed requirements file (a package can have several)."""
    seen: dict[str, Want] = {}
    for req in requirement_files():
        current: tuple[str, str] | None = None
        for line in req.read_text(encoding="utf-8").splitlines():
            m = REQ_RE.match(line.strip())
            if m:
                current = (m.group(1), m.group(2))
            for sha in HASH_RE.findall(line):
                if current and sha not in seen:
                    name, version = current
                    seen[sha] = Want(f"pypi:{name}=={version}", "", sha, archive / "pypi", current)
    return sorted(seen.values(), key=lambda w: (w.key, w.sha256))


def pypi_file(want: Want) -> tuple[str, str]:
    """(url, filename) of the PyPI file with this SHA-256."""
    if want.pypi is None:
        raise ArchiveError(f"{want.key} is not a PyPI file")
    name, version = want.pypi
    url = f"{PYPI_JSON}/{urllib.parse.quote(name)}/{urllib.parse.quote(version)}/json"
    try:
        with _open(url) as resp:
            meta = json.load(resp)
    except (OSError, ValueError, urllib.error.URLError) as exc:
        raise ArchiveError(f"PyPI lookup failed for {name}=={version}: {exc}") from exc
    for f in meta.get("urls") or []:
        if (f.get("digests") or {}).get("sha256") == want.sha256:
            return str(f["url"]), url_name(str(f["filename"]))
    raise ArchiveError(f"PyPI lists no file of {name}=={version} with SHA-256 {want.sha256}")


# --------------------------------------------------------------------------- download


def _open(url: str, headers: dict[str, str] | None = None) -> Any:
    if not url.lower().startswith("https://"):
        raise ArchiveError(f"refusing a non-https URL: {url}")
    # The scheme is checked just above: only https URLs reach urllib.
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, **(headers or {})})  # noqa: S310
    return urllib.request.urlopen(req, timeout=TIMEOUT)  # noqa: S310


def download(url: str, sha: str, dest: Path) -> None:
    """Fetch ``url`` to ``dest``, resuming ``dest.part``; refuse it unless its hash is ``sha``."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + ".part")
    have = part.stat().st_size if part.exists() else 0
    headers = {"Range": f"bytes={have}-"} if have else {}
    try:
        with _open(url, headers) as resp:
            mode = "ab" if have and getattr(resp, "status", 200) == 206 else "wb"
            with open(part, mode) as out:
                shutil.copyfileobj(resp, out, CHUNK)
    except urllib.error.HTTPError as exc:
        if not (exc.code == 416 and have):
            raise ArchiveError(f"{url}: HTTP {exc.code}; rerun to retry") from exc
    except (OSError, urllib.error.URLError) as exc:
        raise ArchiveError(f"{url}: {exc}; rerun to resume") from exc
    got = sha256_of(part)
    if got != sha:
        part.unlink(missing_ok=True)
        raise ArchiveError(
            f"{url} does not match its pinned SHA-256 (got {got[:16]}..., want {sha[:16]}...); "
            "it was deleted. Do not use it; check the pin and the source."
        )
    os.replace(part, dest)


# --------------------------------------------------------------------------- verify


def _files_under(root: Path) -> Iterator[Path]:
    if root.is_dir():
        for p in sorted(root.rglob("*")):
            if p.is_file() and not p.name.endswith(".part"):
                yield p


def verify(archive: Path, pins: dict[str, Any]) -> dict[str, Any]:
    """Re-hash every wanted file; rewrite SHA256SUMS and archive.json. Returns the report."""
    wants, skipped = pinned(archive, pins)
    ok: list[tuple[str, Path]] = []
    missing: list[str] = []
    wrong: list[str] = []
    for w in wants:
        if not w.path.is_file():
            missing.append(w.key)
        elif sha256_of(w.path) == w.sha256:
            ok.append((w.sha256, w.path))
        else:
            wrong.append(w.key)
    by_hash = {sha256_of(p): p for p in _files_under(archive / "pypi")}
    for w in requirements(archive):
        if w.sha256 in by_hash:
            ok.append((w.sha256, by_hash[w.sha256]))
        else:
            missing.append(w.key)
    wanted = {p for _, p in ok} | {w.path for w in wants}
    unreferenced = [
        str(p.relative_to(archive))
        for top in ("pins", "pypi")
        for p in _files_under(archive / top)
        if p not in wanted
    ]
    clamav = sorted(d.name for d in (archive / "clamav").glob("????-??-??") if d.is_dir())
    for day in clamav[-1:]:
        ok += [(sha256_of(p), p) for p in _files_under(archive / "clamav" / day)]
    lines = sorted(f"{sha}  {p.relative_to(archive).as_posix()}" for sha, p in ok)
    _write(archive / "SHA256SUMS", "".join(f"{line}\n" for line in lines))
    report = {
        "checked_at": dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "pins_sha256": sha256_of(PINS) if PINS.is_file() else None,
        "files_ok": len(ok),
        "missing": sorted(missing),
        "mismatch": sorted(wrong),
        "skipped": dict(sorted(skipped.items())),
        "unreferenced": unreferenced,
        "clamav_latest": clamav[-1] if clamav else None,
        "ok": not missing and not wrong,
    }
    _write(archive / "archive.json", json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def _write(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


# --------------------------------------------------------------------------- sync


def sync(
    archive: Path,
    pins: dict[str, Any],
    only: set[str] | None,
    *,
    clamav: bool,
    cvd_state: Path | None = None,
) -> int:
    failures = 0
    wants, _skipped = pinned(archive, pins)
    for w in wants:
        if only and w.key not in only:
            continue
        if w.path.is_file() and sha256_of(w.path) == w.sha256:
            continue
        say(f"downloading {w.key}: {w.url}")
        try:
            download(w.url, w.sha256, w.path)
        except ArchiveError as exc:
            failures += 1
            say(f"FAILED {w.key}: {exc}")
    have = {sha256_of(p) for p in _files_under(archive / "pypi")}
    for w in requirements(archive):
        if (only and w.key.split("==")[0].removeprefix("pypi:") not in only) or w.sha256 in have:
            continue
        try:
            url, name = pypi_file(w)
            say(f"downloading {w.key}: {name}")
            download(url, w.sha256, archive / "pypi" / name)
            have.add(w.sha256)
        except ArchiveError as exc:
            failures += 1
            say(f"FAILED {w.key}: {exc}")
    if clamav and not only:
        try:
            snapshot_clamav(archive, pins, cvd_state or default_cvd_state())
        except (ArchiveError, FA.FetchError) as exc:
            failures += 1
            say(f"FAILED ClamAV: {exc}")
    return failures


def default_cvd_state() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "airlock" / "archive-cvdupdate"


def snapshot_clamav(archive: Path, pins: dict[str, Any], state: Path) -> Path:
    """Run cvdupdate (venv and state in ``state``, on this computer) and copy today's databases
    into ``archive/clamav/<date>/``."""
    names = sorted(
        url_name(str(p["url"])) for p in pins.values() if p.get("verify") == "vendor_signature"
    )
    db = FA.Cvdupdate(state).database_dir()
    day = archive / "clamav" / dt.datetime.now(dt.UTC).strftime("%Y-%m-%d")
    day.mkdir(parents=True, exist_ok=True)
    for name in names:
        src = db / name
        if not src.is_file():
            raise ArchiveError(f"cvdupdate did not produce {name}")
        tmp = day / (name + ".part")
        shutil.copyfile(src, tmp)
        os.replace(tmp, day / name)
    say(f"ClamAV databases saved in {day.relative_to(archive)}: {', '.join(names)}")
    return day


# --------------------------------------------------------------------------- main


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="archive_assets.py", description=__doc__.split("\n\n")[0])
    ap.add_argument("command", choices=("sync", "verify"))
    ap.add_argument("--archive", required=True, help="the archive folder (an external drive)")
    ap.add_argument("--only", default="", help="sync: these pin ids or PyPI names only")
    ap.add_argument("--no-clamav", action="store_true", help="sync: skip the ClamAV snapshot")
    ap.add_argument("--cvd-state", help="sync: cvdupdate's venv and state (default: in ~/.cache)")
    ap.add_argument("--pins", default=str(PINS), help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    archive = Path(args.archive)
    if not archive.is_dir():
        print(f"archive-assets: {archive} is not a folder", file=sys.stderr)
        return 2
    pins = CP.load_yaml(Path(args.pins))["pins"]
    failures = 0
    if args.command == "sync":
        only = {x for x in args.only.split(",") if x} or None
        failures = sync(
            archive,
            pins,
            only,
            clamav=not args.no_clamav,
            cvd_state=Path(args.cvd_state).expanduser() if args.cvd_state else None,
        )
    report = verify(archive, pins)
    say(
        f"{report['files_ok']} file(s) match their pins; {len(report['missing'])} missing, "
        f"{len(report['mismatch'])} wrong, {len(report['unreferenced'])} unreferenced; "
        f"ClamAV snapshot {report['clamav_latest'] or 'none'}"
    )
    for key in report["missing"]:
        say(f"missing: {key}")
    for key in report["mismatch"]:
        say(f"WRONG (does not match its pin): {key}")
    return 0 if report["ok"] and not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
