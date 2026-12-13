"""scripts/archive_assets.py: the project's private archive of every pinned download (decision log
2026-11-20). Downloads are served from memory; nothing here touches the network."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

import archive_assets as aa


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


GOOD = b"pinned tool bytes\n" * 50
WHEEL = b"wheel bytes\n" * 20
PINS: dict[str, Any] = {
    "tool": {
        "url": "https://h.invalid/dl/tool-1.0.tar.gz",
        "sha256": sha(GOOD),
        "verify": "sha256",
    },
    "daily_db": {
        "url": "https://h.invalid/daily.cvd",
        "sha256": None,
        "verify": "vendor_signature",
    },
    "feed": {"url": "https://h.invalid/feed/", "sha256": None, "verify": "trusted_at_staging"},
    "plain": {"url": "http://h.invalid/x.bin", "sha256": "a" * 64, "verify": "sha256"},
}


class _Resp(io.BytesIO):
    status = 200


def _server(files: dict[str, bytes]) -> Any:
    @contextlib.contextmanager
    def _open(url: str, headers: dict[str, str] | None = None) -> Iterator[_Resp]:
        if not url.startswith("https://"):
            raise aa.ArchiveError(f"refusing a non-https URL: {url}")
        if url not in files:
            raise aa.ArchiveError(f"{url}: HTTP 404")
        yield _Resp(files[url])

    return _open


@pytest.fixture
def reqs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    req = tmp_path / "requirements.txt"
    req.write_text(f"# demo-1.0-py3-none-any.whl\ndemo==1.0 \\\n    --hash=sha256:{sha(WHEEL)}\n")
    monkeypatch.setattr(aa, "requirement_files", lambda: [req])
    return req


def test_pinned_takes_hashed_https_pins_only(tmp_path: Path) -> None:
    wants, skipped = aa.pinned(tmp_path, PINS)
    assert [w.key for w in wants] == ["tool"]
    assert wants[0].path == tmp_path / "pins" / "tool" / "tool-1.0.tar.gz"
    assert "feed" in skipped and "plain" in skipped  # no hash; not https
    assert "daily_db" not in skipped  # ClamAV goes to clamav/<date>/ through cvdupdate


def test_url_name_needs_a_file_name() -> None:
    assert aa.url_name("https://h.invalid/a/b.tar.gz?x=1") == "b.tar.gz"
    for url in ("https://h.invalid/", "https://h.invalid"):
        with pytest.raises(aa.ArchiveError):
            aa.url_name(url)


def test_download_refuses_a_mismatch_and_keeps_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(aa, "_open", _server({"https://h.invalid/a": b"tampered"}))
    dest = tmp_path / "pins" / "a" / "a"
    with pytest.raises(aa.ArchiveError, match="does not match its pinned SHA-256"):
        aa.download("https://h.invalid/a", sha(GOOD), dest)
    assert not dest.exists() and not dest.with_name("a.part").exists()


def test_sync_then_verify(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reqs: Path) -> None:
    pypi_meta = {"urls": [{"filename": "demo-1.0-py3-none-any.whl", "url": "https://files.invalid/demo.whl",
                           "digests": {"sha256": sha(WHEEL)}}]}  # fmt: skip
    files = {
        PINS["tool"]["url"]: GOOD,
        f"{aa.PYPI_JSON}/demo/1.0/json": json.dumps(pypi_meta).encode(),
        "https://files.invalid/demo.whl": WHEEL,
    }
    monkeypatch.setattr(aa, "_open", _server(files))
    assert aa.sync(tmp_path, PINS, None, clamav=False) == 0
    assert (tmp_path / "pins" / "tool" / "tool-1.0.tar.gz").read_bytes() == GOOD
    assert (tmp_path / "pypi" / "demo-1.0-py3-none-any.whl").read_bytes() == WHEEL
    report = aa.verify(tmp_path, PINS)
    assert report["ok"] and report["files_ok"] == 2 and not report["missing"]
    sums = (tmp_path / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    assert f"{sha(GOOD)}  pins/tool/tool-1.0.tar.gz" in sums
    assert json.loads((tmp_path / "archive.json").read_text(encoding="utf-8"))["ok"] is True
    # A second sync downloads nothing (every file already matches).
    monkeypatch.setattr(aa, "_open", _server({}))
    assert aa.sync(tmp_path, PINS, None, clamav=False) == 0


def test_verify_reports_missing_wrong_and_unreferenced(tmp_path: Path, reqs: Path) -> None:
    tool = tmp_path / "pins" / "tool" / "tool-1.0.tar.gz"
    tool.parent.mkdir(parents=True)
    tool.write_bytes(b"changed on the drive")
    old = tmp_path / "pins" / "dropped_pin" / "old.zip"
    old.parent.mkdir(parents=True)
    old.write_bytes(b"old")
    report = aa.verify(tmp_path, PINS)
    assert report["ok"] is False
    assert report["mismatch"] == ["tool"]
    assert report["missing"] == ["pypi:demo==1.0"]
    assert report["unreferenced"] == ["pins/dropped_pin/old.zip"]
    assert tool.read_bytes() == b"changed on the drive"  # verify never deletes anything
    assert (tmp_path / "SHA256SUMS").read_text(encoding="utf-8") == ""


def test_main_exit_status(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reqs: Path) -> None:
    pins_file = tmp_path / "pins.yml"
    pins_file.write_text(json.dumps({"pins": {"tool": PINS["tool"]}}), encoding="utf-8")
    archive = tmp_path / "archive"
    archive.mkdir()
    assert aa.main(["verify", "--archive", str(archive), "--pins", str(pins_file)]) == 1
    assert aa.main(["verify", "--archive", str(tmp_path / "nope"), "--pins", str(pins_file)]) == 2


FAKE_CVD = """#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
cfg = a[a.index("-c") + 1]
if a[:2] == ["config", "set"]:
    json.dump({"db": a[a.index("-d") + 1]}, open(cfg, "w"))
elif a[0] == "update":
    db = json.load(open(cfg))["db"]
    os.makedirs(db, exist_ok=True)
    for n in ("main.cvd", "daily.cvd"):
        open(os.path.join(db, n), "w").write("ClamAV-VDB:" + n)
"""


def test_clamav_snapshot_keeps_cvdupdate_state_off_the_archive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A venv needs symlinks, which an exFAT archive drive does not have (found 2026-11-20):
    cvdupdate's venv and state stay on this computer; only dated copies go to the archive."""
    cvd = tmp_path / "cvd"
    cvd.write_text(FAKE_CVD, encoding="utf-8")
    cvd.chmod(0o755)
    monkeypatch.setenv("AIRLOCK_CVD_COMMAND", str(cvd))
    archive, state = tmp_path / "archive", tmp_path / "state"
    archive.mkdir()
    pins = {n: {"url": f"https://database.invalid/{n}.cvd", "verify": "vendor_signature"}
            for n in ("main", "daily")}  # fmt: skip
    day = aa.snapshot_clamav(archive, pins, state)
    assert day.parent == archive / "clamav"
    assert sorted(p.name for p in day.iterdir()) == ["daily.cvd", "main.cvd"]
    assert (state / "config.json").is_file()
    assert not (archive / "cvdupdate").exists()
    assert aa.verify(archive, pins)["clamav_latest"] == day.name
