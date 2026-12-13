"""The output-space message (task 4I.13).

In the 2026-11-29 review the message said the output drive had 387.8 GB free, that the run "may
write up to 1.2 TB", and that "reading directly copies nothing from the drive", while the content
steps copy every picture, video, sound file and document they read. The message now says where
results go, what is written there and why, and what to do when it does not fit.
"""

from __future__ import annotations

from collections import namedtuple
from pathlib import Path

import pytest

from forensic_analyze import estimate, output

Usage = namedtuple("Usage", "total used free")
TB, GB = 10**12, 10**9


@pytest.fixture
def out_root(airlock_env: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    del airlock_env
    root = output.default_root()
    root.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(output.shutil, "disk_usage", lambda _p: Usage(400 * GB, 12 * GB, 388 * GB))
    return root


def _counts(pictures: int) -> estimate.Counts:
    fam = {"images": (1000, pictures), "video": (10, 50 * GB), "audio": (0, 0),
           "documents": (5, GB)}  # fmt: skip
    return estimate.Counts(100_000, 90_000, 4 * TB, fam, "the file list of run R-1")


def test_it_names_the_place_and_what_is_copied(out_root: Path) -> None:
    chk = output.check_space(out_root, ["inventory", "images", "video"], 5 * TB, image_mode=False)
    msg = output.space_message(chk)
    assert msg.startswith("Results go to the OUTPUT partition of the AIRLOCK drive")
    assert " in all, " in msg and " free." in msg
    assert "a copy of each picture and video it reads" in msg
    assert "not known until the file list is done" in msg
    assert "screening and describing a file needs the file itself" in msg
    assert "copies nothing" not in msg


def test_an_earlier_run_sizes_the_copies(out_root: Path) -> None:
    rec = output.check_space(out_root, ["inventory"], 5 * TB, image_mode=False)
    chk = output.check_space(
        out_root,
        ["inventory", "images", "video"],
        5 * TB,
        image_mode=False,
        counts=_counts(20 * GB),
    )
    assert chk.copies_bytes == 70 * GB
    assert chk.needed_bytes == rec.needed_bytes + 70 * GB
    assert "from an earlier run of this drive" in output.space_message(chk)
    assert chk.enough_space


def test_when_it_does_not_fit_it_says_what_to_do(out_root: Path) -> None:
    chk = output.check_space(
        out_root, ["inventory", "images", "documents"], 5 * TB, image_mode=False,
        counts=_counts(900 * GB),
    )  # fmt: skip
    assert not chk.enough_space
    msg = output.space_message(chk)
    assert "untick the steps that copy files (Images, Documents)" in msg
    assert "evidence-unlock-output" in msg and "can be resumed" in msg
    assert "Memory only" in msg


def test_copy_first_needs_room_for_the_whole_drive(out_root: Path) -> None:
    chk = output.check_space(out_root, ["inventory"], TB, image_mode=True)
    msg = output.space_message(chk)
    assert "copy of the whole drive" in msg and "read the drive directly" in msg


def test_another_drive_is_named_by_its_folder(tmp_path: Path, out_root: Path) -> None:
    del out_root
    assert output.place_of(tmp_path).startswith(str(tmp_path))
