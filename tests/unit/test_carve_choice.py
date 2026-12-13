"""Carving is chosen, never implied (task 4H.4): the measurement behind the wizard step, the
step itself (default no, the numbers shown, refused without room) and old runs on resume."""

from __future__ import annotations

import contextlib
import subprocess
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from airlock_common import ui
from forensic_analyze import carveplan, cli, fsdetect, output, presets, runner
from forensic_analyze import target as target_mod
from forensic_analyze.api import Volume

GIB = presets.GIB
SEARCH = "Unused space to search: " + target_mod.human_size(100 * GIB)
# 100 GiB unused, carved where it is: a fifth for the finds and 1 GiB spare, and no copy.
ROOM = target_mod.human_size(21 * GIB)
# The same where the carver cannot read the target: the copy of the unused space as well.
ROOM_COPY = target_mod.human_size(121 * GIB)


def test_free_clusters_counts_clear_bits_of_the_volume_only(tmp_path: Path) -> None:
    bitmap = tmp_path / "bitmap"
    # Clusters 0-3 and 8-11 in use, 4-7 free; the rest of the last byte is padding.
    bitmap.write_bytes(bytes([0x0F, 0xFF]))
    assert carveplan.free_clusters(bitmap, 12) == 4
    assert carveplan.free_clusters(bitmap) == 4
    bitmap.write_bytes(bytes(4))
    assert carveplan.free_clusters(bitmap) == 32
    # Padding bits past the last cluster are not free space, even when clear.
    assert carveplan.free_clusters(bitmap, 10) == 10
    assert carveplan.free_clusters(bitmap, 0) == 0
    # Larger than one read: the count carries across chunks.
    bitmap.write_bytes(bytes([0xFE]) * (carveplan._CHUNK + 3))
    assert carveplan.free_clusters(bitmap) == carveplan._CHUNK + 3
    assert carveplan.free_clusters(bitmap, carveplan._CHUNK * 8 + 1) == carveplan._CHUNK + 1


def _tool(bitmap: bytes | None, calls: list[list[str]], *, fsstat_rc: int = 0) -> Any:
    def tool(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        calls.append(list(argv))
        if argv[0] == "fsstat":
            return subprocess.CompletedProcess(argv, fsstat_rc, "Cluster Size: 4096\n", "")
        assert argv[0] == "icat" and argv[-1] == "6"
        if bitmap is None:
            return subprocess.CompletedProcess(argv, 1, "", "icat failed")
        Path(kw["stdout_path"]).write_bytes(bitmap)
        return subprocess.CompletedProcess(argv, 0, "", "")

    return tool


VOLUMES = [
    Volume(0, 1048576, 64 * 4096, "ntfs", "DATA"),
    Volume(1, 2097152, 5 * GIB, "exfat", "MEDIA"),
    Volume(2, 0, GIB, "bitlocker", "", bitlocker=True),
    Volume(3, 0, GIB, "unknown"),
]


def _as_root(monkeypatch: pytest.MonkeyPatch, root: bool) -> None:
    monkeypatch.setattr(carveplan.os, "geteuid", lambda: 0 if root else 1000)
    monkeypatch.setattr(carveplan.shutil, "which", lambda name: f"/usr/sbin/{name}")


def test_measure_reads_the_ntfs_allocation_map(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _as_root(monkeypatch, True)
    calls: list[list[str]] = []
    # 64 clusters: the first 16 in use, 48 free.
    spaces = carveplan.measure(
        "/dev/loop9",
        VOLUMES,
        tool=_tool(bytes([0xFF, 0xFF, 0, 0, 0, 0, 0, 0]), calls),
        workdir=tmp_path,
    )
    assert spaces == [
        carveplan.VolumeSpace(0, "ntfs", 48 * 4096, "bitmap"),
        # No map is read for other file systems: the whole volume, as the carve module assumes.
        carveplan.VolumeSpace(1, "exfat", 5 * GIB, "volume"),
    ]
    assert carveplan.total_bytes(spaces) == 48 * 4096 + 5 * GIB
    # Only the NTFS volume was looked at, by sector offset, and the map was not kept.
    assert [c[0] for c in calls] == ["fsstat", "icat"]
    assert calls[1][1:6] == ["-i", "raw", "-o", "2048", "/dev/loop9"]
    assert list(tmp_path.iterdir()) == []
    assert "allocation map" in spaces[0].describe()
    assert "whole volume" in spaces[1].describe()


@pytest.mark.parametrize(("bitmap", "fsstat_rc"), [(None, 0), (b"", 0), (b"\x00", 1)])
def test_measure_assumes_the_whole_volume_when_the_map_cannot_be_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bitmap: bytes | None, fsstat_rc: int
) -> None:
    _as_root(monkeypatch, True)
    spaces = carveplan.measure(
        "/dev/loop9", VOLUMES[:1], tool=_tool(bitmap, [], fsstat_rc=fsstat_rc), workdir=tmp_path
    )
    assert spaces == [carveplan.VolumeSpace(0, "ntfs", 64 * 4096, "volume")]
    assert list(tmp_path.iterdir()) == []


def test_method_is_in_place_unless_the_carver_cannot_read_the_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Task 4H.5: no copy of the unused space, except for an image format the carver cannot
    read, or a volume at an offset when no read-only device can be made for it."""
    at_start, at_offset = Volume(0, 0, GIB, "exfat"), Volume(1, 1048576, GIB, "ntfs")
    _as_root(monkeypatch, True)
    assert carveplan.method("/dev/loop9", at_offset)[0] == carveplan.IN_PLACE
    assert carveplan.method("disk.img", at_start)[0] == carveplan.IN_PLACE
    how, why = carveplan.method("ev.E01", at_start)
    assert how == carveplan.COPY and "image format" in why
    _as_root(monkeypatch, False)
    assert carveplan.method("disk.img", at_start)[0] == carveplan.IN_PLACE
    how, why = carveplan.method("disk.img", at_offset)
    assert how == carveplan.COPY and "not root" in why
    spaces = carveplan.measure("ev.E01", [at_start], tool=_tool(None, []), workdir=tmp_path)
    assert spaces == [carveplan.VolumeSpace(0, "exfat", GIB, "volume", carveplan.COPY)]
    assert carveplan.copied_bytes(spaces) == GIB
    assert "copied to the output drive" in spaces[0].describe()
    here = carveplan.VolumeSpace(0, "exfat", GIB, "volume")
    assert carveplan.copied_bytes([here]) == 0 and "copied" not in here.describe()


# ----- the wizard step -----


def _check(free: int, needed: int = GIB) -> output.OutputCheck:
    return output.OutputCheck("/out", free, needed, "", free >= needed, False)


@pytest.fixture
def step(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> dict[str, Any]:
    state: dict[str, Any] = {
        "spaces": [carveplan.VolumeSpace(0, "ntfs", 100 * GIB, "bitmap")],
        "measured": 0,
        "asked": [],
        "info": [],
    }

    @contextlib.contextmanager
    def evidence(cand: Any, method: str) -> Iterator[tuple[Any, Any, Path, Any]]:
        yield SimpleNamespace(path="/dev/loop9"), None, tmp_path, None

    def measure(*_a: Any, **_k: Any) -> list[carveplan.VolumeSpace]:
        state["measured"] += 1
        return list(state["spaces"])

    def ask_choice(title: str, prompt: str, choices: Any, **kw: Any) -> str:
        if [c[0] for c in choices] == ["no", "measure"]:  # task 4I.14: asked before measuring
            state["first"] = True
            return str(state.get("first_answer", "measure"))
        state["asked"].append((title, prompt, list(choices), kw))
        return str(state.get("answer", kw["default"]))

    monkeypatch.setattr(cli, "_evidence", evidence)
    monkeypatch.setattr(fsdetect, "detect", lambda *_a, **_k: [])
    monkeypatch.setattr(carveplan, "measure", measure)
    monkeypatch.setattr(ui, "ask_choice", ask_choice)
    monkeypatch.setattr(ui, "info", lambda title, text: state["info"].append((title, text)))
    monkeypatch.setattr(ui, "interactive", lambda: False)
    return state


def _pick(chk: output.OutputCheck, *argv: str, base: dict[str, Any] | None = None) -> str:
    args = cli.build_parser().parse_args(list(argv))
    return cli.pick_carve(args, base or {}, SimpleNamespace(size_bytes=500 * GIB), chk)  # type: ignore[arg-type]


def test_no_carving_unless_asked_for(step: dict[str, Any]) -> None:
    """Without a flag and without a person to ask, the answer is no and nothing is measured."""
    assert _pick(_check(1000 * GIB)) == "no"
    assert _pick(_check(1000 * GIB), "--yes") == "no"
    assert _pick(_check(1000 * GIB), "--carve-level", "no") == "no"
    # A preset is not a carving choice, whatever an older configuration meant by it.
    assert _pick(_check(1000 * GIB), "--preset", "full", base={"preset": "full"}) == "no"
    assert step["measured"] == 0 and step["asked"] == []


def test_flag_is_taken_when_the_output_drive_has_room(step: dict[str, Any]) -> None:
    # The carving room plus 1 GiB for the rest of the run.
    assert _pick(_check(22 * GIB), "--carve-level", "all") == "all"
    assert _pick(_check(22 * GIB), base={"carve": "all"}) == "all"
    assert step["measured"] == 2 and step["asked"] == []


def test_a_copied_volume_needs_room_for_the_copy(step: dict[str, Any]) -> None:
    step["spaces"] = [carveplan.VolumeSpace(0, "ntfs", 100 * GIB, "bitmap", carveplan.COPY)]
    with pytest.raises(runner.RunAborted) as err:
        _pick(_check(122 * GIB - 1), "--carve-level", "all")
    assert ROOM_COPY in str(err.value) and "copied to the output drive" in str(err.value)
    assert _pick(_check(122 * GIB), "--carve-level", "all") == "all"


def test_flag_is_refused_with_the_numbers_without_room(step: dict[str, Any]) -> None:
    with pytest.raises(runner.RunAborted) as err:
        _pick(_check(22 * GIB - 1), "--carve-level", "all", "--yes")
    text = str(err.value)
    assert "refused" in text and "not the room" in text
    assert SEARCH in text
    assert ROOM in text and "NOT ENOUGH ROOM" in text
    assert "larger output drive" in text


def test_wizard_step_shows_the_numbers_and_defaults_to_no(
    step: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ui, "interactive", lambda: True)
    assert _pick(_check(500 * GIB)) == "no"
    ((title, prompt, choices, kw),) = step["asked"]
    assert title == "Carving"
    assert kw["default"] == "no" and kw["flag"] == "--carve-level"
    assert [c[0] for c in choices] == ["no", "index", "chosen", "all"]
    assert SEARCH in prompt
    assert "allocation map" in prompt
    assert "about 3 h 0 min more" in prompt
    assert ROOM + " on the output drive." in prompt
    assert target_mod.human_size(500 * GIB) + " free" in prompt
    assert "in no preset" in prompt
    step["answer"] = "all"
    assert _pick(_check(500 * GIB)) == "all"


def test_wizard_step_does_not_offer_what_does_not_fit(
    step: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ui, "interactive", lambda: True)
    # 10 GiB free: keeping what is found does not fit, listing it does (task 4H.6).
    assert _pick(_check(10 * GIB)) == "no"
    ((_title, prompt, choices, _kw),) = step["asked"]
    assert [c[0] for c in choices] == ["no", "index"]
    five = target_mod.human_size(5 * GIB)
    assert f"Level 'index': about 3 h 0 min more, and about {five} on the output" in prompt
    assert "Level 'all'" in prompt and "NOT ENOUGH ROOM" in prompt
    step["asked"].clear()
    step["answer"] = "all"
    assert _pick(_check(3 * GIB)) == "no"
    assert step["asked"] == []
    ((title, text),) = step["info"]
    assert title == "Carving"
    assert "NOT ENOUGH ROOM" in text and ROOM in text
    assert target_mod.human_size(3 * GIB) + " free" in text
    assert "goes on without carving" in text


def _kinds(level: str, *argv: str, base: dict[str, Any] | None = None) -> list[str]:
    args = cli.build_parser().parse_args(list(argv))
    return cli.pick_carve_kinds(args, base or {}, level)


def test_kinds_to_keep_come_from_the_flag_in_family_order(step: dict[str, Any]) -> None:
    assert _kinds("chosen", "--carve-level", "chosen", "--carve-pick", "video, images") == [
        "images",
        "video",
    ]
    assert _kinds("index", "--carve-level", "index") == []
    with pytest.raises(cli.UsageError, match="goes with --carve-level chosen"):
        _kinds("all", "--carve-level", "all", "--carve-pick", "images")
    with pytest.raises(cli.UsageError, match="needs --carve-pick"):
        _kinds("chosen", "--carve-level", "chosen")
    with pytest.raises(cli.UsageError, match="not films"):
        _kinds("chosen", "--carve-level", "chosen", "--carve-pick", "films")


def test_kinds_to_keep_are_asked_with_the_last_answer_ticked(
    step: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    asked: list[Any] = []

    def checklist(title: str, prompt: str, choices: Any, **kw: Any) -> list[str]:
        asked.append((title, list(choices), kw))
        return ["documents"]

    monkeypatch.setattr(ui, "ask_checklist", checklist)
    # A replayed configuration is not asked again, with or without a person present.
    assert _kinds("chosen", base={"carve": "chosen", "carve_pick": ["audio"]}) == ["audio"]
    monkeypatch.setattr(ui, "interactive", lambda: True)
    assert _kinds("chosen", base={"carve": "chosen", "carve_pick": ["audio"]}) == ["audio"]
    assert asked == []
    assert _kinds("chosen", base={"carve_pick": ["audio"]}) == ["documents"]
    ((title, choices, kw),) = asked
    assert title == "Carving" and kw["flag"] == "--carve-pick"
    assert [(c[0], c[2]) for c in choices] == [
        ("images", False),
        ("video", False),
        ("audio", True),
        ("documents", False),
    ]


def test_kinds_are_kept_in_the_run_configuration() -> None:
    cfg = runner.RunConfig.from_dict(
        {"target": "/dev/x", "carve": "chosen", "carve_pick": ["images"]}
    )
    assert (cfg.carve, cfg.carve_pick) == ("chosen", ["images"])
    assert runner.RunConfig.from_dict(cfg.to_dict()).carve_pick == ["images"]
    assert runner.RunConfig.from_dict({"target": "/dev/x", "carve": "all"}).carve_pick == []


def test_nothing_to_carve(step: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    step["spaces"] = []
    with pytest.raises(runner.RunAborted, match="no volume"):
        _pick(_check(500 * GIB), "--carve-level", "all")
    monkeypatch.setattr(ui, "interactive", lambda: True)
    assert _pick(_check(500 * GIB)) == "no"
    assert step["asked"] == []


def test_unknown_level_in_a_replayed_config_is_refused(step: dict[str, Any]) -> None:
    with pytest.raises(cli.UsageError):
        _pick(_check(500 * GIB), base={"carve": "everything"})
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["--carve-level", "some"])


# ----- runs recorded before carving became its own choice -----


def test_run_config_keeps_an_old_runs_choice_on_resume() -> None:
    new = runner.RunConfig.from_dict({"target": "t", "preset": "full", "carve": "no"})
    assert new.carve == "no"
    assert runner.RunConfig(target="t").carve == "no"
    assert runner.RunConfig.from_dict({"target": "t", "preset": "standard"}).carve == "no"
    old_full = runner.RunConfig.from_dict({"target": "t", "preset": "full"})
    assert old_full.carve == "all"
    old_custom = runner.RunConfig.from_dict(
        {"target": "t", "preset": "custom", "modules": ["inventory", "carve"]}
    )
    assert (old_custom.carve, old_custom.modules) == ("all", ["inventory"])
    assert "carve" in runner.CONFIG_KEYS
    assert old_custom.to_dict()["carve"] == "all"


def test_the_unused_space_is_measured_only_when_asked(
    step: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Task 4I.14: answering "Do not carve" first measures nothing and asks nothing more."""
    monkeypatch.setattr(ui, "interactive", lambda: True)
    step["first_answer"] = "no"
    assert _pick(_check(500 * GIB)) == "no"
    assert step["measured"] == 0 and step["asked"] == [] and step.get("first")
    step["first_answer"] = "measure"
    _pick(_check(500 * GIB))
    assert step["measured"] == 1 and len(step["asked"]) == 1
    # A flag still measures without asking first (it must check the room).
    step["first"] = None
    _pick(_check(500 * GIB), "--carve-level", "index")
    assert step["measured"] == 2 and step["first"] is None
