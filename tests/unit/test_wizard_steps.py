"""The step checklist is the main choice (task 4I.10).

In the 2026-11-29 review the analyst wanted to choose each step and found the choice hidden under
Custom. Asked interactively, the wizard now offers a quick selection, then always shows every
step, ticked from it, each line saying what it finds, what it writes and how fast it is.
"""

from __future__ import annotations

import argparse
from typing import Any

import pytest

from airlock_common import ui
from forensic_analyze import cli, presets

AVAILABLE = [
    "inventory", "recycle_bin", "deletion_history", "users", "malware", "images", "video",
    "audio", "documents", "timeline", "carve",
]  # fmt: skip


def _args(**kw: Any) -> argparse.Namespace:
    return argparse.Namespace(**{"preset": None, "modules": None, "yes": False, **kw})


def _wizard(monkeypatch: pytest.MonkeyPatch, start: str, answers: list[list[str] | None]) -> Any:
    seen: dict[str, Any] = {"lists": []}
    monkeypatch.setattr(ui, "interactive", lambda: True)
    monkeypatch.setattr(ui, "info", lambda *_a, **_k: seen.setdefault("info", True))

    def choice(_title: str, _prompt: str, options: Any, **_kw: Any) -> str:
        seen["options"] = [o[0] for o in options]
        return start

    def checklist(_title: str, _prompt: str, choices: Any, **_kw: Any) -> list[str]:
        seen["lists"].append(choices)
        picked = answers.pop(0)
        return [v for v, _d, on in choices if on] if picked is None else picked

    monkeypatch.setattr(ui, "ask_choice", choice)
    monkeypatch.setattr(ui, "ask_checklist", checklist)
    return seen


def test_a_quick_selection_ticks_the_checklist(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _wizard(monkeypatch, "standard", [None])
    assert cli.pick_preset(_args(), {}, AVAILABLE) == ("standard", [])
    assert seen["options"] == list(presets.QUICK_SELECTIONS)
    (choices,) = seen["lists"]
    assert [v for v, _d, _on in choices] == AVAILABLE[:-1]  # every step but carving
    assert {v for v, _d, on in choices if on} == set(presets.STANDARD)
    for value, desc, _on in choices:
        assert value in presets.STEP_LINES and "(" in desc and len(value) + len(desc) <= 64


def test_unticking_a_step_makes_a_custom_run(monkeypatch: pytest.MonkeyPatch) -> None:
    picked = [m for m in presets.STANDARD if m != "malware"]
    _wizard(monkeypatch, "standard", [picked])
    assert cli.pick_preset(_args(), {}, AVAILABLE) == ("custom", picked)


def test_full_stays_full_and_nothing_ticked_asks_again(monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _wizard(monkeypatch, "full", [[], None])
    assert cli.pick_preset(_args(), {}, AVAILABLE) == ("full", [])
    assert len(seen["lists"]) == 2 and seen.get("info")
    seen = _wizard(monkeypatch, "none", [["inventory", "recycle_bin"]])
    assert cli.pick_preset(_args(), {}, AVAILABLE) == ("custom", ["inventory", "recycle_bin"])
    assert not any(on for _v, _d, on in seen["lists"][0])  # "none" ticks nothing


def test_flags_and_replays_ask_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ui, "interactive", lambda: True)
    monkeypatch.setattr(ui, "ask_choice", lambda *_a, **_k: pytest.fail("asked"))
    monkeypatch.setattr(ui, "ask_checklist", lambda *_a, **_k: pytest.fail("asked"))
    assert cli.pick_preset(_args(preset="quick"), {}, AVAILABLE) == ("quick", [])
    assert cli.pick_preset(_args(), {"preset": "standard"}, AVAILABLE) == ("standard", [])
    assert cli.pick_preset(_args(preset="custom", modules="inventory,users"), {}, AVAILABLE) == (
        "custom",
        ["inventory", "users"],
    )
    assert cli.pick_preset(_args(yes=True), {}, AVAILABLE) == ("quick", [])


# -- Back and the last screen (task 4I.12) ------------------------------------------------------


def test_back_in_plain_text_and_in_whiptail(monkeypatch: pytest.MonkeyPatch) -> None:
    import builtins  # noqa: PLC0415
    import subprocess  # noqa: PLC0415

    monkeypatch.setattr(ui, "interactive", lambda: True)
    monkeypatch.setattr(ui, "_whiptail", lambda: None)
    monkeypatch.setattr(builtins, "input", lambda _p="": "<")
    assert ui.ask_text("T", "Name", "x") == "<"  # outside the wizard "<" is just text
    with ui.back_allowed(), pytest.raises(ui.Back):
        ui.ask_text("T", "Name", "x")
    with ui.back_allowed(), pytest.raises(ui.Back):
        ui.ask_choice("T", "Pick", [("a", "A")])
    seen: list[list[str]] = []

    def run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        seen.append(argv)
        return subprocess.CompletedProcess(argv, 1, "", "")

    monkeypatch.setattr(ui, "_whiptail", lambda: "whiptail")
    monkeypatch.setattr(ui.subprocess, "run", run)
    with ui.back_allowed(), pytest.raises(ui.Back):
        ui.ask_checklist("T", "Tick", [("a", "A", True)])
    assert seen[-1][seen[-1].index("--cancel-button") + 1] == "Back"
    with pytest.raises(KeyboardInterrupt):  # outside the wizard, cancel still stops
        ui.ask_choice("T", "Pick", [("a", "A")])


class _Cand:
    name, path, kind, size_bytes, serial = "sdz", "/dev/sdz", "device", 10**12, "S-1"

    def label(self) -> str:
        return "1.0 TB  Test disk"

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "serial": self.serial, "size_bytes": self.size_bytes}


def test_steps_the_case_has_done_start_unticked_and_say_where(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Task 4K.2: a later run on the case offers only what is not done yet."""
    seen = _wizard(monkeypatch, "standard", [None])
    done = {"inventory": "done in R-20261201T120000Z-500001 (2026-12-02, 4,800,000 rows)"}
    preset, mods = cli.pick_preset(_args(), {}, AVAILABLE, 0, done)
    assert (preset, mods) == ("custom", [m for m in AVAILABLE if m in presets.STANDARD
                                         and m != "inventory"])  # fmt: skip
    (choices,) = seen["lists"]
    inv = next(c for c in choices if c[0] == "inventory")
    assert inv[2] is False and inv[1].endswith(f"[{done['inventory']}]")
    assert seen.get("info")  # says what the case already has


def test_the_drive_check_is_asked_only_when_the_case_has_an_anchor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Task 4K.3: anchor (seconds) or a full hash, with last time's duration."""
    asked: list[Any] = []
    monkeypatch.setattr(ui, "interactive", lambda: True)
    monkeypatch.setattr(ui, "ask_choice", lambda *a, **_k: asked.append(a) or "full")
    drive = {"anchor": {"run_id": "R-20261201T120000Z-500001", "duration_s": 32760.0}}
    args = _args(drive_check=None)
    assert cli.pick_drive_check(args, {}, _Cand(), "direct", drive) == "full"
    ((_title, text, options),) = asked
    assert "R-20261201T120000Z-500001" in text and [o[0] for o in options] == ["anchor", "full"]
    assert options[1][1] == "Hash it in full again (about 9.1 h)"
    assert cli.pick_drive_check(args, {}, _Cand(), "direct", None) == "full"  # no anchor
    assert cli.pick_drive_check(args, {}, _Cand(), "image", drive) == "full"  # copy first
    assert len(asked) == 1
    monkeypatch.setattr(ui, "interactive", lambda: False)
    assert cli.pick_drive_check(args, {}, _Cand(), "direct", drive) == "anchor"  # the default
    assert cli.pick_drive_check(_args(drive_check="full"), {}, _Cand(), "direct", drive) == "full"


def _scripted(monkeypatch: pytest.MonkeyPatch, script: dict[str, list[Any]]) -> list[str]:
    """Each pick_* function pops its next answer; an answer of ``ui.Back`` raises it, and every
    call counts as a question unless the step's list is empty (answered by a flag)."""
    calls: list[str] = []

    def make(name: str, result: Any) -> Any:
        def fn(*_a: Any, **_k: Any) -> Any:
            calls.append(name)
            if script[name]:
                ui._BACK["prompts"] += 1
                answer = script[name].pop(0)
                if answer is ui.Back:
                    raise ui.Back
                return answer
            return result

        return fn

    monkeypatch.setattr(cli, "case_fields", make("case", {"case_id": "C-1", "exhibit_id": "E"}))
    monkeypatch.setattr(cli, "pick_target", make("target", _Cand()))
    monkeypatch.setattr(cli, "pick_mode", make("mode", ("direct", "ewf")))
    monkeypatch.setattr(cli, "pick_output", make("output", "/out"))
    monkeypatch.setattr(cli, "pick_preset", make("steps", ("quick", [])))
    monkeypatch.setattr(cli, "pick_memory", make("copies", (False, "temp")))
    monkeypatch.setattr(cli, "pick_video_screening", make("videos", "quick"))
    monkeypatch.setattr(cli, "pick_carve", make("carve", "no"))
    monkeypatch.setattr(cli, "pick_carve_kinds", lambda *_a, **_k: [])
    monkeypatch.setattr(cli.output, "prepare", lambda *_a, **_k: object())
    monkeypatch.setattr(cli, "show_estimate", lambda *_a, **_k: None)
    monkeypatch.setattr(ui, "interactive", lambda: True)
    return calls


def _w(**kw: Any) -> Any:
    args = argparse.Namespace(**{"yes": False, "dry_run": False, "hash_before": None,
                                 "sandbox": "", **kw})  # fmt: skip
    return cli._Wizard(args, {}, {})


def test_back_returns_to_the_last_question_asked(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _scripted(
        monkeypatch,
        {
            "case": [{"case_id": "C-1"}],
            "target": [],  # given by a flag: never returned to
            "mode": [("direct", "ewf"), ("image", "ewf")],
            "output": [ui.Back, "/out"],
            "steps": [("quick", [])],
            "copies": [],
            "videos": [],
            "carve": ["no"],
        },
    )
    monkeypatch.setattr(ui, "ask_choice", lambda *_a, **_k: "start")
    w = _w()
    w.run()
    assert calls[:5] == ["case", "target", "mode", "output", "mode"]  # Back from output
    assert w.state["mode"] == "image" and w.state["out"] == "/out"
    assert "target" not in w.asked and {"case", "mode", "output"} <= w.asked


def test_the_last_screen_changes_one_answer_and_what_follows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _scripted(
        monkeypatch,
        {
            "case": [{"case_id": "C-1"}],
            "target": [_Cand()],
            "mode": [("direct", "ewf")],
            "output": ["/out"],
            "steps": [("quick", []), ("standard", [])],
            "copies": [(False, "temp"), (True, "temp")],
            "videos": ["quick", "full"],
            "carve": ["no", "index"],
        },
    )
    picks = iter(["steps", "start"])
    shown: list[list[str]] = []

    def review(_t: str, _p: str, choices: Any, **_k: Any) -> str:
        shown.append([c[0] for c in choices])
        return next(picks)

    monkeypatch.setattr(ui, "ask_choice", review)
    w = _w()
    w.run()
    assert shown[0] == [
        "start", "case", "target", "mode", "output", "steps", "copies", "videos", "carve", "stop",
    ]  # fmt: skip
    assert w.state["preset"] == "standard" and w.state["carve"] == "index"
    assert w.state["memory"] is True and w.state["videos"] == "full"
    # What follows the steps is asked again.
    assert calls[-4:] == ["steps", "copies", "videos", "carve"]


def test_stop_on_the_last_screen_writes_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    _scripted(monkeypatch, {"case": [{}], "target": [], "mode": [], "output": [],
                            "steps": [], "copies": [], "videos": [], "carve": []})  # fmt: skip
    monkeypatch.setattr(ui, "ask_choice", lambda *_a, **_k: "stop")
    with pytest.raises(cli.runner.RunAborted, match="nothing was written"):
        _w().run()
    # Nothing asked at all (flags and a replay): no last screen either.
    _scripted(monkeypatch, {k: [] for k in cli.WIZARD_STEPS})
    monkeypatch.setattr(ui, "ask_choice", lambda *_a, **_k: pytest.fail("asked"))
    _w().run()
