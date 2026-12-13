"""airlock-check: one command that compares a PC's graphics devices, ai-probe's choice and what
the model server really used (task 4I.6). On 2026-11-29 the laptop's card was in the first two
and missing from the third, and nothing said so."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from airlock_ai import check, probe, selftest

NV, IG = "Test GPU 8GB", "Test iGPU"
SAVED = {
    "tier": "tier2",
    "device": {"name": NV, "type": "discrete"},
    "devices": [{"name": IG, "type": "integrated"}, {"name": NV, "type": "discrete"}],
}
PCI = [
    {"pci": "0000:00:02.0", "class": "0x030000", "driver": "igpu"},
    {"pci": "0000:01:00.0", "class": "0x030200", "driver": "dgpu"},
]


def _pci(root: Path) -> Path:
    for name, cls, driver in [
        ("0000:00:02.0", "0x030000", "igpu"),
        ("0000:01:00.0", "0x030200", "dgpu"),
        ("0000:01:00.1", "0x040300", "snd"),
        ("0000:02:00.0", "0x030000", ""),
    ]:
        d = root / name
        d.mkdir(parents=True)
        (d / "class").write_text(cls + "\n", encoding="ascii")
        if driver:
            (root / f"drv-{driver}").mkdir()
            os.symlink(root / f"drv-{driver}", d / "driver")
    return root


def test_display_controllers_lists_graphics_devices_and_drivers(tmp_path: Path) -> None:
    got = check.display_controllers(_pci(tmp_path / "pci"))
    assert [(c["pci"], c["driver"]) for c in got] == [
        ("0000:00:02.0", "drv-igpu"),
        ("0000:01:00.0", "drv-dgpu"),
        ("0000:02:00.0", ""),
    ]


@pytest.mark.parametrize(
    ("test", "expect"),
    [
        ({"ok": True, "server_devices": [IG, NV, "Test CPU"]}, []),
        # 2026-11-29: the server saw only the integrated GPU.
        (
            {"ok": False, "why": "it ran on Test iGPU", "server_devices": [IG, "Test CPU"]},
            [f"the chosen GPU ({NV}) is not visible to the model server", "AI self-test"],
        ),
    ],
    ids=["agree", "card-missing-in-sandbox"],
)
def test_problems_name_each_mismatch(test: dict, expect: list[str]) -> None:
    found = check.problems(PCI, SAVED, test)
    assert len(found) == len(expect)
    for want, got in zip(expect, found, strict=True):
        assert want in got


def test_a_device_without_a_driver_or_vulkan_is_a_problem() -> None:
    pci = [*PCI, {"pci": "0000:02:00.0", "class": "0x030000", "driver": ""}]
    found = check.problems(pci, SAVED, {"ok": True})
    assert any("has no driver" in f for f in found)
    one_vk = {**SAVED, "devices": [{"name": IG, "type": "integrated"}]}
    assert any("only 1 can run Vulkan" in f for f in check.problems(PCI, one_vk, {"ok": True}))


def test_main_writes_details_and_one_verdict(
    airlock_env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(check.cfgmod, "load_ai_config", lambda *_a: {})
    monkeypatch.setattr(check, "display_controllers", lambda: PCI)
    monkeypatch.setattr(probe, "choose_tier", lambda **_k: probe_choice())
    monkeypatch.setattr(probe, "load_choice", lambda: SAVED)
    monkeypatch.setattr(
        selftest,
        "run",
        lambda _c, _w: {"ok": False, "why": "it ran on Test iGPU", "server_devices": [IG]},
    )
    out = airlock_env / "out"
    assert check.main(["--out", str(out)]) == 1
    line = capsys.readouterr().out.splitlines()
    assert any(x.startswith("AIRLOCK check: 2 problem(s): the chosen GPU") for x in line)
    doc = json.loads((out / "airlock-check.json").read_text())
    assert doc["ok"] is False and doc["pci_display_controllers"] == PCI
    assert doc["selftest"]["server_devices"] == [IG]


class probe_choice:
    def to_dict(self) -> dict:
        return SAVED
