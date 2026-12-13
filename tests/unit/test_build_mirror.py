"""scripts/build.sh --mirror (decision log 2026-11-20): every image-phase download a role makes
(get_url of a pinned file, pip of a hashed venv) reads the project's archive when
``airlock_mirror_url`` is set, and its own URL otherwise; the hashes are checked either way."""

from __future__ import annotations

import re
import urllib.parse
from pathlib import Path
from typing import Any

import jinja2
import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
ROLES = REPO / "ansible" / "roles"
MAIN = yaml.safe_load((REPO / "ansible" / "group_vars" / "all" / "main.yml").read_text())
PINS = yaml.safe_load((REPO / "ansible" / "group_vars" / "all" / "pins.yml").read_text())["pins"]
MIRROR = "http://10.0.2.2:41234"


def _env() -> jinja2.Environment:
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)  # noqa: S701 - renders Ansible text, not HTML
    env.filters["basename"] = lambda s: str(s).rsplit("/", 1)[-1]
    env.filters["urlsplit"] = lambda s, part: getattr(urllib.parse.urlsplit(str(s)), part)
    return env


def _tasks() -> list[tuple[Path, dict[str, Any]]]:
    out = []
    for path in sorted(ROLES.glob("*/tasks/*.yml")):
        for task in yaml.safe_load(path.read_text()) or []:
            for t in [task, *task.get("block", [])]:
                out.append((path, t))
    return out


def test_every_get_url_reads_the_mirror_when_set() -> None:
    found = [(p, t) for p, t in _tasks() if "ansible.builtin.get_url" in t]
    assert len(found) == 3, [p.name for p, _ in found]
    for path, task in found:
        url = task["ansible.builtin.get_url"]["url"]
        assert "airlock_mirror_url" in url and "if airlock_mirror_url else" in url, path
        assert task["ansible.builtin.get_url"]["checksum"].startswith("sha256:"), path


@pytest.mark.parametrize(
    ("pin_var", "pin"),
    [
        ("tools_ai_llama_pin", "llama_cpp_source"),
        ("tools_carve_bulk_extractor_pin", "bulk_extractor_source"),
        ("tools_sift_cast_pin", "cast_deb"),
    ],
)
def test_get_url_renders_the_archive_path(pin_var: str, pin: str) -> None:
    task = next(
        t for _, t in _tasks()
        if pin_var in str(t.get("ansible.builtin.get_url", {}).get("url", ""))
    )  # fmt: skip
    tmpl = _env().from_string(task["ansible.builtin.get_url"]["url"])
    name = PINS[pin]["url"].rsplit("/", 1)[-1]
    ctx = {"pins": PINS, pin_var: pin}
    assert tmpl.render(airlock_mirror_url=MIRROR, **ctx) == f"{MIRROR}/pins/{pin}/{name}"
    assert tmpl.render(airlock_mirror_url="", **ctx) == PINS[pin]["url"]


def test_every_venv_pip_call_takes_the_mirror_args() -> None:
    calls = [
        (p, t) for p, t in _tasks()
        if isinstance(t.get("ansible.builtin.command"), dict)
        and re.search(r"_pip \+", str(t["ansible.builtin.command"].get("argv", "")))
    ]  # fmt: skip
    assert len(calls) == 6  # build and runtime requirements of Dissect, Plaso and usncarve
    for path, task in calls:
        assert "+ airlock_pip_mirror_args +" in task["ansible.builtin.command"]["argv"], path


def test_pip_mirror_args_render() -> None:
    assert MAIN["airlock_mirror_url"] == ""
    tmpl = _env().from_string(MAIN["airlock_pip_mirror_args"])
    assert tmpl.render(airlock_mirror_url="") == "[]"
    rendered = tmpl.render(airlock_mirror_url=MIRROR)
    assert "'--no-index', '--find-links', 'http://10.0.2.2:41234/pypi/'" in rendered
    assert "'--trusted-host', '10.0.2.2'" in rendered


def test_packer_and_guest_carry_the_mirror_url() -> None:
    hcl = (REPO / "packer" / "variables.pkr.hcl").read_text()
    assert 'variable "mirror_url"' in hcl and r"^http://10\\.0\\.2\\.2:[0-9]+$" in hcl
    assert (
        "AIRLOCK_MIRROR_URL=${var.mirror_url}"
        in (REPO / "packer" / "ubuntu-24.04.pkr.hcl").read_text()
    )
    run = (REPO / "packer" / "scripts" / "run-ansible.sh").read_text()
    assert '"airlock_mirror_url": os.environ.get("AIRLOCK_MIRROR_URL", "")' in run
