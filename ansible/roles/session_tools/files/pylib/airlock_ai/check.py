"""airlock-check: one command to check a new PC's graphics and local AI (task 4I.6).

Run once on each PC, as root (the launcher "AIRLOCK check this PC" does it). It reads no
evidence and changes nothing but its own results folder. It puts side by side:

1. the graphics devices on the PCI bus (``/sys/bus/pci/devices``, class 0x03) and the driver
   each one has, if any;
2. the GPUs ai-probe sees and the one it chose (outside any sandbox);
3. what the model server sees inside its own sandbox, where the model actually ran, whether
   the model counted from 1 to 40 correctly, and how fast (``ai-selftest``).

On 2026-11-29 a test laptop's GPU was visible in (1) and (2) and missing from (3), and
nothing said so. Each mismatch is now a named problem. One verdict line goes to the terminal; the
details go to ``<OUTPUT>/checks/<UTC>/airlock-check.json`` (to copy back for the hardware
record, docs/hardware-matrix.md) and to the session log (event ``airlock_check``).

Exit status: 0 no problem found; 1 a problem found; 2 bad usage or no AI configuration.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import sys
from pathlib import Path
from typing import Any

from airlock_ai import config as cfgmod
from airlock_ai import probe, selftest
from airlock_common import jsonio, paths, sessionlog, timeutil

TOOL = "airlock-check"
PCI_DIR = Path("/sys/bus/pci/devices")


def _same(a: object, b: object) -> bool:
    return " ".join(str(a or "").split()).casefold() == " ".join(str(b or "").split()).casefold()


def display_controllers(pci_dir: Path = PCI_DIR) -> list[dict[str, str]]:
    """Every PCI display controller (class 0x03xxxx) with the kernel driver bound to it."""
    out: list[dict[str, str]] = []
    for dev in sorted(pci_dir.glob("*")):
        try:
            cls = (dev / "class").read_text(encoding="ascii").strip()
        except OSError:
            continue
        if not cls.startswith("0x03"):
            continue
        driver = ""
        with contextlib.suppress(OSError):
            driver = Path(os.readlink(dev / "driver")).name
        out.append({"pci": dev.name, "class": cls, "driver": driver})
    return out


def problems(pci: list[dict[str, str]], choice: dict[str, Any], test: dict[str, Any]) -> list[str]:
    """Plain-language problems found by comparing the three views; empty when all agree."""
    found: list[str] = []
    gpus = [d for d in choice.get("devices") or [] if d.get("type") != "cpu"]
    for c in pci:
        if not c["driver"]:
            found.append(f"graphics device {c['pci']} has no driver, so nothing can use it")
    with_driver = [c for c in pci if c["driver"]]
    if len(gpus) < len(with_driver):
        found.append(
            f"{len(with_driver)} graphics device(s) have a driver but only {len(gpus)} can run "
            "Vulkan, so a card may be unusable for the AI"
        )
    chosen = (choice.get("device") or {}).get("name") or ""
    inside = [d for d in test.get("server_devices") or [] if d and "cpu" not in str(d).lower()]
    if chosen and "server_devices" in test and not any(_same(chosen, d) for d in inside):
        found.append(
            f"the chosen GPU ({chosen}) is not visible to the model server, which sees "
            f"{', '.join(inside) or 'no GPU'}"
        )
    if not test.get("ok"):
        found.append(f"AI self-test: {test.get('why')}")
    return found


def line(ok: bool, found: list[str], test: dict[str, Any]) -> str:
    if ok:
        return f"AIRLOCK check: OK. AI self-test: {test.get('why')}."
    return f"AIRLOCK check: {len(found)} problem(s): " + "; ".join(found) + "."


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog=TOOL,
        description="Check this PC's graphics devices and the local AI: what the PC has, what "
        "AIRLOCK chose, where the model really ran and whether it answered correctly. Reads no "
        "evidence. Run as root.",
    )
    ap.add_argument("--out", type=Path, help="results folder (default OUTPUT/checks/<UTC>)")
    ap.add_argument("--json", action="store_true", help="print the full result as JSON")
    ap.add_argument(
        "--wait", type=float, default=900.0, help="seconds to wait for the model to load"
    )
    ap.add_argument(
        "--pause-at-end", action="store_true", help="wait for Enter before exiting (launcher)"
    )
    args = ap.parse_args(argv)
    try:
        cfg = cfgmod.load_ai_config()
    except cfgmod.ConfigError as exc:
        print(f"{TOOL}: {exc}. Fix the file or reinstall the image.", file=sys.stderr)
        return 2
    print("Checking this PC's graphics devices and the local AI (up to a few minutes) ...")
    pci = display_controllers()
    choice = probe.choose_tier(config=cfg).to_dict()
    saved = probe.load_choice() or choice
    if saved.get("tier") in (None, "none"):
        test: dict[str, Any] = {"ok": None, "why": "no AI model is staged"}
    else:
        print("Loading the model to test it ...", flush=True)
        test = selftest.run(saved, args.wait)
    # With no model staged the graphics devices are still compared.
    found = problems(pci, saved, test if test.get("ok") is not None else {"ok": True})
    ok = not found
    doc = {
        "schema": 1,
        "tool": TOOL,
        "utc": timeutil.iso(),
        "ok": ok,
        "problems": found,
        "pci_display_controllers": pci,
        "probe_now": choice,
        "probe_saved": saved,
        "selftest": test,
    }
    out_dir = args.out or paths.output_dir() / "checks" / timeutil.compact()
    written = ""
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        jsonio.dump_json(out_dir / "airlock-check.json", doc)
        written = str(out_dir / "airlock-check.json")
    except OSError as exc:
        print(f"{TOOL}: could not write the details to {out_dir}: {exc.strerror}", file=sys.stderr)
    with contextlib.suppress(OSError):
        sessionlog.log_event(TOOL, "airlock_check", ok=ok, problems=found, details=written)
    if args.json:
        print(jsonio.dumps(doc))
    else:
        print(line(ok, found, test))
        if written:
            print(f"Details: {written}")
    if args.pause_at_end and sys.stdin.isatty():
        with contextlib.suppress(EOFError):
            input("\nPress Enter to close this window. ")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
