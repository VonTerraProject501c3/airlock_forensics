"""Prompts: whiptail when available on a TTY, plain input() otherwise.

Every prompt has a command-line flag equivalent; callers only prompt when the flag is absent
and ``--yes``/non-interactive mode is off.
"""

from __future__ import annotations

import contextlib
import shutil
import subprocess
import sys
from collections.abc import Iterator, Sequence


class Back(Exception):
    """The analyst asked to go back to the previous question (task 4I.12)."""


_BACK = {"allowed": False, "prompts": 0}


@contextlib.contextmanager
def back_allowed() -> Iterator[None]:
    """Inside this block, choice, text and checklist questions offer Back: whiptail's cancel
    button reads "Back", and in plain text "<" goes back. Either raises :class:`Back`."""
    before = _BACK["allowed"]
    _BACK["allowed"] = True
    try:
        yield
    finally:
        _BACK["allowed"] = before


def prompts_shown() -> int:
    """How many questions were put to the analyst so far (to tell answered from given)."""
    return _BACK["prompts"]


def _back_args() -> list[str]:
    return ["--cancel-button", "Back"] if _BACK["allowed"] else []


def _cancelled(returncode: int) -> None:
    """whiptail: 1 is the cancel (Back) button, 255 is Esc."""
    if returncode == 1 and _BACK["allowed"]:
        raise Back
    raise KeyboardInterrupt


def _typed(prompt: str) -> str:
    _BACK["prompts"] += 1
    hint = " (< goes back)" if _BACK["allowed"] else ""
    answer = input(f"{prompt}{hint}: ").strip()
    if answer == "<" and _BACK["allowed"]:
        raise Back
    return answer


class NonInteractiveError(RuntimeError):
    """A value is needed but there is no TTY and no flag supplied it."""


def interactive() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def _whiptail() -> str | None:
    return shutil.which("whiptail") if interactive() else None


def info(title: str, text: str) -> None:
    wt = _whiptail()
    if wt:
        subprocess.run([wt, "--title", title, "--msgbox", text, "20", "76"], check=False)
    else:
        print(f"== {title} ==\n{text}\n")


def ask_text(title: str, prompt: str, default: str = "", *, flag: str = "") -> str:
    if not interactive():
        if default:
            return default
        raise NonInteractiveError(f"{title}: no value given; pass {flag or 'the matching flag'}")
    wt = _whiptail()
    if wt:
        _BACK["prompts"] += 1
        cp = subprocess.run(
            [wt, "--title", title, *_back_args(), "--inputbox", prompt, "10", "76", default],
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if cp.returncode != 0:
            _cancelled(cp.returncode)
        return cp.stderr.strip()
    answer = _typed(f"{prompt} [{default}]")
    return answer or default


def ask_yes_no(title: str, prompt: str, *, default: bool = False, flag: str = "") -> bool:
    if not interactive():
        raise NonInteractiveError(f"{title}: no answer given; pass {flag or 'the matching flag'}")
    _BACK["prompts"] += 1  # a question was put, though Back is not offered on yes/no
    wt = _whiptail()
    if wt:
        args = [wt, "--title", title]
        if not default:
            args.append("--defaultno")
        cp = subprocess.run([*args, "--yesno", prompt, "12", "76"], check=False)
        return cp.returncode == 0
    suffix = "[Y/n]" if default else "[y/N]"
    answer = input(f"{prompt} {suffix}: ").strip().lower()
    if not answer:
        return default
    return answer in {"y", "yes"}


def ask_choice(
    title: str,
    prompt: str,
    choices: Sequence[tuple[str, str]],
    *,
    default: str = "",
    flag: str = "",
) -> str:
    """``choices`` is a list of (value, description). Returns the chosen value."""
    if not interactive():
        if default:
            return default
        raise NonInteractiveError(f"{title}: no choice given; pass {flag or 'the matching flag'}")
    wt = _whiptail()
    if wt:
        items: list[str] = []
        for value, desc in choices:
            items += [value, desc]
        args = [wt, "--title", title, *_back_args()]
        if default:
            args += ["--default-item", default]
        _BACK["prompts"] += 1
        cp = subprocess.run(
            [*args, "--menu", prompt, "20", "76", str(min(len(choices), 12)), *items],
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if cp.returncode != 0:
            _cancelled(cp.returncode)
        return cp.stderr.strip()
    print(prompt)
    for i, (value, desc) in enumerate(choices, 1):
        mark = "*" if value == default else " "
        print(f" {mark}{i}. {value}: {desc}")
    while True:
        answer = _typed("Number or name")
        if not answer and default:
            return default
        if answer.isdigit() and 1 <= int(answer) <= len(choices):
            return choices[int(answer) - 1][0]
        for value, _ in choices:
            if answer == value:
                return value
        print("Not one of the choices. Try again.")


def _width(wanted: int) -> int:
    """A dialog width that fits ``wanted`` columns when the terminal allows (76 at least)."""
    cols = shutil.get_terminal_size((80, 24)).columns
    return max(76, min(wanted, cols - 2))


def ask_checklist(
    title: str, prompt: str, choices: Sequence[tuple[str, str, bool]], *, flag: str = ""
) -> list[str]:
    """``choices`` is (value, description, on). Returns the selected values in choice order."""
    if not interactive():
        return [v for v, _, on in choices if on]
    wt = _whiptail()
    if wt:
        items: list[str] = []
        for value, desc, on in choices:
            items += [value, desc, "ON" if on else "OFF"]
        _BACK["prompts"] += 1
        cp = subprocess.run(
            [
                wt,
                "--title",
                title,
                *_back_args(),
                "--separate-output",
                "--checklist",
                prompt,
                "20",
                str(_width(max(len(v) + len(d) for v, d, _ in choices) + 16)),
                str(min(len(choices), 12)),
                *items,
            ],
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if cp.returncode != 0:
            _cancelled(cp.returncode)
        picked = set(cp.stderr.split())
        return [v for v, _, _ in choices if v in picked]
    print(prompt)
    for value, desc, on in choices:
        print(f"  [{'x' if on else ' '}] {value}: {desc}")
    answer = _typed("Comma-separated names (empty keeps the marked ones)")
    if not answer:
        return [v for v, _, on in choices if on]
    wanted = {a.strip() for a in answer.split(",") if a.strip()}
    return [v for v, _, _ in choices if v in wanted]


def confirm_typed(title: str, prompt: str, expected: str) -> bool:
    """The operator must type ``expected`` back exactly."""
    if not interactive():
        raise NonInteractiveError(
            f"{title}: typed confirmation needed; pass --yes with the exact value"
        )
    answer = ask_text(title, f"{prompt}\nType {expected} to confirm.")
    return answer == expected
