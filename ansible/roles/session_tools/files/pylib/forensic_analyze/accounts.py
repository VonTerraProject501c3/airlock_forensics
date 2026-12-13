"""Account names from the evidence's own records (task 4I.24).

On a Windows system volume (``fsdetect.volume_role``) the hives are copied out read-only and read
by ``parsers.regf``:

* ``SAM``: the computer's own SID (``Domains\\Account`` value ``V``) and every local account
  under ``Domains\\Account\\Users``: name and full-name field (value ``V``), RID, last login,
  password set, failed and successful login counts and the disabled flag (value ``F``), a linked
  online account (``InternetUserName``), and the time its ``Names\\<name>`` key was last
  written, which Windows sets when the account is created;
* ``SOFTWARE``: ``ProfileList``, which ties every SID that signed in, local or not, to its
  profile folder;
* ``SYSTEM``: the computer name of the current control set.

On a Linux system volume, ``/etc/passwd`` gives each account's name and numeric ID.

These are records of accounts. A username, a full-name field or an online account says what the
account was called on that computer; it never says which person used it (plan 1.x, rule 4).
RegRipper's ``samparse`` and ``profilelist`` plugins are the second parser; ``cross_check``
compares names and RIDs, and SIDs and profile folders.

Clues (task 4I.25): text on any volume that may help name an account or a computer (the computer
name in shortcut files and Jump Lists, ``Users/<name>`` folders, Recycle Bin folders named after
a SID, document author fields) becomes an ``account_clue`` row with its source. A clue is
recorded text: it is listed, never matched to an account name.
"""

from __future__ import annotations

import json
import re
import struct
from dataclasses import asdict, dataclass, field
from typing import Any

from airlock_common import jsonio
from forensic_analyze.parsers import regf

SAM_ACCOUNT = "SAM\\Domains\\Account"
PROFILE_LIST = "Microsoft\\Windows NT\\CurrentVersion\\ProfileList"
_MACHINE_SID = re.compile(rb"\x01\x04\x00\x00\x00\x00\x00\x05\x15\x00\x00\x00(.{12})", re.S)
ACB_DISABLED = 0x0001


@dataclass
class Account:
    sid: str
    name: str
    rid: int | None = None
    kind: str = "local"  # local (SAM), profile (ProfileList only), linux (/etc/passwd)
    full_name_field: str = ""
    linked_online_account: str = ""
    created: str | None = None
    last_login: str | None = None
    password_set: str | None = None
    login_count: int | None = None
    failed_logins: int | None = None
    disabled: bool | None = None
    profile_path: str = ""
    home: str = ""
    source: str = ""  # hive and key, or file and line
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v not in (None, "", {})}


def machine_sid(sam: regf.Hive) -> str | None:
    """``S-1-5-21-a-b-c`` from the end of ``Domains\\Account`` value ``V``."""
    key = sam.open(SAM_ACCOUNT)
    v = key.value("V") if key is not None else None
    if v is None:
        return None
    found = list(_MACHINE_SID.finditer(v.data))
    if not found:
        return None
    a, b, c = struct.unpack("<III", found[-1].group(1))
    return f"S-1-5-21-{a}-{b}-{c}"


def _v_string(v: bytes, entry: int) -> str:
    """A string from a SAM user ``V`` value: header entry at ``entry``, data after 0xCC."""
    if len(v) < entry + 8:
        return ""
    off, length = struct.unpack_from("<II", v, entry)
    start = 0xCC + off
    if length > 4096 or start + length > len(v):
        return ""
    return v[start : start + length].decode("utf-16-le", errors="replace")


def _ft(data: bytes, off: int) -> str | None:
    return regf.filetime(struct.unpack_from("<Q", data, off)[0]) if len(data) >= off + 8 else None


def sam_accounts(sam: regf.Hive, source: str = "SAM") -> list[Account]:
    """Every local account in a SAM hive, in RID order."""
    base = sam.open(SAM_ACCOUNT + "\\Users")
    if base is None:
        return []
    msid = machine_sid(sam)  # None: the account's SID cannot be given, only its RID
    created: dict[str, str | None] = {}
    names = base.subkey("Names")
    for n in names.subkeys() if names is not None else []:
        created[n.name.casefold()] = n.last_write
    out: list[Account] = []
    for k in base.subkeys():
        if not re.fullmatch(r"[0-9A-Fa-f]{8}", k.name):
            continue
        rid = int(k.name, 16)
        f = k.value("F")
        v = k.value("V")
        fd = f.data if f is not None else b""
        vd = v.data if v is not None else b""
        name = _v_string(vd, 0x0C)
        online = k.value("InternetUserName")
        acct = Account(
            sid=f"{msid}-{rid}" if msid else "",
            name=name,
            rid=rid,
            full_name_field=_v_string(vd, 0x18),
            linked_online_account=online.as_str() if online is not None else "",
            created=created.get(name.casefold()),
            last_login=_ft(fd, 0x08),
            password_set=_ft(fd, 0x18),
            failed_logins=struct.unpack_from("<H", fd, 0x40)[0] if len(fd) >= 0x42 else None,
            login_count=struct.unpack_from("<H", fd, 0x42)[0] if len(fd) >= 0x44 else None,
            disabled=bool(struct.unpack_from("<H", fd, 0x38)[0] & ACB_DISABLED)
            if len(fd) >= 0x3A
            else None,
            source=f"{source}#{SAM_ACCOUNT}\\Users\\{k.name}",
        )
        out.append(acct)
    return sorted(out, key=lambda a: a.rid or 0)


def profile_list(software: regf.Hive, source: str = "SOFTWARE") -> dict[str, tuple[str, str]]:
    """``{SID: (profile folder, source)}`` from ``ProfileList``."""
    key = software.open(PROFILE_LIST)
    out: dict[str, tuple[str, str]] = {}
    for k in key.subkeys() if key is not None else []:
        if not k.name.upper().startswith("S-1-"):
            continue
        p = k.value("ProfileImagePath")
        out[k.name.upper()] = (
            p.as_str() if p is not None else "",
            f"{source}#{PROFILE_LIST}\\{k.name}",
        )
    return out


def computer_name(system: regf.Hive) -> str | None:
    """The computer name of the control set Windows used last (``Select\\Current``)."""
    sel = system.open("Select")
    cur = sel.value("Current") if sel is not None else None
    n = cur.as_dword() if cur is not None else None
    sets = [f"ControlSet{n:03d}"] if n else []
    sets.append("ControlSet001")
    for cs in sets:
        key = system.open(f"{cs}\\Control\\ComputerName\\ComputerName")
        v = key.value("ComputerName") if key is not None else None
        if v is not None and v.as_str():
            return v.as_str()
    return None


def windows_accounts(
    sam: regf.Hive | None, software: regf.Hive | None
) -> tuple[list[Account], str | None]:
    """Local accounts with their profile folders, then accounts known only from ProfileList."""
    accounts = sam_accounts(sam) if sam is not None else []
    msid = machine_sid(sam) if sam is not None else None
    profiles = profile_list(software) if software is not None else {}
    seen: set[str] = set()
    for a in accounts:
        if a.sid.upper() in profiles:
            a.profile_path = profiles[a.sid.upper()][0]
        seen.add(a.sid.upper())
    for sid, (path, source) in sorted(profiles.items()):
        if sid in seen:
            continue
        folder = re.split(r"[\\/]", path.rstrip("\\/"))[-1] if path else ""
        accounts.append(Account(sid=sid, name="", kind="profile", profile_path=path, source=source,
                                extra={"profile_folder": folder}))  # fmt: skip
    return accounts, msid


def passwd_accounts(text: str, source: str = "etc/passwd") -> list[Account]:
    """Accounts from ``/etc/passwd``: name, numeric ID (as ``uid:<n>``), home and the line."""
    out: list[Account] = []
    for n, line in enumerate(text.splitlines(), 1):
        parts = line.split(":")
        if len(parts) < 7 or not parts[0] or not parts[2].isdigit():
            continue
        out.append(
            Account(
                sid=f"uid:{parts[2]}",
                name=parts[0],
                rid=int(parts[2]),
                kind="linux",
                full_name_field=parts[4].split(",")[0],
                home=parts[5],
                source=f"{source}#L{n}",
            )
        )
    return out


# -- clues (task 4I.25) ----------------------------------------------------------------------

CLUE_KINDS = {
    "lnk_machine_id": "computer name recorded in shortcut (LNK) files",
    "jumplist_machine_id": "computer name recorded in Jump Lists",
    "profile_folder": "folder under Users",
    "recycle_bin_folder": "Recycle Bin folder named after an account SID",
    "document_author": "author field of a document",
}
CLUE_NOTE = (
    "Recorded text, listed with its source: it is not matched to any account name and does not "
    "say who used the computer."
)


def clue_row(
    kind: str,
    value: str,
    what: str,
    *,
    source_record: str,
    parser: str,
    tool_version: str,
    inode_ref: str | None = None,
    path: str | None = None,
    owner_sid: str | None = None,
    count: int = 1,
    source_tool: str = "forensic-analyze",
) -> dict[str, Any]:
    """An ``account_clue`` row; ``what`` says where the text was found (a short sentence)."""
    if kind not in CLUE_KINDS:
        raise ValueError(f"unknown clue kind {kind!r}")
    return {
        "category": "users",
        "derivation": "observed",
        "artifact_type": "account_clue",
        "message": f"{CLUE_KINDS[kind][:1].upper()}{CLUE_KINDS[kind][1:]}: {value!r}. {what} "
        f"{CLUE_NOTE}",
        "source_tool": source_tool,
        "tool_version": tool_version,
        "parser": parser,
        "source_record": source_record,
        "inode_ref": inode_ref,
        "path": path,
        "owner_sid": owner_sid,
        "text": jsonio.dumps({"clue": kind, "count": count, "value": value}),
    }


def clue_of(row: dict[str, Any]) -> dict[str, Any] | None:
    """``{"clue", "count", "value"}`` from an ``account_clue`` row's text, or None."""
    if row.get("artifact_type") != "account_clue":
        return None
    try:
        doc = json.loads(str(row.get("text") or ""))
    except ValueError:
        return None
    if not isinstance(doc, dict) or doc.get("clue") not in CLUE_KINDS:
        return None
    return doc


# -- RegRipper, the second parser ------------------------------------------------------------

_RR_USER = re.compile(r"^Username\s*:\s*(.*?)\s*\[(\d+)\]\s*$", re.M)
_RR_PROFILE = re.compile(r"^Path\s*:\s*(.*?)\s*\n\s*SID\s*:\s*(S-1-[\d-]+)", re.M)


def regripper_users(samparse_text: str) -> dict[int, str]:
    """``{RID: name}`` from RegRipper's ``samparse`` plugin output."""
    return {int(rid): name for name, rid in _RR_USER.findall(samparse_text)}


def regripper_profiles(profilelist_text: str) -> dict[str, str]:
    """``{SID: profile folder}`` from RegRipper's ``profilelist`` plugin output."""
    return {sid.upper(): path for path, sid in _RR_PROFILE.findall(profilelist_text)}


def cross_check(
    accounts: list[Account], rr_users: dict[int, str] | None, rr_profiles: dict[str, str] | None
) -> dict[str, str]:
    """``{SID: agree|disagree|only_builtin}``; empty when RegRipper did not run."""
    if rr_users is None and rr_profiles is None:
        return {}
    out: dict[str, str] = {}
    for a in accounts:
        checks: list[bool] = []
        if a.kind == "local" and rr_users is not None and a.rid is not None:
            checks.append(rr_users.get(a.rid) == a.name)
        if a.profile_path and rr_profiles is not None:
            checks.append(
                rr_profiles.get(a.sid.upper(), "").casefold() == a.profile_path.casefold()
            )
        if checks:
            out[a.sid] = "agree" if all(checks) else "disagree"
        else:
            out[a.sid] = "only_builtin"
    return out
