"""Module ``users`` (task 4C.13): what ties files to an account. Never names a person.

For each NTFS volume:

* Owner SIDs: each file's ``$STANDARD_INFORMATION`` security ID looked up in
  ``$Secure:$SDS`` (built-in parsers). One summary row per owner account SID, the per-file
  list in ``modules/users/owners-v<N>.jsonl``. Cross-checked against Dissect's owner field
  (per file) and MFTECmd ``--sds`` (per security ID) when they are available.
* Shortcut (``.lnk``) files: copied out and parsed (``parsers/lnk.py``): target path, target
  times, size, volume serial and type. LECmd is the second parser when installed.
* Jump Lists: parsed with JLECmd when installed; otherwise a row says how many were found and
  that they were not parsed.

Rows say "account SID"; a profile folder name is never reported as a person.

Device history and activity (task 4I.26, ``forensic_analyze.activity``): on a Windows system
volume, USB storage devices and drive letters from ``SYSTEM``, and from each account's
``NTUSER.DAT`` and ``UsrClass.dat`` (found through ProfileList) the volumes its Explorer saw
(``MountPoints2``, tied to a USB device through ``MountedDevices``), recent files, typed paths,
UserAssist and ShellBags; every row names its account and key. RegRipper is the second parser.
Each NTFS volume's serial number is recorded (``volume_identity``), so the case tables can match
shortcut files that point to it.

Clues (task 4I.25): ``Users/<name>`` folders and Recycle Bin folders named after a SID (from the
owner table), and the computer name that shortcut files and Jump Lists record, become
``account_clue`` rows: recorded text with its source, never matched to an account name.
"""

from __future__ import annotations

import re
import shutil
import struct
from collections import Counter
from pathlib import Path
from typing import Any

from airlock_common import jsonio
from forensic_analyze import accounts as accts
from forensic_analyze import activity, extract, xval
from forensic_analyze.api import Module, ModuleContext, ModuleResult, Volume, sorted_rows
from forensic_analyze.inventory_index import iter_files
from forensic_analyze.parsers import dissect_json, ezcsv, lnk, regf
from forensic_analyze.parsers.mft import FIRST_USER_ENTRY, MftIndex

VERSION = "users 4"
WELL_KNOWN = {
    "S-1-1-0": "well-known group Everyone",
    "S-1-5-18": "built-in Local System account",
    "S-1-5-19": "built-in Local Service account",
    "S-1-5-20": "built-in Network Service account",
    "S-1-5-32-544": "built-in Administrators group",
    "S-1-5-32-545": "built-in Users group",
    "S-1-3-0": "well-known Creator Owner",
}
_INODE_REF = re.compile(r"^v\d+:(\d+)(?:-(\d+))?$")
_PROFILE_DIR = re.compile(r"^/?Users/([^/]+)$", re.IGNORECASE)
_RECYCLE_DIR = re.compile(r"^/?\$Recycle\.Bin/(S-1-[0-9]+(?:-[0-9]+)+)$", re.IGNORECASE)
SHARED_PROFILES = frozenset({"public", "default", "default user", "all users"})
JUMPLIST_EXT = (".automaticdestinations-ms", ".customdestinations-ms")


def describe_sid(sid: str) -> str:
    if sid in WELL_KNOWN:
        return WELL_KNOWN[sid]
    if re.fullmatch(r"S-1-5-80(-\d+){5}", sid):
        return "a Windows service account"
    if re.fullmatch(r"S-1-5-21(-\d+){3}-500", sid):
        return "the built-in Administrator account of a Windows system (RID 500)"
    if re.fullmatch(r"S-1-5-21(-\d+){3}-\d+", sid):
        return "a local or domain account"
    return "an account or group"


def _row(**kw: Any) -> dict[str, Any]:
    return {"category": "users", "derivation": "observed", **kw}


# ----------------------------------------------------------------------------------------------
# Owners
# ----------------------------------------------------------------------------------------------


def owner_table(ctx: ModuleContext, vol: Volume, index: MftIndex) -> list[dict[str, Any]]:
    owner = extract.owner_resolver(ctx, vol)
    out = []
    for entry in sorted(index.records):
        rec = index.records[entry]
        sid = owner(rec)
        if not sid:
            continue
        out.append(
            {
                "entry": entry,
                "seq": rec.seq,
                "in_use": rec.in_use,
                "path": index.path_of(entry),
                "security_id": rec.security_id,
                "owner_sid": sid,
            }
        )
    return out


def dissect_owners(ctx: ModuleContext, vol: Volume) -> tuple[dict[int, str], str] | None:
    """Per-entry owner from Dissect's MFT records (the inventory's output when it exists)."""
    shared = ctx.run_dir / "modules" / "inventory" / "dissect-mft.jsonl"
    if shared.with_name(shared.name + ".done").exists():
        path = shared
    else:
        path = ctx.workdir / "dissect-mft.jsonl"
        if extract.dissect_query(ctx, ["-f", "mft", "--compact"], path) is None:
            return None
    if not path.exists():
        return {}, ""
    groups: dict[str, dict[int, str]] = {}
    for _n, rtype, rec in dissect_json.iter_records(path):
        if "/std" not in rtype or not rec.get("owner"):
            continue
        group, _p = dissect_json.split_path(rec.get("path"))
        seg = rec.get("segment")
        if isinstance(seg, int):
            groups.setdefault(group, {})[seg] = str(rec["owner"])
    ntfs = ctx.target.volumes_of("ntfs")
    if len(groups) == 1 and len(ntfs) == 1:
        return next(iter(groups.values())), extract.relative(ctx, path)
    # Several filesystems: Dissect numbers them fs0, fs1, ... in partition order.
    order = sorted(g for g in groups if g.startswith("fs"))
    pos = [v.index for v in ntfs].index(vol.index)
    if pos < len(order):
        return groups[order[pos]], extract.relative(ctx, path)
    return {}, extract.relative(ctx, path)


def dissect_owner_table(
    ctx: ModuleContext, vol: Volume
) -> tuple[tuple[dict[int, str], str] | None, str]:
    """``dissect_owners`` unless the inventory left Dissect's MFT pass out of this run (bounded
    mode: running the same whole-target query here would cost the time it saved). Returns the
    owners (or None) and, when None, why."""
    limited = extract.dissect_mft_limit(ctx.run_dir)
    if limited:
        return None, f"left out (coverage limit set by the inventory): {limited.get('reason', '')}"
    dis = dissect_owners(ctx, vol)
    return dis, "" if dis is not None else "target-query is not installed"


def mftecmd_sds(ctx: ModuleContext, vol: Volume) -> tuple[dict[int, str], str] | None:
    if not shutil.which("MFTECmd"):
        return None
    sds_path = extract.extract_system_file(ctx, vol, "$Secure:$SDS")
    out_dir = ctx.workdir / f"mftecmd-sds-v{vol.index}"
    extract.tool_dir(ctx, out_dir)
    cp = ctx.tool(["MFTECmd", "-f", str(sds_path), "--csv", str(out_dir), "--csvf", "sds.csv"])
    if cp.returncode != 0:
        raise extract.ExtractError(f"MFTECmd --sds exited {cp.returncode}")
    table: dict[int, str] = {}
    ref = ""
    for csv_path in ezcsv.csv_files(out_dir):
        ref = extract.relative(ctx, csv_path)
        for _n, row in ezcsv.read_rows(csv_path):
            sec = ezcsv.get_int(row, "Id", "SecurityId")
            sid = ezcsv.get(row, "OwnerSid", "Owner")
            if sec is not None and sid.startswith("S-1-"):
                table[sec] = sid
    return table, ref


def owner_rows(  # noqa: PLR0915 - one pass: owners, summary, three cross-checks
    ctx: ModuleContext,
    vol: Volume,
    counts: Counter[str],
    names: dict[str, tuple[str, str]] | None = None,
) -> list[dict[str, Any]]:
    """Owner SIDs of every file; ``names`` (``{SID: (name, source)}``, task 4I.24) adds the
    account name where the evidence records it."""
    names = names or {}
    try:
        index = extract.load_mft_index(ctx, vol)
    except extract.ExtractError as exc:
        return [
            _row(
                artifact_type="owner_sid_unavailable",
                message=f"Volume {vol.index}: file owners could not be read ($MFT not available).",
                source_tool="forensic-analyze",
                tool_version=VERSION,
                parser="airlock.sds",
                text=str(exc),
            )
        ]
    try:
        security = extract.load_security(ctx, vol)
    except extract.ExtractError:
        security = {}
    table = owner_table(ctx, vol, index)
    out_path = ctx.workdir / f"owners-v{vol.index}.jsonl"
    with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
        for n, line in enumerate(table, start=1):
            line["line"] = n
            fh.write(jsonio.dumps_line(line) + "\n")
    rel = extract.relative(ctx, out_path)
    rows: list[dict[str, Any]] = []
    per_sid: Counter[str] = Counter(t["owner_sid"] for t in table)
    user_files: Counter[str] = Counter(
        t["owner_sid"] for t in table if t["entry"] >= FIRST_USER_ENTRY
    )
    first_line: dict[str, int] = {}
    for t in table:
        first_line.setdefault(t["owner_sid"], t["line"])
    for sid in sorted(per_sid):
        if not sid.startswith("S-1-"):
            continue
        name, where = names.get(sid, ("", ""))
        named = f", account name {name!r} in {where}" if name else ""
        rows.append(
            _row(
                artifact_type="owner_sid_summary",
                message=(
                    f"Account SID {sid} ({describe_sid(sid)}{named}) owns {per_sid[sid]} files "
                    f"and folders on volume {vol.index} ({user_files[sid]} outside the NTFS "
                    "system files). Ownership shows which account a file belongs to, not which "
                    "person used it."
                ),
                source_tool="forensic-analyze",
                tool_version=VERSION,
                parser="airlock.sds",
                owner_sid=sid,
                label=name or None,
                inode_ref=f"v{vol.index}:owners",
                source_record=f"{rel}#L{first_line[sid]}",
            )
        )
    counts["owner_sids"] += len(per_sid)
    counts["owned_entries"] += len(table)
    rows.extend(folder_clue_rows(vol, table, index, rel, counts))
    if not security:
        rows.append(
            _row(
                artifact_type="owner_sid_unavailable",
                message=f"Volume {vol.index}: $Secure:$SDS could not be read; owners unknown.",
                source_tool="forensic-analyze",
                tool_version=VERSION,
                parser="airlock.sds",
            )
        )
    # Cross-checks.
    missing: dict[str, str] = {}
    ours_by_entry = {t["entry"]: t["owner_sid"] for t in table}
    dis, dis_missing = dissect_owner_table(ctx, vol)
    obs = [
        xval.Observation("airlock", (vol.index, e), {"owner": s}, f"{rel}#entry={e}")
        for e, s in ours_by_entry.items()
    ]
    if dis is None:
        missing["dissect"] = dis_missing
    else:
        dmap, dref = dis
        obs += [
            xval.Observation("dissect", (vol.index, e), {"owner": s}, f"{dref}#segment={e}")
            for e, s in dmap.items()
            if e in index.records
        ]
        if not dmap:
            missing["dissect"] = "Dissect reported no owners for this volume"
    res_files = xval.join(obs, fields=("owner",))
    rows.append(
        {
            **xval.summary_row(
                "file owner SIDs",
                res_files,
                volume_index=vol.index,
                parsers_run=sorted({o.parser for o in obs}),
                parsers_missing=missing,
            ),
            "inode_ref": f"v{vol.index}:owners",
        }
    )
    rows.extend(
        xval.disagreement_rows(
            "file owner",
            res_files,
            describe=lambda r: {
                "inode_ref": f"v{vol.index}:{r.key[1]}",
                "path": index.path_of(r.key[1]),
            },
        )
    )
    try:
        sds_x = mftecmd_sds(ctx, vol)
    except extract.ExtractError as exc:
        sds_x = None
        missing["mftecmd"] = str(exc)
    if sds_x is not None:
        etable, eref = sds_x
        sobs = [
            xval.Observation("airlock", (vol.index, k), {"owner": v.owner_sid}, f"{rel}#sec={k}")
            for k, v in security.items()
            if v.owner_sid
        ] + [
            xval.Observation("mftecmd", (vol.index, k), {"owner": v}, f"{eref}#id={k}")
            for k, v in etable.items()
        ]
        res_sds = xval.join(sobs, fields=("owner",))
        rows.append(
            {
                **xval.summary_row(
                    "$SDS security descriptors",
                    res_sds,
                    volume_index=vol.index,
                    parsers_run=["airlock", "mftecmd"],
                    parsers_missing={},
                ),
                "inode_ref": f"v{vol.index}:sds",
            }
        )
        rows.extend(
            xval.disagreement_rows(
                "$SDS descriptor",
                res_sds,
                describe=lambda r: {"inode_ref": f"v{vol.index}:sds{r.key[1]}"},
            )
        )
    return rows


def folder_clue_rows(
    vol: Volume, table: list[dict[str, Any]], index: MftIndex, rel: str, counts: Counter[str]
) -> list[dict[str, Any]]:
    """``account_clue`` rows for ``Users/<name>`` and ``$Recycle.Bin/<SID>`` folders (4I.25)."""
    rows: list[dict[str, Any]] = []
    for t in table:
        rec = index.records.get(t["entry"])
        if rec is None or not rec.is_dir:
            continue
        path, owner = str(t["path"]), str(t["owner_sid"])
        gone = "" if t["in_use"] else " The folder is deleted."
        m = _PROFILE_DIR.match(path)
        if m and m.group(1).casefold() not in SHARED_PROFILES:
            kind, value = "profile_folder", m.group(1)
            what = f"The folder {path} on volume {vol.index} is owned by account SID {owner}."
        elif mr := _RECYCLE_DIR.match(path):
            kind, value = "recycle_bin_folder", mr.group(1).upper()
            what = (
                "Windows makes one such folder for each account that deletes to the Recycle "
                f"Bin; this one, on volume {vol.index}, is owned by account SID {owner}."
            )
        else:
            continue
        counts["account_clues"] += 1
        rows.append(
            accts.clue_row(
                kind,
                value,
                what + gone,
                source_record=f"{rel}#L{t['line']}",
                parser="airlock.sds",
                tool_version=VERSION,
                inode_ref=f"v{vol.index}:{t['entry']}-{t['seq']}",
                path=path,
                owner_sid=owner if _SID.match(owner) else None,
            )
        )
    return rows


def machine_clue_rows(
    vol: Volume, kind: str, seen: dict[str, list[tuple[str, str]]], parser: str, version: str
) -> list[dict[str, Any]]:
    """One ``account_clue`` row per computer name recorded by shortcuts or Jump Lists (4I.25)."""
    what = {
        "lnk_machine_id": "shortcut files on volume {v} record it as the computer their target "
        "was on (link tracking)",
        "jumplist_machine_id": "Jump List entries on volume {v} record it as the computer of "
        "their target",
    }[kind]
    return [
        accts.clue_row(
            kind,
            machine,
            f"{len(refs)} {what.format(v=vol.index)}; the first is in {refs[0][1]}.",
            source_record=refs[0][0],
            parser=parser,
            tool_version=version,
            inode_ref=f"v{vol.index}:{'lnk' if kind == 'lnk_machine_id' else 'jumplists'}",
            count=len(refs),
            source_tool="forensic-analyze" if parser.startswith("airlock") else "JLECmd",
        )
        for machine, refs in sorted(seen.items())
    ]


# ----------------------------------------------------------------------------------------------
# Account names from the evidence's own records (task 4I.24)
# ----------------------------------------------------------------------------------------------

HIVES = ("SAM", "SOFTWARE", "SYSTEM")
HIVE_DIR = "Windows/System32/config"
_INODE_LINE = re.compile(r"^\s*(\d+(?:-\d+)*)\s*$")
_SID = re.compile(r"^S-1-[0-9]+(-[0-9]+)*$")


def _inode_of(ctx: ModuleContext, vol: Volume, path: str) -> str | None:
    """The metadata address of ``path`` on ``vol`` (``ifind -n``, read-only), or None."""
    argv = [
        "ifind",
        *extract.image_args(ctx),
        "-o",
        str(extract.sector_offset(vol)),
        "-n",
        path,
        str(ctx.target.path),
    ]
    cp = ctx.tool(argv)
    first = (cp.stdout or "").strip().splitlines()[:1]
    m = _INODE_LINE.match(first[0]) if cp.returncode == 0 and first else None
    return m.group(1) if m else None


def _copy_out(ctx: ModuleContext, vol: Volume, path: str, name: str) -> Path | None:
    inode = _inode_of(ctx, vol, path)
    if inode is None:
        return None
    return extract.export_file(ctx, vol, inode, ctx.workdir / f"records-v{vol.index}", name=name)


def _regripper(ctx: ModuleContext, hive: Path, plugin: str) -> str | None:
    if shutil.which("regripper") is None:
        return None
    cp = ctx.tool(["regripper", "-r", str(hive), "-p", plugin])
    return cp.stdout if cp.returncode == 0 else None


def _account_row(ctx: ModuleContext, vol: Volume, a: accts.Account, where: str, xv: str) -> dict:
    facts = [
        f"created {a.created}" if a.created else "",
        f"last login {a.last_login}" if a.last_login else "",
        f"{a.login_count} logins" if a.login_count is not None else "",
        "disabled" if a.disabled else "",
        f"profile folder {a.profile_path}" if a.profile_path else "",
        f"home {a.home}" if a.home else "",
    ]
    if a.kind == "linux":
        head = f"Account {a.name!r} (user ID {a.rid}) is a Linux account of this system"
    elif not a.sid:
        head = (
            f"Account {a.name!r} (RID {a.rid}; the computer's SID was not readable) is a "
            f"{a.kind} account of this computer{where}"
        )
    elif a.kind == "profile":
        head = (
            f"Account SID {a.sid} ({describe_sid(a.sid)}) has a profile folder on this "
            f"computer{where}; it is not a local account here (a domain or online account)"
        )
    else:
        head = f"Account {a.name!r} (SID {a.sid}) is a {a.kind} account of this computer{where}"
    details = {
        k: v
        for k, v in {
            "full_name_field": a.full_name_field,
            "linked_online_account": a.linked_online_account,
            "rid": a.rid,
            "password_set": a.password_set,
            "failed_logins": a.failed_logins,
            **a.extra,
        }.items()
        if v not in (None, "")
    }
    return _row(
        artifact_type="account",
        message=f"{head}: {', '.join(f for f in facts if f) or 'no other details recorded'}. "
        "A record of an account, not of the person who used it.",
        source_tool="forensic-analyze",
        tool_version=VERSION,
        parser="airlock.regf" if a.kind != "linux" else "airlock.passwd",
        owner_sid=a.sid if _SID.match(a.sid) else None,
        label=a.name or None,
        datetime=a.created,
        timestamp_desc="Account created (SAM Names key last written)" if a.created else None,
        tz_basis="utc" if a.created else None,
        inode_ref=f"v{vol.index}:accounts",
        source_record=a.source,
        text=jsonio.dumps(details) if details else None,
        xval_status=xv or None,
    )


def _windows_account_rows(
    ctx: ModuleContext, vol: Volume, counts: Counter[str]
) -> tuple[list[dict[str, Any]], dict[str, tuple[str, str]]]:
    """Accounts from the SAM, SOFTWARE and SYSTEM hives of a Windows system volume."""
    rows: list[dict[str, Any]] = []
    names: dict[str, tuple[str, str]] = {}
    hives: dict[str, regf.Hive] = {}
    copies: dict[str, Path] = {}
    for h in HIVES:
        try:
            p = _copy_out(ctx, vol, f"{HIVE_DIR}/{h}", h)
            if p is not None:
                copies[h] = p
                hives[h] = regf.Hive(p.read_bytes())
        except (extract.ExtractError, regf.RegfError, OSError) as exc:
            rows.append(
                _row(
                    artifact_type="account_records_unreadable",
                    message=f"Volume {vol.index}: the {h} hive could not be read, so the "
                    "accounts it records are not listed.",
                    source_tool="forensic-analyze",
                    tool_version=VERSION,
                    parser="airlock.regf",
                    text=str(exc)[:400],
                )
            )
    try:
        found, msid = accts.windows_accounts(hives.get("SAM"), hives.get("SOFTWARE"))
    except regf.RegfError as exc:
        found, msid = [], None
        rows.append(
            _row(
                artifact_type="account_records_unreadable",
                message=f"Volume {vol.index}: the account records are damaged.",
                source_tool="forensic-analyze",
                tool_version=VERSION,
                parser="airlock.regf",
                text=str(exc)[:400],
            )
        )
    computer = None
    if "SYSTEM" in hives:
        try:
            computer = accts.computer_name(hives["SYSTEM"])
        except regf.RegfError:
            computer = None
    rr_users = _regripper(ctx, copies["SAM"], "samparse") if "SAM" in copies else None
    rr_prof = _regripper(ctx, copies["SOFTWARE"], "profilelist") if "SOFTWARE" in copies else None
    xv = accts.cross_check(
        found,
        accts.regripper_users(rr_users) if rr_users is not None else None,
        accts.regripper_profiles(rr_prof) if rr_prof is not None else None,
    )
    where = f" ({computer})" if computer else ""
    if computer or msid:
        rows.append(
            _row(
                artifact_type="computer_identity",
                message=f"Volume {vol.index} is the Windows system of computer "
                f"{computer or '(name not recorded)'}; its own account SIDs start with "
                f"{msid or '(not recorded)'}.",
                source_tool="forensic-analyze",
                tool_version=VERSION,
                parser="airlock.regf",
                label=computer or None,
                owner_sid=msid or None,
                inode_ref=f"v{vol.index}:accounts",
                source_record=f"{extract.relative(ctx, copies['SYSTEM'])}#ComputerName"
                if "SYSTEM" in copies
                else None,
            )
        )
    for a in found:
        if a.source.startswith(("SAM#", "SOFTWARE#")) and a.source.split("#")[0] in copies:
            hive = a.source.split("#")[0]
            a.source = f"{extract.relative(ctx, copies[hive])}#{a.source.split('#', 1)[1]}"
        rows.append(_account_row(ctx, vol, a, where, xv.get(a.sid, "")))
        if a.name and a.sid:
            names[a.sid] = (a.name, f"the SAM of {computer or 'this computer'}")
    counts["accounts"] += len(found)
    if rr_users is None and "SAM" in copies:
        counts["accounts_regripper_missing"] += 1
    rows.extend(activity_rows(ctx, vol, counts, hives, copies, found, computer))
    return rows, names


def account_rows(
    ctx: ModuleContext, vol: Volume, counts: Counter[str]
) -> tuple[list[dict[str, Any]], dict[str, tuple[str, str]]]:
    """Rows for the accounts recorded on a system volume, and ``{SID: (name, source)}``."""
    rows: list[dict[str, Any]] = []
    names: dict[str, tuple[str, str]] = {}
    if vol.role == "windows_system":
        return _windows_account_rows(ctx, vol, counts)
    if vol.role == "linux_system":
        try:
            p = _copy_out(ctx, vol, "etc/passwd", "passwd")
            found = accts.passwd_accounts(p.read_text("utf-8", "replace")) if p else []
        except (extract.ExtractError, OSError):
            found = []
        rel = extract.relative(ctx, p) if found and p else "etc/passwd"
        for a in found:
            a.source = a.source.replace("etc/passwd", rel, 1)
            rows.append(_account_row(ctx, vol, a, "", ""))
        counts["accounts"] += len(found)
    elif vol.role == "storage":
        rows.append(
            _row(
                artifact_type="accounts_not_on_volume",
                message=f"Volume {vol.index} holds no operating system, so it records no account "
                "names. The accounts that own its files are named on the computers it was used "
                "with: examine a computer's system drive in the same case to name them.",
                source_tool="forensic-analyze",
                tool_version=VERSION,
                parser="airlock.roles",
                inode_ref=f"v{vol.index}:accounts",
            )
        )
    return rows, names


# ----------------------------------------------------------------------------------------------
# Device history and per-account activity (task 4I.26)
# ----------------------------------------------------------------------------------------------

_PROFILE_PATH = re.compile(r"^(?:[A-Za-z]:|%SystemDrive%)\\(.+)$", re.IGNORECASE)
USRCLASS = "AppData/Local/Microsoft/Windows/UsrClass.dat"
ACTIVITY_TEXT = {
    "mountpoint": ("account_mountpoint", "Explorer saw the volume or drive {v}"),
    "recent_doc": ("recent_doc", "recently opened: {v!r}"),
    "typed_path": ("typed_path", "typed into the Explorer address bar: {v!r}"),
    "program_run": ("program_run", "program started from the desktop (UserAssist): {v!r}"),
    "folder_browsed": ("folder_browsed", "folder opened in Explorer (ShellBags): {v!r}"),
}
_SETTINGS_NOTE = "A record in the account's settings; it does not say which person did it."


def profile_rel(path: str) -> str | None:
    """``Users/kim`` for a profile folder ``C:\\Users\\kim`` (or ``%SystemDrive%\\...``)."""
    m = _PROFILE_PATH.match(path.strip())
    return m.group(1).replace("\\", "/").strip("/") if m else None


def _hive_rows(
    ctx: ModuleContext, vol: Volume, path: str, name: str, counts: Counter[str]
) -> tuple[regf.Hive | None, str, dict[str, Any] | None]:
    """Copy one hive out and open it; returns (hive, run-relative copy, error row)."""
    try:
        p = _copy_out(ctx, vol, path, name)
        if p is None:
            return None, "", None
        return regf.Hive(p.read_bytes()), extract.relative(ctx, p), None
    except (extract.ExtractError, regf.RegfError, OSError) as exc:
        counts["activity_unreadable"] += 1
        return (
            None,
            "",
            _row(
                artifact_type="activity_records_unreadable",
                message=f"Volume {vol.index}: {path} could not be read, so the activity it records "
                "is not listed.",
                source_tool="forensic-analyze",
                tool_version=VERSION,
                parser="airlock.regf",
                path=path,
                text=str(exc)[:400],
            ),
        )


def _regripper_text(ctx: ModuleContext, rel: str, plugin: str) -> str | None:
    return _regripper(ctx, ctx.run_dir / rel, plugin) if rel else None


def device_rows(  # noqa: PLR0917 - the hive and where it came from
    ctx: ModuleContext,
    vol: Volume,
    system: regf.Hive,
    rel: str,
    where: str,
    counts: Counter[str],
) -> tuple[list[dict[str, Any]], dict[str, activity.Mount], list[xval.Observation]]:
    """USB storage devices and MountedDevices entries; ``{volume GUID: mount}`` for USB."""
    rows: list[dict[str, Any]] = []
    obs: list[xval.Observation] = []
    base = {
        "category": "system",
        "derivation": "observed",
        "source_tool": "forensic-analyze",
        "tool_version": VERSION,
        "parser": "airlock.regf",
        "inode_ref": f"v{vol.index}:devices",
    }
    for d in activity.usb_devices(system, rel):
        own = f"serial number {d.serial}" if d.serial else "no serial number of its own"
        name = " ".join(x for x in (d.vendor, d.product) if x).replace("_", " ")
        times = ", ".join(
            f"{desc.split('USB device ')[1]} {d.times[k]}"
            for _key, k, desc in activity.DEVICE_TIME_KEYS
            if k in d.times
        )
        rows.append(
            {
                **base,
                "artifact_type": "usb_device",
                "message": f"USB storage device {name or d.device_class!r} ({own}) was "
                f"connected to this computer{where}"
                + (f": {times}." if times else "; no connection times are recorded.")
                + " The serial is what the device reports; some devices repeat one.",
                "label": d.serial or None,
                "source_record": d.source,
                "text": jsonio.dumps(
                    {
                        "device_class": d.device_class,
                        "friendly_name": d.friendly_name,
                        "instance": d.instance,
                        "key_written": d.key_written,
                        "serial": d.serial,
                        "times": d.times,
                    }
                ),
            }
        )
        for _key, k, desc in activity.DEVICE_TIME_KEYS:
            if k in d.times:
                rows.append(
                    {
                        **base,
                        "artifact_type": "usb_device_time",
                        "message": f"{desc}: USB storage device {own}.",
                        "label": d.serial or None,
                        "datetime": d.times[k],
                        "timestamp_desc": desc,
                        "tz_basis": "utc",
                        "source_record": f"{d.source}\\Properties\\{activity.DEVICE_TIMES}\\{_key}",
                    }
                )
        if d.serial:
            obs.append(xval.Observation("airlock", ("usb", d.serial), {}, d.source))
            rows[-1 - sum(k in d.times for _x, k, _d in activity.DEVICE_TIME_KEYS)]["_xkey"] = (
                "usb",
                d.serial,
            )
        counts["usb_devices"] += 1
    usb_volumes: dict[str, activity.Mount] = {}
    for m in activity.mounted_devices(system, rel):
        if m.kind == "usb":
            what = f"USB storage device serial number {m.serial or '(none of its own)'}"
            if m.volume_guid:
                usb_volumes[m.volume_guid] = m
        elif m.kind == "mbr":
            what = f"MBR disk signature {m.disk_signature}, partition offset {m.partition_offset}"
        elif m.kind == "gpt":
            what = f"GPT partition {m.partition_guid}"
        else:
            continue
        rows.append(
            {
                **base,
                "artifact_type": "mounted_device",
                "message": f"MountedDevices: {m.name} was given to {what}.",
                "label": m.volume_guid or m.drive_letter or None,
                "source_record": m.source,
                "text": jsonio.dumps(
                    {
                        "disk_signature": m.disk_signature,
                        "kind": m.kind,
                        "name": m.name,
                        "partition_guid": m.partition_guid,
                        "partition_offset": m.partition_offset,
                        "serial": m.serial,
                        "volume_guid": m.volume_guid,
                    }
                ),
            }
        )
        counts["mounted_devices"] += 1
    return rows, usb_volumes, obs


def _entry_obs(sid: str, e: activity.Entry) -> xval.Observation | None:
    """What this reader saw, keyed as RegRipper's output is; None when RegRipper cannot show it
    (a root folder of ShellBags, which the two name differently)."""
    if e.kind in ("recent_doc", "typed_path"):
        return xval.Observation("airlock", (sid, e.kind, e.order), {"value": e.value}, e.source)
    if e.kind == "program_run":
        runs = e.details.get("run_count")
        return xval.Observation("airlock", (sid, e.kind, e.value), {"runs": runs}, e.source)
    if e.kind == "folder_browsed":
        key = activity.bag_path_key(e.value)
        return xval.Observation("airlock", (sid, e.kind, key), {}, e.source) if key else None
    return xval.Observation("airlock", (sid, e.kind, e.value.lower()), {}, e.source)


def _rr_obs(sid: str, ntuser_rel: str, usrclass_rel: str, ctx: ModuleContext) -> tuple[
    list[xval.Observation], bool
]:  # fmt: skip
    """RegRipper's view of one account's hives; (observations, whether RegRipper ran)."""
    obs: list[xval.Observation] = []
    ran = False
    for plugin in ("mp2", "recentdocs", "typedpaths", "userassist"):
        text = _regripper_text(ctx, ntuser_rel, plugin)
        if text is None:
            continue
        ran = True
        ref = f"regripper {plugin} {ntuser_rel}"
        if plugin == "mp2":
            obs += [xval.Observation("regripper", (sid, "mountpoint", g), {}, ref)
                    for g in activity.rr_volumes(text)]  # fmt: skip
        elif plugin == "recentdocs":
            obs += [xval.Observation("regripper", (sid, "recent_doc", n), {"value": v}, ref)
                    for n, v in enumerate(activity.rr_recent(text))]  # fmt: skip
        elif plugin == "typedpaths":
            obs += [xval.Observation("regripper", (sid, "typed_path", n), {"value": v}, ref)
                    for n, v in enumerate(activity.rr_typed(text))]  # fmt: skip
        else:
            obs += [xval.Observation("regripper", (sid, "program_run", k), {"runs": c}, ref)
                    for k, c in activity.rr_userassist(text).items()]  # fmt: skip
    text = _regripper_text(ctx, usrclass_rel, "shellbags")
    if text is not None:
        ran = True
        obs += [
            xval.Observation("regripper", (sid, "folder_browsed", k), {}, f"regripper shellbags "
                             f"{usrclass_rel}")
            for k in activity.rr_shellbags(text)
        ]  # fmt: skip
    return obs, ran


def account_activity_rows(  # noqa: PLR0917 - one account's hives and their context
    ctx: ModuleContext,
    vol: Volume,
    a: accts.Account,
    usb_volumes: dict[str, activity.Mount],
    counts: Counter[str],
    tag: str,
) -> tuple[list[dict[str, Any]], list[xval.Observation], bool]:
    """Rows from one account's NTUSER.DAT and UsrClass.dat."""
    folder = profile_rel(a.profile_path)
    if folder is None or not a.sid.startswith("S-1-5-21-"):
        return [], [], False
    rows: list[dict[str, Any]] = []
    entries: list[tuple[activity.Entry, str]] = []
    ntuser, nrel, err = _hive_rows(ctx, vol, f"{folder}/NTUSER.DAT", f"NTUSER-{tag}.DAT", counts)
    rows += [err] if err else []
    usrclass, urel, err = _hive_rows(
        ctx, vol, f"{folder}/{USRCLASS}", f"UsrClass-{tag}.dat", counts
    )
    rows += [err] if err else []
    try:
        for fn in (activity.mountpoints, activity.recent_docs, activity.typed_paths,
                   activity.user_assist):  # fmt: skip
            entries += [(e, nrel) for e in fn(ntuser, nrel)] if ntuser is not None else []
        entries += [(e, urel) for e in activity.shell_bags(usrclass, urel)] if usrclass else []
    except (regf.RegfError, activity.ActivityError, struct.error) as exc:
        counts["activity_unreadable"] += 1
        rows.append(
            _row(
                artifact_type="activity_records_unreadable",
                message=f"Volume {vol.index}: the settings of account SID {a.sid} are damaged; "
                "the activity listed for it may be incomplete.",
                source_tool="forensic-analyze",
                tool_version=VERSION,
                parser="airlock.regf",
                owner_sid=a.sid,
                text=str(exc)[:400],
            )
        )
    who = f"{a.name!r} (SID {a.sid})" if a.name else f"SID {a.sid}"
    obs: list[xval.Observation] = []
    for e, _rel in entries:
        artifact, template = ACTIVITY_TEXT[e.kind]
        extra = ""
        mount = usb_volumes.get(e.value.lower()) if e.kind == "mountpoint" else None
        if mount is not None:
            extra = (
                f", which MountedDevices ties to USB storage device serial number {mount.serial}"
            )
        if e.kind == "program_run":
            extra = f", {e.details.get('run_count')} runs"
        details = {"value": e.value, "order": e.order, **e.details}
        if mount is not None:
            details["usb_serial"] = mount.serial
        rows.append(
            _row(
                artifact_type=artifact,
                message=f"Recorded under account {who}: {template.format(v=e.value)}{extra}. "
                + _SETTINGS_NOTE,
                source_tool="forensic-analyze",
                tool_version=VERSION,
                parser="airlock.regf",
                owner_sid=a.sid,
                label=a.name or None,
                datetime=e.when,
                timestamp_desc=e.when_desc or None,
                tz_basis="utc" if e.when else None,
                inode_ref=f"v{vol.index}:activity",
                source_record=e.source,
                text=jsonio.dumps({k: v for k, v in details.items() if v is not None}),
            )
        )
        seen = _entry_obs(a.sid, e)
        if seen is not None:
            obs.append(seen)
            rows[-1]["_xkey"] = seen.key
        counts[f"activity_{e.kind}"] += 1
    rr, ran = _rr_obs(a.sid, nrel, urel, ctx)
    return rows, obs + rr, ran


def activity_rows(  # noqa: PLR0917 - the hives and facts the account step has read
    ctx: ModuleContext,
    vol: Volume,
    counts: Counter[str],
    hives: dict[str, regf.Hive],
    copies: dict[str, Path],
    found: list[accts.Account],
    computer: str | None,
) -> list[dict[str, Any]]:
    """Device history and per-account activity on a Windows system volume (4I.26)."""
    rows: list[dict[str, Any]] = []
    obs: list[xval.Observation] = []
    usb_volumes: dict[str, activity.Mount] = {}
    ran: list[str] = ["airlock"]
    where = f" ({computer})" if computer else ""
    if "SYSTEM" in hives:
        rel = extract.relative(ctx, copies["SYSTEM"])
        try:
            drows, usb_volumes, dobs = device_rows(ctx, vol, hives["SYSTEM"], rel, where, counts)
            rows += drows
            obs += dobs
        except (regf.RegfError, activity.ActivityError, struct.error) as exc:
            counts["activity_unreadable"] += 1
            rows.append(
                _row(
                    artifact_type="activity_records_unreadable",
                    message=f"Volume {vol.index}: the device records in SYSTEM are damaged.",
                    source_tool="forensic-analyze",
                    tool_version=VERSION,
                    parser="airlock.regf",
                    text=str(exc)[:400],
                )
            )
        text = _regripper_text(ctx, rel, "usbstor")
        if text is not None:
            ran.append("regripper")
            obs += [
                xval.Observation("regripper", ("usb", s), {}, f"regripper usbstor {rel}")
                for s in activity.rr_serials(text) - {""}
            ]
    for n, a in enumerate(found):
        got, aobs, rr_ran = account_activity_rows(
            ctx, vol, a, usb_volumes, counts, str(a.rid if a.rid is not None else n)
        )
        rows += got
        obs += aobs
        if rr_ran and "regripper" not in ran:
            ran.append("regripper")
    if not obs:
        return rows
    results = xval.join(obs, fields=("value", "runs"))
    keyed = {r.pop("_xkey"): r for r in rows if "_xkey" in r}
    for key, r in keyed.items():
        if key in results:
            r["xval_status"] = results[key].status
    missing = {} if "regripper" in ran else {"regripper": "not installed or it failed"}
    rows.append(
        {
            **xval.summary_row(
                "device history and account activity",
                results,
                volume_index=vol.index,
                parsers_run=ran,
                parsers_missing=missing,
            ),
            "inode_ref": f"v{vol.index}:activity",
        }
    )
    rows.extend(
        xval.disagreement_rows(
            "account activity",
            results,
            describe=lambda r: {"inode_ref": f"v{vol.index}:activity", "owner_sid": r.key[0]
                                if str(r.key[0]).startswith("S-1-") else None},
        )
    )  # fmt: skip
    return rows


def volume_identity_rows(ctx: ModuleContext, vol: Volume) -> list[dict[str, Any]]:
    """The NTFS volume serial number (``fsstat``), as shortcut files record it (4I.26)."""
    argv = ["fsstat", *extract.image_args(ctx), "-o", str(extract.sector_offset(vol)),
            str(ctx.target.path)]  # fmt: skip
    cp = ctx.tool(argv)
    m = _VOLUME_SERIAL.search(cp.stdout or "") if cp.returncode == 0 else None
    if m is None:
        return []
    full = m.group(1).upper()
    short = full[-8:]
    return [
        {
            "category": "system",
            "artifact_type": "volume_identity",
            "message": f"Volume {vol.index} has volume serial number {full} (shortcut files "
            f"record its last eight digits, {short[:4]}-{short[4:]}).",
            "derivation": "observed",
            "source_tool": "sleuthkit",
            "tool_version": ctx.tool_version("fsstat"),
            "parser": "fsstat",
            "label": short,
            "inode_ref": f"v{vol.index}:volume",
            "text": jsonio.dumps({"fs_type": vol.fs_type, "volume_serial": full}),
        }
    ]


_VOLUME_SERIAL = re.compile(r"^Volume Serial Number:\s*([0-9A-Fa-f]{8,16})\s*$", re.M)


# ----------------------------------------------------------------------------------------------
# LNK files and Jump Lists
# ----------------------------------------------------------------------------------------------


def _entry_of(line: dict[str, Any]) -> int | None:
    m = _INODE_REF.match(str(line.get("inode_ref", "")))
    return int(m.group(1)) if m else None


def lnk_rows(  # noqa: PLR0912, PLR0915
    ctx: ModuleContext, vol: Volume, counts: Counter[str]
) -> list[dict[str, Any]]:
    lines = [
        e
        for e in iter_files(ctx.run_dir, extensions=[".lnk"], volume_index=vol.index)
        if ":" not in str(e.get("path", "")).rsplit("/", 1)[-1]
    ]
    if not lines:
        return []
    try:
        owner = extract.owner_resolver(ctx, vol)
        index: MftIndex | None = extract.load_mft_index(ctx, vol)
    except extract.ExtractError:
        index = None
    export_root = ctx.workdir / "export" / "lnk" / f"v{vol.index}"
    rows: list[dict[str, Any]] = []
    obs: list[xval.Observation] = []
    exported: dict[str, dict[str, Any]] = {}
    keyed: list[tuple[dict[str, Any], tuple[int, str]]] = []
    machines: dict[str, list[tuple[str, str]]] = {}
    for e in lines:
        name = extract.safe_component(str(e["path"]).rsplit("/", 1)[-1])
        if not name.lower().endswith(".lnk"):
            name += ".lnk"
        try:
            dest = extract.export_file(
                ctx, vol, str(e["inode"]), export_root / str(e["inode"]), name=name
            )
        except (extract.ExtractError, ValueError) as exc:
            counts["lnk_export_failed"] += 1
            ctx.log("lnk_export_failed", path=str(e.get("path")), error=str(exc))
            continue
        rel = extract.relative(ctx, dest)
        entry = _entry_of(e)
        rec = index.get(entry) if index and entry is not None else None
        sid = owner(rec) if rec else None
        try:
            info = lnk.parse_file(dest)
        except (lnk.LnkError, OSError) as exc:
            counts["lnk_unparsed"] += 1
            rows.append(
                _row(
                    artifact_type="lnk_unparsed",
                    message="A shortcut (LNK) file could not be parsed.",
                    source_tool="forensic-analyze",
                    tool_version="lnk 1",
                    parser="airlock.lnk",
                    path=e["path"],
                    inode_ref=e.get("inode_ref"),
                    allocated=bool(e.get("allocated")),
                    owner_sid=sid,
                    source_record=f"{rel}#0",
                    text=str(exc),
                )
            )
            continue
        counts["lnk_parsed"] += 1
        exported[str(dest.resolve())] = e
        times = info.times()
        obs.append(
            xval.Observation(
                "airlock",
                (vol.index, str(e["inode"])),
                {
                    "target": info.target_path or None,
                    "modified": dict(times).get("Content Modification Time (LNK target)"),
                },
                f"{rel}#0",
            )
        )
        detail = [f"target: {info.target_path or '(none)'}"]
        if info.volume_serial:
            detail.append(f"volume serial: {info.volume_serial}")
        if info.drive_type:
            detail.append(f"drive type: {info.drive_type}")
        if info.volume_label:
            detail.append(f"volume label: {info.volume_label}")
        if info.working_dir:
            detail.append(f"working folder: {info.working_dir}")
        if info.machine_id:
            detail.append(f"computer name (link tracking): {info.machine_id}")
            machines.setdefault(info.machine_id, []).append((f"{rel}#0", str(e["path"])))
        who = f" The shortcut is owned by account SID {sid}." if sid else ""
        base = {
            "source_tool": "forensic-analyze",
            "tool_version": "lnk 1",
            "parser": "airlock.lnk",
            "path": e["path"],
            "inode_ref": e.get("inode_ref"),
            "allocated": bool(e.get("allocated")),
            "owner_sid": sid,
            "source_record": f"{rel}#0",
            "text": "; ".join(detail),
        }
        lnk_row = _row(
            artifact_type="lnk_file",
            message=(
                "Shortcut (LNK) file: it records a target path, the target's times and "
                f"size, and the volume the target was on.{who}"
            ),
            size_bytes=info.target_size,
            **base,
        )
        rows.append(lnk_row)
        keyed.append((lnk_row, (vol.index, str(e["inode"]))))
        for desc, iso in times:
            rows.append(
                _row(
                    artifact_type="lnk_target_time",
                    message=f"Shortcut (LNK) file: {desc.split(' (')[0].lower()} of its target.",
                    datetime=iso,
                    timestamp_desc=desc,
                    tz_basis="utc",
                    **base,
                )
            )
    ran = ["airlock"]
    missing: dict[str, str] = {}
    if shutil.which("LECmd") and exported:
        out_dir = ctx.workdir / f"lecmd-v{vol.index}"
        extract.tool_dir(ctx, out_dir)
        cp = ctx.tool(
            ["LECmd", "-d", str(export_root), "--csv", str(out_dir), "--csvf", "lecmd.csv"]
        )
        if cp.returncode == 0:
            ran.append("lecmd")
            for csv_path in ezcsv.csv_files(out_dir):
                cref = extract.relative(ctx, csv_path)
                for line_no, row in ezcsv.read_rows(csv_path):
                    src = ezcsv.get(row, "SourceFile")
                    e = exported.get(str(Path(src).resolve())) if src else None
                    if e is None:
                        continue
                    target = ezcsv.get(row, "LocalPath", "TargetIDAbsolutePath", "NetworkPath")
                    obs.append(
                        xval.Observation(
                            "lecmd",
                            (vol.index, str(e["inode"])),
                            {
                                "target": target or None,
                                "modified": ezcsv.get_time(row, "TargetModified"),
                            },
                            f"{cref}#L{line_no}",
                        )
                    )
        else:
            missing["lecmd"] = f"LECmd exited {cp.returncode}"
    else:
        missing["lecmd"] = "not installed (EZ Tools are staged on ASSETS)"
    results = xval.join(
        obs,
        fields=("target", "modified"),
        equal={"target": xval.same_text_ci, "modified": xval.same_second},
    )
    for row, key in keyed:
        if key in results:
            row["xval_status"] = results[key].status
    rows.append(
        {
            **xval.summary_row(
                "shortcut (LNK) files",
                results,
                volume_index=vol.index,
                parsers_run=ran,
                parsers_missing=missing,
            ),
            "inode_ref": f"v{vol.index}:lnk",
        }
    )
    rows.extend(
        xval.disagreement_rows(
            "shortcut (LNK)", results, describe=lambda r: {"inode_ref": f"v{vol.index}:{r.key[1]}"}
        )
    )
    rows.extend(machine_clue_rows(vol, "lnk_machine_id", machines, "airlock.lnk", "lnk 1"))
    counts["account_clues"] += len(machines)
    return rows


def jumplist_rows(ctx: ModuleContext, vol: Volume, counts: Counter[str]) -> list[dict[str, Any]]:
    lines = list(iter_files(ctx.run_dir, extensions=JUMPLIST_EXT, volume_index=vol.index))
    lines = [e for e in lines if ":" not in str(e.get("path", "")).rsplit("/", 1)[-1]]
    if not lines:
        return []
    counts["jumplists_found"] += len(lines)
    if not shutil.which("JLECmd"):
        return [
            _row(
                artifact_type="jumplist_not_parsed",
                message=(
                    f"Volume {vol.index}: {len(lines)} Jump List files found but not parsed: "
                    "JLECmd is not installed (EZ Tools are staged on ASSETS)."
                ),
                source_tool="forensic-analyze",
                tool_version=VERSION,
                parser="airlock.users",
                inode_ref=f"v{vol.index}:jumplists",
            )
        ]
    export_root = ctx.workdir / "export" / "jumplists" / f"v{vol.index}"
    by_dest: dict[str, dict[str, Any]] = {}
    for e in lines:
        name = extract.safe_component(str(e["path"]).rsplit("/", 1)[-1])
        try:
            dest = extract.export_file(
                ctx, vol, str(e["inode"]), export_root / str(e["inode"]), name=name
            )
        except (extract.ExtractError, ValueError):
            counts["jumplist_export_failed"] += 1
            continue
        by_dest[str(dest.resolve())] = e
    out_dir = ctx.workdir / f"jlecmd-v{vol.index}"
    extract.tool_dir(ctx, out_dir)
    cp = ctx.tool(["JLECmd", "-d", str(export_root), "--csv", str(out_dir), "--csvf", "jle.csv"])
    rows: list[dict[str, Any]] = []
    if cp.returncode != 0:
        return [
            _row(
                artifact_type="jumplist_not_parsed",
                message=f"Volume {vol.index}: JLECmd failed (exit {cp.returncode}).",
                source_tool="JLECmd",
                tool_version=ctx.tool_version("JLECmd"),
                parser="jlecmd",
                inode_ref=f"v{vol.index}:jumplists",
            )
        ]
    machines: dict[str, list[tuple[str, str]]] = {}
    for csv_path in ezcsv.csv_files(out_dir):
        cref = extract.relative(ctx, csv_path)
        for line_no, row in ezcsv.read_rows(csv_path):
            src = ezcsv.get(row, "SourceFile")
            e = by_dest.get(str(Path(src).resolve())) if src else None
            if e is None:
                continue
            host = ezcsv.get(row, "Hostname", "MachineID")
            if host:
                machines.setdefault(host, []).append((f"{cref}#L{line_no}", str(e["path"])))
            target = ezcsv.get(row, "LocalPath", "TargetIDAbsolutePath", "Path", "NetworkPath")
            when = ezcsv.get_time(row, "LastModified", "TargetModified")
            counts["jumplist_entries"] += 1
            rows.append(
                _row(
                    artifact_type="jumplist_entry",
                    message="Jump List entry: a target the application recorded as used.",
                    source_tool="JLECmd",
                    tool_version=ctx.tool_version("JLECmd"),
                    parser="jlecmd",
                    path=e["path"],
                    inode_ref=e.get("inode_ref"),
                    allocated=bool(e.get("allocated")),
                    datetime=when,
                    timestamp_desc="Last Used Time (Jump List)" if when else None,
                    tz_basis="utc" if when else None,
                    source_record=f"{cref}#L{line_no}",
                    text=f"target: {target}" if target else None,
                )
            )
    rows.extend(
        machine_clue_rows(
            vol, "jumplist_machine_id", machines, "jlecmd", ctx.tool_version("JLECmd")
        )
    )
    counts["account_clues"] += len(machines)
    return rows


class Users(Module):
    name = "users"
    title = "Users and accounts"
    fs_types = frozenset({"ntfs", "ext2", "ext3", "ext4"})
    order = 40
    description = (
        "Accounts named in the drive's own records (SAM, ProfileList, /etc/passwd), owner "
        "account of every file, USB drives connected and what each account opened, shortcut "
        "(LNK) files, Jump Lists."
    )

    def run(self, ctx: ModuleContext) -> ModuleResult:
        rows: list[dict[str, Any]] = []
        counts: Counter[str] = Counter()
        names: dict[str, tuple[str, str]] = {}
        for vol in ctx.target.volumes:
            got, found = account_rows(ctx, vol, counts)
            rows.extend(got)
            names.update(found)
        for vol in ctx.target.volumes_of("ntfs"):
            rows.extend(volume_identity_rows(ctx, vol))
            rows.extend(owner_rows(ctx, vol, counts, names))
            rows.extend(lnk_rows(ctx, vol, counts))
            rows.extend(jumplist_rows(ctx, vol, counts))
        ordered = sorted_rows(
            [{k: v for k, v in r.items() if v is not None} for r in rows],
            "inode_ref",
            "path",
            "artifact_type",
            "datetime",
        )
        for r in ordered:
            ctx.emit(r)
        return ModuleResult("ok", counts=dict(sorted(counts.items())))


MODULE = Users()
