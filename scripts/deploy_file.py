#!/usr/bin/env python3
"""Read and check a deployment file (task 4H.10; contract section 6a).

A deployment file says, in one place, what a drive is built with: the staging profile and its
features (model tiers, hash sets, tools), the sizes of the drive's partitions, and the case
defaults. ``make-usb.sh --deploy FILE`` turns it into the options of ``scripts/build.sh``,
``scripts/flash.sh`` and ``scripts/fetch-assets.sh``.

    deploy_file.py check FILE [--profiles FILE]
    deploy_file.py plan FILE [--profiles FILE] [--manifest FILE] --profile-out FILE

``check`` prints one line and exits 0 when the file is sound. ``plan`` also writes the profile
file the fetcher reads and prints ``KEY<TAB>VALUE`` lines for make-usb.sh. With ``--manifest``
the profile file lists the files to stage: those the base profile stages by name, plus or minus
the files each feature turns on or off (the rule of ``scripts/gen-manifest.py``).

The file names no drive and holds no key. A drive is chosen and confirmed when it is written,
and every drive makes its own run-signing key the first time it signs a run (``signing.py``),
so two drives made from one file never share a key. A key that is not listed below is refused,
which keeps keys, tokens and drive serial numbers out of a file meant to be shared.

Exit status: 0 ok; 1 the file is wrong (one line says what); 2 bad usage.
Test: tests/unit/test_deploy_file.py
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

REPO = Path(__file__).resolve().parent.parent
PROFILES = REPO / "ansible" / "group_vars" / "all" / "profiles.yml"
SCHEMA = 1
NAME_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
TIER_RE = re.compile(r"tier[0-9]")
TEXT_MAX = 120
TOP_KEYS = {"schema", "name", "description", "profile", "features", "drive", "case_defaults"}
DRIVE_KEYS = {"min_size_gb", "assets_gib", "archive_gib", "keep_archive", "headroom_gb"}
CASE_KEYS = {"examiner", "agency", "case_id_prefix"}
# Whole numbers and the range each may take (GiB for partitions, GB for drive sizes).
DRIVE_LIMITS = {
    "min_size_gb": (16, 16384),
    "assets_gib": (1, 2048),
    "archive_gib": (0, 8192),
    "headroom_gb": (0, 1024),
}


class DeployError(Exception):
    """The deployment file is wrong; the message is one line for the user."""


def _mapping(value: Any, what: str, allowed: set[str]) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise DeployError(f"{what} must be a mapping of names to values")
    unknown = sorted(str(k) for k in value if k not in allowed)
    if unknown:
        raise DeployError(
            f"{what} has keys this version does not know: {', '.join(unknown)} "
            f"(known: {', '.join(sorted(allowed))})"
        )
    return dict(value)


def _text(value: Any, what: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise DeployError(f"{what} must be text in quotes")
    if len(value) > TEXT_MAX or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise DeployError(f"{what} must be one line of at most {TEXT_MAX} characters")
    return value.strip()


def load_profiles(path: Path) -> dict[str, Any]:
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise DeployError(f"cannot read the profiles in {path}: {exc}") from exc
    profiles = doc.get("profiles") if isinstance(doc, dict) else None
    if not isinstance(profiles, dict) or not profiles:
        raise DeployError(f"{path} holds no profiles")
    return profiles


def _features(given: Any, base: dict[str, Any]) -> dict[str, Any]:
    """The base profile's features with the file's own on top, each checked by kind."""
    out = dict(base)
    for key, value in _mapping(given, "features", set(base)).items():
        if isinstance(base[key], list):
            ok = isinstance(value, list) and all(
                isinstance(v, str) and TIER_RE.fullmatch(v) for v in value
            )
            if not ok or len(set(value)) != len(value):
                raise DeployError(f"features.{key} must be a list such as [tier0, tier1]")
            out[key] = sorted(value)
        elif not isinstance(value, bool):
            raise DeployError(f"features.{key} must be true or false")
        else:
            out[key] = value
    return out


def _drive(given: Any) -> dict[str, Any]:
    drive = _mapping(given, "drive", DRIVE_KEYS)
    for key, (low, high) in DRIVE_LIMITS.items():
        value = drive.get(key)
        if value is None:
            continue
        if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
            raise DeployError(f"drive.{key} must be a whole number from {low} to {high}")
    keep = drive.get("keep_archive", False)
    if not isinstance(keep, bool):
        raise DeployError("drive.keep_archive must be true or false")
    if keep and drive.get("archive_gib"):
        raise DeployError(
            "drive.keep_archive keeps the ARCHIVE partition a drive already has; "
            "drive.archive_gib makes a new one. Give one of them."
        )
    return drive


def load(path: Path, profiles: dict[str, Any]) -> dict[str, Any]:
    """The checked deployment document, with every optional part filled in."""
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise DeployError(f"cannot read {path} ({exc.strerror})") from exc
    except yaml.YAMLError as exc:
        raise DeployError(f"{path} is not valid YAML: {exc}") from exc
    doc = _mapping(doc, "the deployment file", TOP_KEYS)
    if doc.get("schema") != SCHEMA or isinstance(doc.get("schema"), bool):
        raise DeployError(f"schema must be {SCHEMA}")
    name = doc.get("name")
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise DeployError("name must be 1 to 40 lower-case letters, digits or hyphens")
    profile = doc.get("profile", "default")
    if not isinstance(profile, str) or profile not in profiles:
        raise DeployError(f"profile must be one of: {', '.join(sorted(profiles))}")
    base = (profiles[profile] or {}).get("features") or {}
    case = _mapping(doc.get("case_defaults"), "case_defaults", CASE_KEYS)
    return {
        "schema": SCHEMA,
        "name": name,
        "description": _text(doc.get("description"), "description"),
        "profile": profile,
        "features": _features(doc.get("features"), base),
        "drive": _drive(doc.get("drive")),
        "case_defaults": {k: _text(case.get(k), f"case_defaults.{k}") for k in sorted(CASE_KEYS)},
    }


def staged_ids(doc: dict[str, Any], manifest: dict[str, Any]) -> list[str]:
    """Ids of the ASSETS files this deployment stages (the rule of scripts/gen-manifest.py)."""
    features = doc["features"]
    want = {doc["profile"], "all"}
    want |= {f"ai_{tier}" for tier in features.get("ai_tiers") or []}
    want |= {key for key, value in features.items() if value is True}
    return sorted(
        str(f["id"])
        for f in manifest.get("files") or []
        if f.get("stage", "assets") == "assets"
        and f.get("target")
        and want & set(f.get("profiles") or [])
    )


def load_manifest(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise DeployError(f"cannot read the manifest {path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("files"), list):
        raise DeployError(f"the manifest {path} lists no files")
    return data


def profile_document(doc: dict[str, Any], manifest: dict[str, Any] | None) -> dict[str, Any]:
    """The profile file for the fetcher, under the deployment's own name."""
    out: dict[str, Any] = {"name": f"deploy-{doc['name']}", "features": doc["features"]}
    if manifest is not None:
        out["files"] = staged_ids(doc, manifest)
    return out


def plan_lines(doc: dict[str, Any], profile_out: Path) -> list[tuple[str, str]]:
    drive, case = doc["drive"], doc["case_defaults"]
    return [
        ("NAME", doc["name"]),
        ("PROFILE_FILE", str(profile_out)),
        ("ASSETS_GIB", str(drive.get("assets_gib", ""))),
        ("ARCHIVE_GIB", str(drive.get("archive_gib") or "")),
        ("KEEP_ARCHIVE", "1" if drive.get("keep_archive") else "0"),
        ("MIN_SIZE_GB", str(drive.get("min_size_gb", ""))),
        ("HEADROOM_GB", str(drive.get("headroom_gb", ""))),
        ("EXAMINER", case["examiner"]),
        ("AGENCY", case["agency"]),
        ("CASE_PREFIX", case["case_id_prefix"]),
    ]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Read and check an AIRLOCK deployment file.")
    ap.add_argument("what", choices=("check", "plan"))
    ap.add_argument("file", type=Path)
    ap.add_argument("--profiles", type=Path, default=PROFILES)
    ap.add_argument("--manifest", type=Path)
    ap.add_argument("--profile-out", type=Path)
    args = ap.parse_args(argv)
    if args.what == "plan" and args.profile_out is None:
        ap.error("plan needs --profile-out FILE")
    try:
        doc = load(args.file, load_profiles(args.profiles))
        manifest = load_manifest(args.manifest) if args.manifest else None
    except DeployError as exc:
        print(f"deploy-file: {args.file}: {exc}", file=sys.stderr)
        return 1
    if args.what == "check":
        print(f"deploy-file: {args.file} is sound (deployment '{doc['name']}')")
        return 0
    text = json.dumps(profile_document(doc, manifest), indent=2, sort_keys=True) + "\n"
    args.profile_out.write_text(text, encoding="utf-8")
    for key, value in plan_lines(doc, args.profile_out.resolve()):
        print(f"{key}\t{value}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
