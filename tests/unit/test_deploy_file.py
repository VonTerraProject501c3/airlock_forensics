"""Deployment file (task 4H.10): checked, translated, and never a source of drive identity."""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml

import deploy_file as df
from forensic_analyze import signing

REPO = Path(__file__).resolve().parents[2]
REFERENCE = REPO / "deploy" / "reference.yml"
PROFILES = df.load_profiles(df.PROFILES)
needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")


def _write(tmp_path: Path, doc: Any) -> Path:
    path = tmp_path / "deploy.yml"
    path.write_text(doc if isinstance(doc, str) else yaml.safe_dump(doc), encoding="utf-8")
    return path


def _doc(**changes: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {"schema": 1, "name": "lab-a", "profile": "default"}
    doc.update(changes)
    return doc


def _gen_manifest() -> ModuleType:
    spec = importlib.util.spec_from_file_location("gen_manifest", REPO / "scripts/gen-manifest.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _real_manifest() -> dict[str, Any]:
    gm = _gen_manifest()
    pins, profiles, ai, role = (
        yaml.safe_load((REPO / "ansible" / rel).read_text(encoding="utf-8"))
        for rel in (
            "group_vars/all/pins.yml",
            "group_vars/all/profiles.yml",
            "group_vars/all/ai_models.yml",
            "roles/tools_ai/defaults/main.yml",
        )
    )
    out = json.loads(gm.render(gm.build_manifest(pins, profiles, ai, "test", role)))
    assert isinstance(out, dict)
    return out


def test_reference_file_is_sound_and_described_by_capacity() -> None:
    doc = df.load(REFERENCE, PROFILES)
    assert doc["name"] == "reference"
    assert doc["features"]["ai_tiers"] == ["tier0", "tier1", "tier2"]
    assert doc["features"]["nsrl"] is True  # from the base profile
    assert doc["drive"]["assets_gib"] > 0 and doc["drive"]["min_size_gb"] >= 64
    assert doc["case_defaults"] == {"agency": "", "case_id_prefix": "", "examiner": ""}
    # Hard rule 3: the machine is described by capacities, and no drive is named.
    assert re.search(r"\b8 GB graphics card\b", doc["description"])
    assert re.search(r"\b64 GB of memory\b", doc["description"])
    assert "serial" not in REFERENCE.read_text(encoding="utf-8").lower()


def test_features_start_from_the_base_profile(tmp_path: Path) -> None:
    doc = df.load(_write(tmp_path, _doc(features={"nsrl": True, "ai_tiers": ["tier1"]})), PROFILES)
    base = PROFILES["default"]["features"]
    assert doc["features"] == {**base, "nsrl": True, "ai_tiers": ["tier1"]}
    assert df.profile_document(doc, None) == {"name": "deploy-lab-a", "features": doc["features"]}


@pytest.mark.parametrize(
    ("doc", "message"),
    [
        ("- a\n- b\n", "must be a mapping"),
        ("schema: [\n", "not valid YAML"),
        (_doc(schema=2), "schema must be 1"),
        (_doc(schema=True), "schema must be 1"),
        (_doc(name="Lab A"), "name must be"),
        (_doc(name="../x"), "name must be"),
        (_doc(profile="nosuch"), "profile must be one of"),
        (_doc(features={"telemetry": True}), "keys this version does not know: telemetry"),
        (_doc(features={"nsrl": "yes"}), "features.nsrl must be true or false"),
        (_doc(features={"ai_tiers": "tier1"}), "features.ai_tiers must be a list"),
        (_doc(features={"ai_tiers": ["tier1", "big"]}), "features.ai_tiers must be a list"),
        (_doc(features={"ai_tiers": ["tier1", "tier1"]}), "features.ai_tiers must be a list"),
        (_doc(drive={"assets_gib": 0}), "drive.assets_gib must be a whole number"),
        (_doc(drive={"assets_gib": "100"}), "drive.assets_gib must be a whole number"),
        (_doc(drive={"min_size_gb": True}), "drive.min_size_gb must be a whole number"),
        (_doc(drive={"keep_archive": 1}), "drive.keep_archive must be true or false"),
        (_doc(drive={"keep_archive": True, "archive_gib": 50}), "Give one of them"),
        (_doc(drive={"serial": "ABC123"}), "keys this version does not know: serial"),
        (_doc(case_defaults={"agency": "x" * 121}), "case_defaults.agency must be one line"),
        (_doc(case_defaults={"agency": "a\nb"}), "case_defaults.agency must be one line"),
        (_doc(case_defaults={"examiner": 7}), "case_defaults.examiner must be text"),
    ],
)
def test_wrong_files_are_refused(tmp_path: Path, doc: Any, message: str) -> None:
    with pytest.raises(df.DeployError, match=message):
        df.load(_write(tmp_path, doc), PROFILES)


@pytest.mark.parametrize(
    "key",
    ["signing_key", "abuse_key", "abusech_key", "token", "target", "password", "key_id"],
)
def test_keys_tokens_and_drive_names_have_no_place_in_the_file(tmp_path: Path, key: str) -> None:
    """Hard rule 4: the file is meant to be shared, so nothing secret or per-drive fits in it."""
    for doc in (_doc(**{key: "x"}), _doc(drive={key: "x"}), _doc(case_defaults={key: "x"})):
        with pytest.raises(df.DeployError, match="keys this version does not know"):
            df.load(_write(tmp_path, doc), PROFILES)


def test_staged_files_follow_the_manifest_rule() -> None:
    """Unchanged features stage the base profile's files; a feature adds or drops its own."""
    manifest = _real_manifest()
    for name in sorted(PROFILES):
        doc = {"profile": name, "features": dict(PROFILES[name]["features"])}
        assert df.staged_ids(doc, manifest) == sorted(manifest["profiles"][name]["files"]), name
    base = set(manifest["profiles"]["default"]["files"])
    by_id = {f["id"]: f for f in manifest["files"]}
    more = {"profile": "default", "features": {**PROFILES["default"]["features"], "nsrl": True}}
    added = set(df.staged_ids(more, manifest)) - base
    assert added and all("nsrl" in by_id[i]["profiles"] for i in added)
    less = {"profile": "default", "features": {**PROFILES["default"]["features"], "clamav": False}}
    dropped = base - set(df.staged_ids(less, manifest))
    assert dropped and all(by_id[i]["profiles"] == ["clamav"] for i in dropped)


def test_plan_writes_the_profile_file_and_the_lines(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    doc = _doc(
        features={"nsrl": True},
        drive={"assets_gib": 100, "archive_gib": 200, "min_size_gb": 512, "headroom_gb": 4},
        case_defaults={"agency": "Lab\tA ", "case_id_prefix": "2026-"},
    )
    path = _write(tmp_path, doc)
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps(_real_manifest()), encoding="utf-8")
    out = tmp_path / "profile.json"
    # A tab cannot be in a value: it would split the KEY<TAB>VALUE line.
    assert df.main(["plan", str(path), "--manifest", str(manifest), "--profile-out", str(out)]) == 1
    assert "case_defaults.agency must be one line" in capsys.readouterr().err
    doc["case_defaults"]["agency"] = "Lab A "
    path = _write(tmp_path, doc)
    assert df.main(["plan", str(path), "--manifest", str(manifest), "--profile-out", str(out)]) == 0
    lines = dict(line.split("\t", 1) for line in capsys.readouterr().out.splitlines())
    assert lines == {
        "NAME": "lab-a",
        "PROFILE_FILE": str(out.resolve()),
        "ASSETS_GIB": "100",
        "ARCHIVE_GIB": "200",
        "KEEP_ARCHIVE": "0",
        "MIN_SIZE_GB": "512",
        "HEADROOM_GB": "4",
        "EXAMINER": "",
        "AGENCY": "Lab A",
        "CASE_PREFIX": "2026-",
    }
    profile = json.loads(out.read_text(encoding="utf-8"))
    assert sorted(profile) == ["features", "files", "name"]
    assert profile["name"] == "deploy-lab-a" and profile["features"]["nsrl"] is True
    assert any("nsrl" in i for i in profile["files"])


def test_the_fetcher_stages_what_the_deployment_lists(tmp_path: Path) -> None:
    """The profile file goes through the fetcher's own reader unchanged."""
    import fetch_assets as fa  # noqa: PLC0415

    manifest = _real_manifest()
    doc = df.load(_write(tmp_path, _doc(features={"nsrl": True})), PROFILES)
    out = tmp_path / "profile.json"
    out.write_text(json.dumps(df.profile_document(doc, manifest)), encoding="utf-8")
    name, features, ids = fa.resolve_profile(manifest, str(out))
    assert name == "deploy-lab-a"
    assert features == doc["features"]
    assert ids == df.staged_ids(doc, manifest)


def test_check_reports_one_line(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert df.main(["check", str(REFERENCE)]) == 0
    assert "is sound (deployment 'reference')" in capsys.readouterr().out
    assert df.main(["check", str(_write(tmp_path, _doc(schema=3)))]) == 1
    err = capsys.readouterr().err
    assert err.count("\n") == 1 and "schema must be 1" in err
    assert df.main(["check", str(tmp_path / "missing.yml")]) == 1


@needs_openssl
def test_two_drives_from_one_file_get_different_signing_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One deployment file, two drives: each makes its own run-signing key at first use.

    Nothing from the file, or from what make-usb.sh derives from it, reaches the key: every
    drive draws its own (signing.ensure_key), so the keys and their ids differ.
    """
    out = tmp_path / "profile.json"
    assert df.main(["plan", str(REFERENCE), "--profile-out", str(out)]) == 0
    shared = REFERENCE.read_text(encoding="utf-8") + out.read_text(encoding="utf-8")
    drives = []
    for label in ("drive-a", "drive-b"):
        root = tmp_path / label
        for name, sub in (
            ("AIRLOCK_STATE_DIR", "state"),
            ("AIRLOCK_SESSION_DIR", "session"),
            ("AIRLOCK_OUTPUT_DIR", "output"),
            ("AIRLOCK_ETC_DIR", "etc"),
        ):
            (root / sub).mkdir(parents=True)
            monkeypatch.setenv(name, str(root / sub))
        # Each drive is set up from the same deployment: the same profile file on its ASSETS.
        (root / "assets").mkdir()
        shutil.copy(out, root / "assets" / "profile.json")
        monkeypatch.setenv("AIRLOCK_ASSETS_DIR", str(root / "assets"))
        key, pub = signing.ensure_key(root / "output")
        assert key.parent.parent == root / "state" / "signing"
        drives.append((signing.read_key_id(root / "output"), pub.read_bytes(), key.read_bytes()))
        # Asking again on the same drive gives the same key.
        assert signing.ensure_key(root / "output") == (key, pub)
    (id_a, pub_a, key_a), (id_b, pub_b, key_b) = drives
    assert id_a and id_b and id_a != id_b
    assert pub_a != pub_b and key_a != key_b
    for kid in (id_a, id_b):
        assert kid not in shared
    assert "PRIVATE KEY" not in shared and "PUBLIC KEY" not in shared
