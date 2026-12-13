"""scripts/fetch_assets.py, the core of fetch-assets.sh (tasks 2B.11, 4A.4, 4A.7): profile
resolution, refusal of unpinned files, the abuse.ch key never reaching the drive, staging from
the cache with hashes checked twice, profile.json. HTTP is covered by
tests/functional/test_fetch_assets.sh."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pytest

import fetch_assets as fa

KEY = "abuse-test-key-0123456789"


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


MODEL = b"model-bytes" * 100
RULES = b"rule x { condition: true }\n"


def manifest() -> dict[str, Any]:
    files = [
        {"id": "model", "url": "https://h.invalid/m", "version": "1", "size": len(MODEL),
         "sha256": sha(MODEL), "target": "models/m.gguf", "profiles": ["ai_tier0"],
         "verify": "sha256", "license": "x"},
        {"id": "rules", "url": "https://h.invalid/r", "version": "1", "size": len(RULES),
         "sha256": sha(RULES), "target": "yara/r.yar", "profiles": ["yara"],
         "verify": "sha256", "license": "x"},
        {"id": "mb", "url": "https://h.invalid/mb", "version": "d", "size": None,
         "sha256": None, "target": "mb/full.zip", "profiles": ["malwarebazaar"],
         "verify": "trusted_at_staging", "license": "x"},
        {"id": "unpinned", "url": "https://h.invalid/u", "version": "1", "size": None,
         "sha256": None, "target": "u/u.bin", "profiles": ["yara"], "verify": "sha256",
         "license": "x"},
        {"id": "iso", "url": "https://h.invalid/iso", "version": "1", "size": 1,
         "sha256": "b" * 64, "target": None, "profiles": ["build"], "verify": "sha256",
         "license": "x"},
    ]  # fmt: skip
    feats = {"ai_tiers": ["tier0"], "yara": True, "malwarebazaar": True}
    return {
        "schema": 1,
        "release": "t",
        "files": files,
        "profiles": {
            "default": {"description": "d", "features": feats,
                        "files": ["mb", "model", "rules", "unpinned"]},
            "minimal": {"description": "m", "features": {"yara": True}, "files": ["rules"]},
        },
    }  # fmt: skip


def test_resolve_profile_by_name_and_file(tmp_path: Path) -> None:
    m = manifest()
    name, _feats, ids = fa.resolve_profile(m, "default")
    assert name == "default"
    assert ids == ["mb", "model", "rules", "unpinned"]
    custom = tmp_path / "lab.json"
    custom.write_text(json.dumps({"features": {"ai_tiers": ["tier0"]}}), encoding="utf-8")
    name, _feats, ids = fa.resolve_profile(m, str(custom))
    assert (name, ids) == ("lab", ["model"])
    yml = tmp_path / "p.yaml"
    yml.write_text("profiles:\n  mine:\n    features: {yara: true}\n", encoding="utf-8")
    assert fa.resolve_profile(m, str(yml))[:1] == ("mine",)
    assert fa.resolve_profile(m, str(yml))[2] == ["rules", "unpinned"]
    with pytest.raises(fa.UsageError, match="no profile named 'nope'"):
        fa.resolve_profile(m, "nope")
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"files": ["iso"]}), encoding="utf-8")
    with pytest.raises(fa.UsageError, match="not ASSETS files"):
        fa.resolve_profile(m, str(bad))


def test_safe_target_rejects_escapes() -> None:
    for bad in ("../x", "/abs", "a//b", "a\\b", "C:/x", ""):
        with pytest.raises(fa.UsageError):
            fa.safe_target(bad)
    assert str(fa.safe_target("a/b.c")) == "a/b.c"


def seed_cache(cache: fa.Cache) -> None:
    for data in (MODEL, RULES):
        cache.blob(sha(data)).write_bytes(data)
    mb = b"mb-list\n"
    cache.blob(sha(mb)).write_bytes(mb)
    fa.write_json_atomic(
        cache.moving_record("mb"),
        {"sha256": sha(mb), "url": "https://h.invalid/mb", "size": len(mb), "fetched_at": "t"},
    )


def run_fetch(tmp_path: Path, *extra: str, env_key: str | None = None,
              monkeypatch: pytest.MonkeyPatch | None = None) -> int:  # fmt: skip
    mpath = tmp_path / "manifest.json"
    mpath.write_text(json.dumps(manifest()), encoding="utf-8")
    (tmp_path / "assets").mkdir(exist_ok=True)
    if env_key and monkeypatch:
        monkeypatch.setenv(fa.KEY_ENV, env_key)
    return fa.main([
        "--assets", str(tmp_path / "assets"), "--manifest", str(mpath), "--cache",
        str(tmp_path / "cache"), "--yes", *extra,
    ])  # fmt: skip


def test_stage_from_cache_writes_profile_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed_cache(fa.Cache(tmp_path / "cache"))
    rc = run_fetch(tmp_path, "--profile", "default", "--examiner", "E. Xaminer",
                   env_key=KEY, monkeypatch=monkeypatch)  # fmt: skip
    assert rc == 0
    assets = tmp_path / "assets"
    prof = json.loads((assets / "profile.json").read_text(encoding="utf-8"))
    assert set(prof) == {"schema", "profile", "features", "staged_at", "fetcher", "files",
                         "skipped", "case_defaults"}  # fmt: skip
    assert prof["fetcher"].startswith("fetch-assets.sh ")
    assert [f["id"] for f in prof["files"]] == ["mb", "model", "rules"]
    assert prof["skipped"][0]["id"] == "unpinned"
    assert "not pinned yet" in prof["skipped"][0]["reason"]
    assert prof["case_defaults"]["examiner"] == "E. Xaminer"
    assert (assets / "files" / "models" / "m.gguf").read_bytes() == MODEL
    mb_row = next(f for f in prof["files"] if f["id"] == "mb")
    assert mb_row["sha256"] == sha(b"mb-list\n")
    assert mb_row["verify"] == "trusted_at_staging"
    # The key is never written anywhere: not on ASSETS, not in the cache, not in the env.
    for root in (assets, tmp_path / "cache"):
        for p in root.rglob("*"):
            if p.is_file():
                assert KEY.encode() not in p.read_bytes(), p
    assert fa.KEY_ENV not in fa.os.environ
    assert not list(assets.rglob(f"*{fa.TMP_SUFFIX}"))


def test_no_key_skips_malwarebazaar(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(fa.KEY_ENV, raising=False)
    seed_cache(fa.Cache(tmp_path / "cache"))
    assert run_fetch(tmp_path, "--profile", "default") == 0
    prof = json.loads((tmp_path / "assets" / "profile.json").read_text(encoding="utf-8"))
    skipped = {s["id"]: s["reason"] for s in prof["skipped"]}
    assert "no abuse.ch key" in skipped["mb"]


def test_corrupt_cache_blob_is_not_staged(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cache = fa.Cache(tmp_path / "cache")
    seed_cache(cache)
    cache.blob(sha(RULES)).write_bytes(b"tampered")
    monkeypatch.delenv(fa.KEY_ENV, raising=False)
    assert run_fetch(tmp_path, "--profile", "minimal") == 1
    prof = json.loads((tmp_path / "assets" / "profile.json").read_text(encoding="utf-8"))
    assert prof["files"] == []
    assert "does not match its SHA-256" in prof["skipped"][0]["reason"]
    assert not (tmp_path / "assets" / "files" / "yara" / "r.yar").exists()
    assert not cache.blob(sha(RULES)).exists()


def test_changing_profile_prunes_old_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seed_cache(fa.Cache(tmp_path / "cache"))
    assert run_fetch(tmp_path, "--profile", "default", env_key=KEY, monkeypatch=monkeypatch) == 0
    assert run_fetch(tmp_path, "--profile", "minimal") == 0
    assets = tmp_path / "assets"
    assert not (assets / "files" / "models" / "m.gguf").exists()
    assert (assets / "files" / "yara" / "r.yar").exists()
    prof = json.loads((assets / "profile.json").read_text(encoding="utf-8"))
    assert prof["profile"] == "minimal"


def test_dry_run_and_space_refusal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(fa.KEY_ENV, raising=False)
    seed_cache(fa.Cache(tmp_path / "cache"))
    assert run_fetch(tmp_path, "--profile", "minimal", "--dry-run") == 0
    assert not (tmp_path / "assets" / "profile.json").exists()

    class Usage:
        free = 5

    monkeypatch.setattr(fa.shutil, "disk_usage", lambda _p: Usage)
    assert run_fetch(tmp_path, "--profile", "minimal") == 2
    assert not (tmp_path / "assets" / "profile.json").exists()


def test_key_file_is_read_not_copied(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(fa.KEY_ENV, raising=False)
    keyfile = tmp_path / "key.txt"
    keyfile.write_text(KEY + "\n", encoding="utf-8")
    seed_cache(fa.Cache(tmp_path / "cache"))
    assert run_fetch(tmp_path, "--profile", "default", "--abuse-key-file", str(keyfile)) == 0
    prof = json.loads((tmp_path / "assets" / "profile.json").read_text(encoding="utf-8"))
    assert "mb" in [f["id"] for f in prof["files"]]
    assert KEY not in (tmp_path / "assets" / "profile.json").read_text(encoding="utf-8")


def test_version_matches_main_yml() -> None:
    import yaml  # noqa: PLC0415

    repo = Path(__file__).resolve().parents[2]
    main = yaml.safe_load(
        (repo / "ansible" / "group_vars" / "all" / "main.yml").read_text(encoding="utf-8")
    )
    assert main["airlock_version"] == fa.FETCHER_VERSION
    ps1 = (repo / "scripts" / "fetch-assets.ps1").read_text(encoding="utf-8")
    assert f"$FetcherVersion = '{fa.FETCHER_VERSION}'" in ps1


# ------------------------------------------------------------------ the repository's own pins


def _repo_manifest() -> dict[str, Any]:
    import importlib.util  # noqa: PLC0415

    repo = Path(__file__).resolve().parents[2]
    spec = importlib.util.spec_from_file_location(
        "gen_manifest_t", repo / "scripts" / "gen-manifest.py"
    )
    assert spec is not None and spec.loader is not None
    gm = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gm)
    gv = repo / "ansible" / "group_vars" / "all"
    return gm.build_manifest(
        gm.CP.load_yaml(gv / "pins.yml"),
        gm.CP.load_yaml(gv / "profiles.yml"),
        gm.CP.load_yaml(gv / "ai_models.yml"),
        "t",
        gm.CP.load_yaml(gm.AI_ROLE_DEFAULTS),
    )


def test_repo_clamav_pins_are_staged_with_their_signature(tmp_path: Path) -> None:
    """clamav_main_cvd and clamav_daily_cvd: tag clamav, ClamAV's own signature, .cvd targets."""
    m = _repo_manifest()
    files = {f["id"]: f for f in m["files"]}
    for fid, name in (("clamav_main_cvd", "main.cvd"), ("clamav_daily_cvd", "daily.cvd")):
        f = files[fid]
        assert "clamav" in f["profiles"] and f["verify"] == "vendor_signature"
        assert f["target"] == f"hashsets/clamav/{name}"
        assert f["sha256"] is None  # moving file: allowed because verify is vendor_signature
    for prof in ("default", "minimal", "full"):
        _name, feats, ids = fa.resolve_profile(m, prof)
        assert feats.get("clamav") is True
        assert {"clamav_main_cvd", "clamav_daily_cvd"} <= set(ids), prof
    plan = fa.plan_items(
        [files["clamav_main_cvd"]],
        tmp_path / "assets",
        fa.Cache(tmp_path / "cache"),
        key=None,
        refresh=False,
    )
    assert not plan.skipped  # a null hash is not "not pinned yet" for a signed ClamAV file


def test_custom_profile_file_gets_wheels_and_models(tmp_path: Path) -> None:
    """A profile file that turns a feature on stages that feature's wheels and models, whatever
    the profile is called (make-usb.sh passes --profile <path>)."""
    m = _repo_manifest()
    files = {f["id"]: f for f in m["files"]}
    prof = tmp_path / "lab.json"
    prof.write_text(
        json.dumps({"features": {"ai_tiers": ["tier0"], "classifiers": True, "whisper": True}}),
        encoding="utf-8",
    )
    name, _feats, ids = fa.resolve_profile(m, str(prof))
    assert name == "lab"
    wheels = {i for i in ids if i.startswith("wheel_")}
    default_wheels = {i for i in fa.resolve_profile(m, "default")[2] if i.startswith("wheel_")}
    assert wheels and wheels == default_wheels
    assert {"wheel_nudenet", "wheel_faster_whisper"} <= wheels
    assert {"siglip_base_patch16_224_onnx", "faster_whisper_small_model"} <= set(ids)
    tier0 = [
        i
        for i in ids
        if files[i]["target"].startswith("models/") and "ai_tier0" in (files[i]["profiles"])
    ]
    assert tier0, "the tier0 model files"
    # Classifiers only: the classifier wheels, not the speech ones.
    prof.write_text(json.dumps({"features": {"classifiers": True}}), encoding="utf-8")
    ids = set(fa.resolve_profile(m, str(prof))[2])
    assert "wheel_nudenet" in ids and "wheel_faster_whisper" not in ids
    assert "faster_whisper_small_model" not in ids


def test_make_usb_call_interface(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """make-usb.sh: --yes --manifest M --profile P --assets DIR --cache DIR, the key only in
    AIRLOCK_ABUSECH_KEY, and no prompt with --yes even with no terminal input."""
    args = fa.parse_args(
        ["--yes", "--manifest", "m.json", "--profile", "default", "--assets", "a", "--cache", "c"]
    )
    assert (args.yes, args.manifest, args.profile, args.assets, args.cache) == (
        True, "m.json", "default", "a", "c"
    )  # fmt: skip
    monkeypatch.setattr(fa.getpass, "getpass", lambda *_a, **_k: pytest.fail("prompted"))
    monkeypatch.setenv(fa.KEY_ENV, KEY)
    assert fa.read_key(args, True, interactive=False) == KEY
    assert fa.KEY_ENV not in __import__("os").environ  # removed once read
    assert fa.read_key(args, True, interactive=False) is None  # no key, no prompt


# --------------------------------------------------------------------------- ClamAV (4A.3)

FAKE_CVD = """#!/usr/bin/env python3
# Stand-in for cvdupdate's `cvd`: 'config set -c CFG -d DB -l LOG' and 'update -c CFG'.
import json, os, shutil, sys
args = sys.argv[1:]
with open(os.environ["FAKE_CVD_LOG"], "a") as log:
    log.write(" ".join(args[:2]) + "\\n")
cfg = args[args.index("-c") + 1]
if args[:2] == ["config", "set"]:
    json.dump({"db": args[args.index("-d") + 1]}, open(cfg, "w"))
elif args[0] == "update":
    if os.environ.get("FAKE_CVD_FAIL"):
        sys.exit("CDN said no")
    db = json.load(open(cfg))["db"]
    os.makedirs(db, exist_ok=True)
    for name in os.listdir(os.environ["FAKE_CVD_SRC"]):
        shutil.copy(os.path.join(os.environ["FAKE_CVD_SRC"], name), db)
"""

CVD_MAIN = b"ClamAV-VDB:main test\n" * 10
CVD_DAILY = b"ClamAV-VDB:daily test\n" * 10


def _clamav_manifest() -> dict[str, Any]:
    files = [
        {"id": f"clamav_{n}", "url": f"https://database.invalid/{n}.cvd", "version": "rolling",
         "size": None, "sha256": None, "target": f"hashsets/clamav/{n}.cvd",
         "profiles": ["clamav"], "verify": "vendor_signature", "license": "GPL-2.0"}
        for n in ("main", "daily")
    ]  # fmt: skip
    return {
        "schema": 1,
        "release": "t",
        "files": files,
        "profiles": {"default": {"description": "d", "features": {"clamav": True},
                                 "files": ["clamav_daily", "clamav_main"]}},
    }  # fmt: skip


def _fake_cvd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    src = tmp_path / "cdn"
    src.mkdir()
    (src / "main.cvd").write_bytes(CVD_MAIN)
    (src / "daily.cvd").write_bytes(CVD_DAILY)
    cvd = tmp_path / "cvd"
    cvd.write_text(FAKE_CVD, encoding="utf-8")
    cvd.chmod(0o755)
    log = tmp_path / "cvd.log"
    monkeypatch.setenv(fa.CVD_ENV, str(cvd))
    monkeypatch.setenv("FAKE_CVD_SRC", str(src))
    monkeypatch.setenv("FAKE_CVD_LOG", str(log))
    return log


def _no_http(*_a: Any, **_k: Any) -> Any:
    raise AssertionError("ClamAV's CDN must only be reached through cvdupdate")


def test_clamav_is_fetched_with_cvdupdate_never_by_http(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log = _fake_cvd(tmp_path, monkeypatch)
    monkeypatch.setattr(fa, "_request", _no_http)  # not even a HEAD for the size
    mpath = tmp_path / "manifest.json"
    mpath.write_text(json.dumps(_clamav_manifest()), encoding="utf-8")
    (tmp_path / "assets").mkdir()
    argv = ["--assets", str(tmp_path / "assets"), "--manifest", str(mpath), "--cache",
            str(tmp_path / "cache"), "--yes", "--profile", "default"]  # fmt: skip
    assert fa.main(argv) == 0
    clam = tmp_path / "assets" / "files" / "hashsets" / "clamav"
    assert (clam / "main.cvd").read_bytes() == CVD_MAIN
    assert (clam / "daily.cvd").read_bytes() == CVD_DAILY
    prof = json.loads((tmp_path / "assets" / "profile.json").read_text(encoding="utf-8"))
    rows = {f["id"]: f for f in prof["files"]}
    assert rows["clamav_main"]["sha256"] == sha(CVD_MAIN)
    assert rows["clamav_daily"]["verify"] == "vendor_signature"
    # One config, one update for both files.
    assert log.read_text(encoding="utf-8").splitlines() == ["config set", "update -c"]
    # A second run without --refresh copies from the cache: cvdupdate is not run again.
    assert fa.main(argv) == 0
    assert log.read_text(encoding="utf-8").splitlines() == ["config set", "update -c"]
    # --refresh runs cvdupdate again (config kept) and restages a changed daily set.
    (tmp_path / "cdn" / "daily.cvd").write_bytes(CVD_DAILY + b"newer\n")
    assert fa.main([*argv, "--refresh"]) == 0
    assert log.read_text(encoding="utf-8").splitlines() == ["config set", "update -c", "update -c"]
    assert (clam / "daily.cvd").read_bytes() == CVD_DAILY + b"newer\n"


def test_cvdupdate_failure_fails_the_clamav_files_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_cvd(tmp_path, monkeypatch)
    monkeypatch.setenv("FAKE_CVD_FAIL", "1")
    monkeypatch.setattr(fa, "_request", _no_http)
    mpath = tmp_path / "manifest.json"
    mpath.write_text(json.dumps(_clamav_manifest()), encoding="utf-8")
    (tmp_path / "assets").mkdir()
    rc = fa.main(["--assets", str(tmp_path / "assets"), "--manifest", str(mpath), "--cache",
                  str(tmp_path / "cache"), "--yes", "--profile", "default"])  # fmt: skip
    assert rc == 1
    prof = json.loads((tmp_path / "assets" / "profile.json").read_text(encoding="utf-8"))
    assert prof["files"] == []
    reasons = {s["id"]: s["reason"] for s in prof["skipped"]}
    assert "cvdupdate (update) failed" in reasons["clamav_main"]
    assert "CDN said no" in reasons["clamav_main"]


def test_cvdupdate_requirements_are_pinned_pure_python_wheels() -> None:
    """Every package is pinned by version and SHA-256 and is a py3-none-any wheel, so the same
    file installs on Linux and Windows; cvdupdate itself is in it."""
    text = fa.CVD_REQUIREMENTS.read_text(encoding="utf-8")
    reqs = re.findall(r"^([A-Za-z0-9_.-]+)==(\S+) \\\n +--hash=sha256:([0-9a-f]{64})$", text, re.M)
    wheels = re.findall(r"^# (\S+\.whl)$", text, re.M)
    names = [r[0].lower() for r in reqs]
    assert "cvdupdate" in names and len(names) == len(set(names)) == len(wheels) == 12
    assert all(w.endswith("-none-any.whl") for w in wheels), wheels
    code = [ln for ln in text.splitlines() if ln and not ln.startswith(("#", "    --hash"))]
    assert len(code) == len(reqs), "every requirement line has a hash"


# --------------------------------------------------------------------------- --mirror


def _mirror(tmp_path: Path) -> Path:
    """An archive as archive_assets.py lays it out: pins/<id>/<file>, clamav/<date>/<name>."""
    mirror = tmp_path / "archive"
    for fid, url, data in (
        ("model", "https://h.invalid/m", MODEL),
        ("rules", "https://h.invalid/r", RULES),
    ):
        p = mirror / "pins" / fid / fa._url_name(url)
        p.parent.mkdir(parents=True)
        p.write_bytes(data)
    for day, data in (("2026-11-01", b"old daily\n"), ("2026-11-19", CVD_DAILY)):
        (mirror / "clamav" / day).mkdir(parents=True)
        (mirror / "clamav" / day / "daily.cvd").write_bytes(data)
    return mirror


def test_mirror_stages_pinned_files_without_the_network(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mirror = _mirror(tmp_path)
    monkeypatch.setattr(fa, "_request", _no_http)
    rc = run_fetch(tmp_path, "--profile", "minimal", "--mirror", str(mirror))
    assert rc == 0
    assert (tmp_path / "assets" / "files" / "yara" / "r.yar").read_bytes() == RULES
    assert (mirror / "pins" / "rules" / "r").read_bytes() == RULES  # the archive is untouched


def test_bad_archived_copy_is_left_alone_and_downloaded_instead(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    mirror = _mirror(tmp_path)
    (mirror / "pins" / "rules" / "r").write_bytes(b"bit rot")
    fetched: list[str] = []

    def fake_download(entry: dict[str, Any], cache: fa.Cache, key: Any, cvd: Any = None) -> Any:
        fetched.append(entry["id"])
        cache.blob(sha(RULES)).write_bytes(RULES)
        return cache.blob(sha(RULES)), sha(RULES)

    monkeypatch.setattr(fa, "download", fake_download)
    assert run_fetch(tmp_path, "--profile", "minimal", "--mirror", str(mirror)) == 0
    assert fetched == ["rules"]
    assert (mirror / "pins" / "rules" / "r").read_bytes() == b"bit rot"  # never deleted
    assert (tmp_path / "assets" / "files" / "yara" / "r.yar").read_bytes() == RULES


def test_clamav_falls_back_to_the_newest_archived_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log = _fake_cvd(tmp_path, monkeypatch)
    monkeypatch.setenv("FAKE_CVD_FAIL", "1")
    monkeypatch.setattr(fa, "_request", _no_http)
    mirror = _mirror(tmp_path)
    m = _clamav_manifest()
    m["files"] = [f for f in m["files"] if f["id"] == "clamav_daily"]
    m["profiles"]["default"]["files"] = ["clamav_daily"]
    mpath = tmp_path / "manifest.json"
    mpath.write_text(json.dumps(m), encoding="utf-8")
    (tmp_path / "assets").mkdir()
    rc = fa.main(["--assets", str(tmp_path / "assets"), "--manifest", str(mpath), "--cache",
                  str(tmp_path / "cache"), "--yes", "--profile", "default",
                  "--mirror", str(mirror)])  # fmt: skip
    assert rc == 0
    assert "update -c" in log.read_text(encoding="utf-8")  # cvdupdate was tried first
    staged = tmp_path / "assets" / "files" / "hashsets" / "clamav" / "daily.cvd"
    assert staged.read_bytes() == CVD_DAILY  # 2026-11-19, not 2026-11-01


def test_mirror_must_be_an_archive(tmp_path: Path) -> None:
    (tmp_path / "not-an-archive").mkdir()
    assert (
        run_fetch(tmp_path, "--profile", "minimal", "--mirror", str(tmp_path / "not-an-archive"))
        == 2
    )
