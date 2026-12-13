# AIRLOCK developer contract

AIRLOCK: **A**ir-gapped, **I**solated, **R**ead-only, **L**ocked-down, **O**ffline **C**ase **K**it.

This file fixes the names, paths, formats, and interfaces that every part of the
repository shares. `docs/build-plan.md` says *what* to build; this file says
*how the parts fit*. If you need to change something here, change it here first
and record why in `docs/decision-log.md`.

## 1. Repository layout

```
airlock/
  make-usb.sh                      one-command Linux builder (Milestone 2A)
  deploy/                          deployment files for make-usb.sh --deploy (section 6a)
  packer/                          Packer template + autoinstall (Milestone 1)
  ansible/
    ansible.cfg
    site.yml                       every role, hardening re-applied last
    group_vars/all/main.yml        feature flags and tunables
    group_vars/all/pins.yml        every external download (section 5)
    group_vars/all/ai_models.yml   model tiers (references pins.yml keys)
    group_vars/all/profiles.yml    staging profiles (section 6)
    roles/<role>/                  one control per task file
    roles/session_tools/files/bin/     on-image commands (installed to /usr/local/bin)
    roles/session_tools/files/pylib/   on-image Python packages (installed to /opt/airlock/lib/python)
  scripts/                         host-side tools (build, flash, fetch, manifest, lint)
  tests/
    unit/                          pytest, runs anywhere (no root, no VM)
    functional/                    bash test_*.sh, run on a Linux host; may need root + loop devices
    goss/                          goss files, run inside the booted image
    vm/                            scripts run inside the QEMU guest by tests/run-qemu-tests.sh
    fixtures/                      scripts that build fixtures + small committed fixture images
  validation/                      validation suite (Milestone 4F)
  docs/                            user and developer docs
  .github/workflows/               lint.yml, build.yml, release.yml
```

Deviation from the plan's paths, recorded in the decision log: the plan writes
`forensic-analyze/x.py` and `evidence-report/x.py`. Python cannot import
hyphenated packages, so these live at
`ansible/roles/session_tools/files/pylib/forensic_analyze/x.py` and
`.../pylib/evidence_report/x.py`. Commands such as `forensic-provision` live in
`.../files/bin/`.

## 2. On-image paths

| Purpose | Path | Env override (tests) |
|---|---|---|
| Install prefix | `/opt/airlock` | `AIRLOCK_OPT_DIR` |
| Python packages | `/opt/airlock/lib/python` | (sys.path) |
| Repo copy used by provisioning | `/opt/airlock/repo` (ansible/ with `group_vars/all/profiles.yml`, docs/, tests/goss) | `AIRLOCK_REPO_DIR` |
| Commands | `/usr/local/bin/<name>` | `PATH` |
| Config | `/etc/airlock/` (`airlock.conf.json`, `screen-thresholds.json`, `hashsets.json`, `manifest-signing.pub.pem`, `build-info.json`) | `AIRLOCK_ETC_DIR` |
| Hash-set config | `/etc/airlock/hashsets.json` (written by the `tools_hashsets` role; read by `airlock_hashsets.config`: `clamav_dir`, `nsrl_dirs`, `yara_dir`, `ssdeep_dir`, limits) | `AIRLOCK_ETC_DIR` |
| State | `/var/lib/airlock/` (`provision/`, `applied-assets.json`, `provision-manifest.json`, `manifest.json`, `case-hashsets/<id>/` with `hashes.sqlite` and `set.json`: imported case hash lists, `signing/<key id>/key.pem`: private output-signing keys, root only, folders 0700, key 0600) | `AIRLOCK_STATE_DIR` |
| Runtime state (tmpfs) | `/run/airlock/` (`rw-allow/<disk kernel name>` markers, section 8a; `ai-fallback.json`: the analyst's AI fallback for the boot, `choice` `cpu`, `integrated` or `off` and its `source`, mode 0644, read by `airlock_ai.serve`, task 4I.3) | `AIRLOCK_RUN_DIR` |
| Opened-file scratch (tmpfs) | `/run/airlock/open/<finding>-<random>/` (task 4H.14; deleted when the viewer closes) | `AIRLOCK_OPEN_SCRATCH` |
| Base-image helpers | `/opt/airlock/libexec/` (`airlock-firstboot`, `airlock-partition-layout`, `airlock-install-bootloader`, `airlock-check-boot-chain`; role `base`) | |
| Session logs | `/var/log/forensic-session/` | `AIRLOCK_SESSION_DIR` |
| ASSETS partition mount | `/srv/airlock/assets` (exFAT, `ro,noexec,nosuid,nodev`) | `AIRLOCK_ASSETS_DIR` |
| OUTPUT partition mount | `/srv/airlock/output` (exFAT, `rw,noexec,nosuid,nodev,uid=analyst`) | `AIRLOCK_OUTPUT_DIR` |
| Parser sandbox user | `airlock-parse` (system user, no login, no home) | |
| Operator account | `analyst` (locked password, autologin, passwordless sudo) | |

`airlock_common.paths` is the only place that reads these env vars. Every Python
module gets paths from there (`opt_dir()`, `repo_dir()`, `etc_dir()`, `state_dir()`,
`session_dir()`, `assets_dir()`, `output_dir()`, `run_dir()`, `rw_allow_dir()` =
`run_dir() / "rw-allow"`). Bash helpers use the same variable names with the
same defaults.

## 3. Drive layout (GPT)

| # | Name / label | Type | Size (default var) | Notes |
|---|---|---|---|---|
| 1 | `BIOSBOOT` | EF02 BIOS boot | 1 MiB | `grub-install --target=i386-pc` |
| 2 | `EFI` | EF00, FAT32 | 512 MiB (`esp_size_mib`) | `EFI/BOOT/BOOTX64.EFI`, shim + grub, `--removable --no-nvram` |
| 3 | `ASSETS` | 0700 (basic data), exFAT | 20 GiB in the image (`assets_partition_gib`); on the drive, what the profile stages plus `assets_spare_gib` when that is more (`flash.sh --assets-gib N`) | staged by host fetcher; empty in every image. `--assets-gib` writes OUTPUT and root further on, rewrites the GPT keeping each partition's GUID, name and type, and makes ASSETS again, empty, with the image's label and volume serial (fstab mounts it by that UUID) |
| 4 | `OUTPUT` | 0700 (basic data), exFAT | 8 GiB in the image (`output_partition_gib`); on a drive with room, the rest of the drive after root | case output, readable on Windows. On a drive with room, first boot makes it again, empty, straight after root (same number, name and label; fstab gets the new UUID) |
| 5 | `AIRLOCK_ROOT` | 8300, ext4 | 14 GiB in the image (`root_image_gib`), grows on first boot | last in the image. First boot grows it to half of the space after its start (up to ARCHIVE or the drive's end), at least 64 GiB and at most 256 GiB, and OUTPUT takes the rest; root fills the space instead when OUTPUT would get under 16 GiB or under twice its old size, or the old OUTPUT holds files |
| 6 | `ARCHIVE` / label `AIRLOCK-ARC` | 0700 (basic data), exFAT | optional; N GiB at the end of the drive (`flash.sh --archive-gib N`) | the drive builder's archive of pinned downloads (`scripts/archive_assets.py`); made after the image is written and verified; root grows only up to it; never mounted, renamed or formatted by the running system |

The raw image is about 43 GiB uncompressed (sparse, compresses to a
few GiB), which leaves room for the 8 GB headroom check in `flash.sh` on a 64 GB
drive. ASSETS is sized when the drive is written (task 4H.11): `make-usb.sh` passes
`flash.sh --assets-gib N`. A drive image may still be built with a larger ASSETS
(`build.sh --var assets_partition_gib=N`). fstab references partitions by UUID only. The boot disk is the disk that
holds `/`; every partition on it is exempt from the read-only udev rule.

## 4. Session log

* One file per session: `/var/log/forensic-session/<YYYYMMDDTHHMMSSZ>.log`,
  plus a symlink `current.log` pointing at it.
* `forensic-session-start` creates a new session. Any other helper appends to
  `current.log`; if none exists it creates one and logs `session_implicit`.
* One JSON object per line, sorted keys, UTF-8, `\n` line ends.
  Required keys: `ts` (UTC ISO 8601 with `Z`, microseconds), `event`
  (snake_case), `tool` (command name), `pid`. Other keys are event fields.
* Python: `airlock_common.sessionlog.log_event(tool, event, **fields)`.
  Bash: `airlock_log <tool> <event> [key=value ...]` from
  `/opt/airlock/lib/airlock-log.sh` (source:
  `ansible/roles/session_tools/files/lib/airlock-log.sh`), which calls the
  Python logger so escaping is correct. The library runs
  `python3 -m airlock_common.sessionlog` with `${AIRLOCK_PYLIB:-${AIRLOCK_OPT_DIR:-/opt/airlock}/lib/python}`
  on `PYTHONPATH`.
* Bash helpers find the library in this order (as `airlock-setro` does): `AIRLOCK_LOG_LIB`
  (full path of `airlock-log.sh`; tests set it to the repo copy), then
  `${AIRLOCK_PYLIB%/python}/airlock-log.sh` when `AIRLOCK_PYLIB` is set, then
  `${AIRLOCK_OPT_DIR:-/opt/airlock}/lib/airlock-log.sh`. The first readable one wins. On the
  image the second and third are the same file. In the repository layout the second does not
  resolve (`AIRLOCK_PYLIB` is `.../files/pylib`, the library is `.../files/lib/airlock-log.sh`),
  so tests set `AIRLOCK_LOG_LIB`. If none is readable (early boot), the helper writes to the
  system journal (`logger`) instead.

## 5. Pins (`ansible/group_vars/all/pins.yml`)

Every file downloaded at build or staging time has one entry under `pins:`:

```yaml
pins:
  ubuntu_server_iso:            # key = stable asset id, snake_case
    url: https://releases.ubuntu.com/24.04/ubuntu-24.04.5-live-server-amd64.iso
    version: "24.04.5"
    sha256: "97f3...f5"          # 64 hex chars, or null = NOT YET PINNED
    size: null                  # bytes if known
    stage: build                # build | image | assets
    target: null                # for stage=assets: path under the ASSETS root
    profiles: [build]           # which profiles need it (section 6)
    verify: sha256              # sha256 | vendor_signature | trusted_at_staging
    license: "Ubuntu (various, redistributable)"
    notes: ""
```

* `stage: build`: fetched by `scripts/build.sh` / Packer on the build host.
* `stage: image`: fetched during the Packer build by an Ansible role and baked
  into the base image (redistributable only).
* `stage: assets`: never fetched by the image. Staged onto ASSETS by
  `scripts/fetch-assets.{sh,ps1}`, installed or used in place offline by
  `forensic-provision`.
* `sha256: null` means the hash could not be computed when the entry was
  written (host unreachable from the authoring environment). Fetchers and
  roles **refuse** null-hash files unless `verify` is `vendor_signature` or
  `trusted_at_staging`. `scripts/check-pins.py` lists them; the release
  workflow fails if any remain.
* `verify: vendor_signature` files are ClamAV databases. The fetchers get them
  only by running Cisco's cvdupdate (pinned in
  `scripts/cvdupdate-requirements.txt`, installed into a venv in the download
  cache) and take the file named by the last part of `url` from its database
  folder; they never request `url` over HTTP, not even for its size.
  `AIRLOCK_CVD_COMMAND` replaces the `cvd` command in tests.
* Ansible roles fetch with `ansible.builtin.get_url` and
  `checksum: "sha256:{{ pins.<id>.sha256 }}"` and must fail when the hash is null.

## 6. Profiles, manifest, and staged assets

* Profiles live in `ansible/group_vars/all/profiles.yml` under `profiles:`.
  Each profile: `description`, `features` (booleans and lists, see below), and
  is resolved to asset ids by `scripts/gen-manifest.py`.
  Features: `ai_tiers` (list of `tier0`..`tier4`), `nsrl` (bool, default
  false; when on, provisioning puts NSRL on root if it has room for it plus 16 GiB, else on
  OUTPUT, and refuses when neither has), `autopsy`, `sift`, `malwarebazaar`,
  `clamav`, `yara`, `eztools`, `classifiers`, `whisper`, `nvidia_proprietary`.
  Profiles shipped: `default` (tier0..tier2, NSRL off), `minimal`
  (no AI, no NSRL), `full` (all tiers, NSRL on), `ci` (tiny, test-only assets).
* `scripts/gen-manifest.py` writes `assets/manifest.json`:
  `{"schema": 1, "release": "<git describe>", "files": [{"id", "url",
  "version", "size", "sha256", "target", "profiles", "verify", "license"}],
  "profiles": {"<name>": {"description", "features", "files": [ids]}}}`
  with sorted keys and files sorted by id.
* The release workflow signs it: `manifest.json.sig` is a raw Ed25519
  signature made with `openssl pkeyutl -sign -rawin`. The public key is
  baked into the image at `/etc/airlock/manifest-signing.pub.pem`; the trusted
  manifest is baked at `/var/lib/airlock/manifest.json`. A newer manifest
  found on ASSETS is accepted only if its signature verifies against the baked
  key (`openssl pkeyutl -verify -pubin -rawin`).
* ASSETS partition layout written by the fetchers:
  ```
  ASSETS/
    manifest.json  manifest.json.sig     (copied from the release or build the user fetched for)
    profile.json                         (what the user chose, see below)
    files/<target>                       (target path from pins.yml)
  ```
* `profile.json`: `{"schema": 1, "profile": "default", "features": {...},
  "staged_at": "<UTC>", "fetcher": "fetch-assets.sh <version>",
  "files": [{"id", "sha256", "target", "verify", "staged_at"}],
  "skipped": [{"id", "reason"}],
  "case_defaults": {"examiner": "", "agency": "", "case_id_prefix": ""}}`.
  The abuse.ch key is **never** written to the drive.

## 6a. Deployment files

* A deployment file (task 4H.10) is YAML read by `scripts/deploy_file.py`; `make-usb.sh
  --deploy FILE` takes it in place of `--profile`. `deploy/reference.yml` is the example,
  described by capacity only; `deploy/README.md` explains the keys.
* Keys: `schema` (`1`), `name` (`[a-z0-9][a-z0-9-]{0,39}`), `description` (one line),
  `profile` (a shipped profile of section 6, default `default`), `features` (overrides of
  that profile's features, same keys and kinds as section 6), `drive` (`min_size_gb`,
  `assets_gib`, `archive_gib`, `keep_archive`, `headroom_gb`; whole numbers in fixed
  ranges, `keep_archive` true/false and not with `archive_gib`; `assets_gib` is the least
  ASSETS size on the drive), `case_defaults`
  (`examiner`, `agency`, `case_id_prefix`; one line of at most 120 characters each). Any
  other key, at any level, is refused (fail closed), so a file meant to be shared cannot
  carry a key, token or drive serial.
* make-usb.sh turns it into: a profile file for the fetcher named `deploy-<name>` that
  lists its files (the base profile's tags, `all`, one `ai_<tier>` per tier and every
  feature that is on, as `gen-manifest.py` resolves profiles), `--assets-gib N` (the larger
  of `assets_gib` and the staged files plus `assets_spare_gib`, when more than the image's
  ASSETS), `--archive-gib N` or `--keep-archive` and `--headroom-gb` for `flash.sh`, the
  case defaults for the fetcher, and a refusal of a drive below `min_size_gb`. The image
  is the same for every deployment.
* A deployment file names no drive and holds no secret. Each drive makes its own
  run-signing key the first time it signs a run (section 2; `forensic_analyze.signing`),
  so drives made from one file sign with different keys; drives are duplicated by writing
  them, never by copying a used drive.

## 7. Python rules (on-image code)

* Python 3.12 syntax (Ubuntu 24.04). Standard library only. Type hints.
  `ruff` clean with the repo's `pyproject.toml`.
* `subprocess` with argument lists only; never `shell=True`. Use
  `airlock_common.proc.run(argv, ...)`, which logs the command line.
* JSON written with `airlock_common.jsonio.dump_json` / `dumps_line` (sorted
  keys, UTF-8, `ensure_ascii=False`).
* Hashing via `airlock_common.hashing` (`hash_file(path, algos=("sha256","md5"))`,
  `hash_device(...)` reading in 4 MiB blocks with `O_RDONLY`).
* Device discovery via `airlock_common.devices` (`lsblk -J -b -O` parsing,
  `boot_disk()`, `is_readonly(dev)`).
* Prompts via `airlock_common.ui` (whiptail if present and stdin is a TTY,
  else plain `input()`); every prompt has a CLI flag and `--yes`.
* Evidence-derived text (filenames, document text, transcripts) is data. Never
  pass it through a shell, never format it into a model instruction outside
  the delimited data block of `evidence_report.inputs`.
* Every command exits non-zero on failure and prints one line saying what
  failed, then what to do next.

## 8. forensic-analyze module API

Defined in `pylib/forensic_analyze/api.py`. Summary:

```python
class Module:  # one per file in forensic_analyze/modules/
    name: str  # "inventory"; matches the file name
    title: str  # "File inventory"
    fs_types: frozenset[str] | None  # e.g. frozenset({"ntfs"}); None = any filesystem
    order: int  # fixed run order (lower first)

    def run(self, ctx: ModuleContext) -> ModuleResult: ...
```

`ModuleContext` gives a module: `run_id`, `target` (`Target`: `path` to a
read-only device or image, `kind` `device|image`, `sha256`, `volumes`
list of `Volume(index, offset_bytes, size_bytes, fs_type, label, bitlocker, role,
role_markers)`; `role` is `windows_system`, `linux_system`, `macos_system`, `storage` or
`unknown`, decided from marker files by `fsdetect.volume_role`, task 4I.23),
`workdir` (module scratch dir under the run folder), `options` (preset,
mode, thresholds, flags; `describe_pictures` `sample|all`, task 4M.7, section 8a;
`memory_only` and `memory_spill`, task 4I.18: a module that copies files
out of the target puts them in a tmpfs mounted over its pending folder with
`forensic_analyze.memonly.ram_folder`, keeps none, and treats a file over
`memonly.per_file_bytes` as `memory_spill` says: `temp` (a copy on the output drive deleted after
its analysis) or `skip` (a `<kind>_not_analysed` row)), `emit(row: dict) -> None` (validated against
`schema.json`; `run_id`, `evidence_id`, `evidence_sha256` filled in),
`tool(argv, *, sandbox=True, timeout=None, stdout_path=None, memory_bytes=None,
extra_ro=(), redact=(), devices=(), file_bytes=None, watch=None, ram_bytes=0) ->
CompletedProcess` (text
output; logged into `run.json` with tool version; does not raise on a non-zero exit, raises
`airlock_common.proc.ToolError` only when the tool is missing, breaks its time limit or is
stopped by `watch`; `file_bytes` is the largest file the tool may write: a write past it
fails and the tool goes on; `watch` is called about twice a second while the tool runs and
stops it by returning false; `ram_bytes` (task 4M.3) is the size of a memory-backed folder the
tool writes into, `memonly.ram_bytes(path)`: the tool's memory group may hold that much more,
its own memory limit stays),
`log(event, **fields)`, `tool_version(name) -> str`, and `progress(done, total, unit)` (task
4I.15: how far the step is; the runner prints it at most every 30 seconds with the time left,
keeps the latest in `<run>/logs/progress.json`, and prints a heartbeat after 5 minutes with
nothing said; a module that loops over files calls it after each batch; the runner reports its own whole-drive reads, the hash, the copy and the copy's check, in bytes with the speed, task 4J.1).

Sandboxed tools run with no network (not even loopback), the run folder read-only, only
`modules/<name>/` writable (create any sub-folder a tool writes into with
`extract.tool_dir(ctx, path)`), and `target.path` a kernel read-only loop device. `devices`
adds device nodes for one call only (a GPU render node). Each call has a time limit, a memory
limit (the memory group, and the address space except for runtimes that reserve it up front)
and a processor-time backstop of the time limit plus 60 seconds for every processor (task
4M.1); `airlock_common.proc.exit_text` names the limit that ended a tool. A module that talks to the local
`llama-server` passes `sandbox=False` for that call.

Module conventions the runner relies on: exported copies go in `modules/<name>/export/`
(or `exports/`, `carved/`), NTFS system files in `<run>/extract/` (the purge option removes
exactly these); a module that used a model calls `ctx.log("model_used", model_id=...,
model_sha256=..., prompt_sha256=..., threshold=...)`, which the runner copies into
`run.json` `models`. Rows with `derivation: ai_generated` must carry `model_sha256` and
`prompt_sha256`. Required strings are never empty (use `"unknown"`); `source_record` is a
path relative to the run folder with an optional `#locator`.

`ModuleResult(status: "ok"|"skipped"|"failed", reason: str = "", counts: dict, details: dict =
{})`. `counts` holds integers; `details` (optional, JSON types only) is copied to the module's
record in `run.json` as `details` when it is not empty.

Modules emit rows **in a deterministic order** (sort before emitting). Rows go
to `<run>/modules/<name>/findings.part.jsonl`. When every module is done the
runner merges the parts in module `order`, assigns `finding_id` `F-000001`
onwards, and writes `findings.jsonl`. A `<run>/modules/<name>/.done` marker
makes a module skip on resume.

## 8a. Cross-package interfaces (fixed; implement exactly these names)

* **Command wrappers** (`files/bin/<cmd>` written in Python):
  ```python
  #!/usr/bin/python3
  import os, sys

  sys.path.insert(0, os.environ.get("AIRLOCK_PYLIB", "/opt/airlock/lib/python"))
  from forensic_analyze.cli import main

  raise SystemExit(main())
  ```
  Bash commands find `airlock-log.sh` in the order given in section 4 (`AIRLOCK_LOG_LIB`, then
  `${AIRLOCK_PYLIB%/python}/airlock-log.sh`, then `${AIRLOCK_OPT_DIR:-/opt/airlock}/lib/airlock-log.sh`).
  Tests set `AIRLOCK_PYLIB` to the repo's `pylib` and `AIRLOCK_LOG_LIB` to the repo's
  `files/lib/airlock-log.sh`, because `${AIRLOCK_PYLIB%/python}` does not reach it in the
  repository layout.
* **Installation**: the `session_tools` role copies *everything* in `files/bin/` to
  `/usr/local/bin/` (mode 0755), `files/pylib/` to `/opt/airlock/lib/python/` (0644),
  everything in `files/etc/` to `/etc/airlock/` (0644, root-owned; for example
  `screen-thresholds.json`), and `files/lib/airlock-log.sh` to `/opt/airlock/lib/` (0644).
  Other packages only drop files there; they do not edit the role. Desktop launchers in
  `files/desktop/` (`airlock-session-start.desktop`, `airlock-forensic-analyze.desktop`) go to
  `/usr/share/applications/` (0644) from a list in `tasks/desktop_launchers.yml`; a new launcher
  is added to that list. `airlock-session-start.desktop` is also the analyst's login autostart
  entry.
* **Devices**: `airlock_common.devices` (`lsblk()`, `boot_disk()`,
  `attached_disks()`, `is_readonly()`; `AIRLOCK_LSBLK_JSON` fixture override).
* **Read-only policy and output unlock**: `airlock-setro` (harden_storage role, run by the
  udev rule with the kernel name, and `--all` / `--check`) sets every `sd*`, `nvme*`,
  `mmcblk*`, `vd*` device read-only except the disk holding `/`, and leaves alone a disk and
  its partitions only while `$AIRLOCK_RUN_DIR/rw-allow/<whole-disk kernel name>` (default
  `/run/airlock/rw-allow/`) holds an `identity_sha256` matching the drive that has that name
  now: the SHA-256 of its sysfs `diskseq`, `wwid`, `serial` and `size`
  (`airlock_session.unlock.drive_identity()`; airlock-setro computes the same hash). A missing,
  mismatched, symlinked, partition-named or identity-less marker is logged and deleted, and the
  device is set read-only. `evidence-unlock-output` writes the marker before `blockdev --setrw`,
  removes it again if the drive stays read-only, and refuses a drive with no identity; `--lock`
  removes it before `blockdev --setro`; the udev rule's `ACTION=="remove"` line runs
  `airlock-setro --forget <name>`. `diskseq` changes on every attach, so a re-plugged drive
  starts read-only, and the markers are in tmpfs, so a reboot re-locks every drive. Python
  checks a marker with `airlock_session.unlock.marker_valid()` (session start uses it) and
  reaches the folder through `airlock_common.paths.rw_allow_dir()`.
* **Evidence mount**: `evidence-mount` attaches one kernel read-only loop device per filesystem
  (`losetup --read-only --find --show`, plus `--offset`/`--sizelimit` for a partition; offsets from `sfdisk -J`,
  filesystem type from `blkid -p`), never `losetup -r -P` (partition scanning depends on udev
  and the kernel; decision log). The loop device exposes only the filesystem being mounted.
* **Assets** (`airlock_common/assets.py`, owned by the assets package):
  `load_manifest() -> dict` (baked, or a newer signed one from ASSETS),
  `load_manifest_info() -> ManifestInfo` (`manifest`, `source` `"baked"|"assets"`, `path`,
  `sha256`, `release`, `notes: list[tuple[str, str]]`; raises `AssetError` when there is no
  trusted manifest),
  `verify_signature(manifest_path, sig_path, pubkey_path) -> bool`,
  `verify_staged(*, deep: bool = True, for_apply: bool = False) -> AssetReport` where
  `AssetReport` has `ok: bool`, `checked: list[str]`, `problems: list[tuple[str, str]]` (asset
  id, reason), `disabled_features: list[str]`, `deep`, `profile`, `features`,
  `manifest_source`, `manifest_release`, `manifest_sha256`, `verified` (asset id to the record
  that was checked), `to_dict()` and `summary()`. `deep=False` checks presence and size only.
  Daily-changing files (`verify: vendor_signature | trusted_at_staging`) are checked against the
  hash recorded at the last apply in `/var/lib/airlock/applied-assets.json`; `for_apply=True`
  (provisioning and import) checks them against the hash in `profile.json` instead.
  `asset_path(asset_id) -> Path | None` returns the on-ASSETS path of an applied file (cheap
  size check against `applied-assets.json`).
  `log_report(report, tool) -> None` writes one `assets_verified` session-log event with every
  checked file's SHA-256. The variables provisioning passes to the roles are listed in
  `docs/assets.md`.
* **Findings** (`forensic_analyze/findings.py`, owned by the findings package):
  `FindingsWriter(part_path, *, run_id, evidence_id, evidence_sha256, module, append=False)`
  (`append=True` adds to the part's rows instead of starting it again: only a follow-up
  module, one with the class attribute `appends = True`, is given such a writer) with
  `.emit(row: dict) -> None` (validates with `validate_row`, raises `SchemaError`),
  `.count`, `.close()`; `validate_row(row, *, part=False) -> list[str]` (error strings;
  `part=True` checks a part-file row, which has no `finding_id`);
  `merge_parts(run_dir, module_order, *, evidence_sha256="") -> Path` (writes `findings.jsonl`,
  assigns `finding_id` F-000001.. in module order, returns its path; byte-deterministic; a
  non-empty `evidence_sha256` replaces `api.EVIDENCE_HASH_PENDING`, 64 zeros, the value part
  rows carry while a drive read directly is still to be hashed).
  `merge(run_dir, module_order, *, evidence_sha256="") -> MergeResult(path, sha256, count,
  per_module)` does the same and returns the file hash for `run.json`. `finding_id` matches `^F-[0-9]{6,}$`.
  Schema file: `forensic_analyze/schema.json` (JSON Schema draft 2020-12 subset, checked by
  the stdlib validator in `findings.py`).
* **Exports**: `export_sqlite.build(run_dir) -> Path` (`case.sqlite`, table
  `findings` with one column per schema field, views `v_timeline`, `v_deleted`,
  `v_recycle_bin`, `v_media`, `v_hash_hits`, `v_flags`, `v_disagreements`, `v_accounts` (task
  4I.24: account, computer and owner rows; 4I.25: `account_clue` rows), `v_activity` (task
  4I.26: device history and per-account activity), tables `case_accounts`, `case_runs`,
  `case_clues`, `case_devices`, `case_volume_links` (tasks 4I.25, 4I.26:
  `case_accounts.build(run_dir)` over this run and every other run of the case whose signed
  list verifies for `findings.jsonl` and `run.json`, `signing.verify_files(run_dir, names)`),
  table `recycle_carved_matches` (task 4I.29: `recycle_match.matches`, from `findings` only),
  and table `files`
  with its view `v_files`: one row per listed file, filled at export by SQL over `findings`
  only (task 4H.3; columns in `docs/schema.md`), table `texts` {text_id, finding_id, path,
  kind (`document_text`, `ai_audio_transcript`, `ai_document_ocr`), text} with the FTS5 index
  `texts_fts` over it (task 4L.3, `forensic_analyze.textindex`: each text read whole from the
  file its row's `source_record` names under `modules/`, else the row's `text`; at most 8 MiB
  each and 512 MiB in all, the rest counted in `export_info` `texts_left_out`; `texts_fts`
  `unavailable: ...` in `export_info` when SQLite has no FTS5). Reports read the `findings`
  views (`evidence_report.inputs.VIEWS`) and the case tables, not `v_files`);
  `export_csv.build(run_dir) -> Path`; `export_bodyfile.build(run_dir) -> Path`.
* **Module registry** (`forensic_analyze/modules/__init__.py`, owned by the core package):
  `all_modules() -> list[Module]` imports every `modules/*.py` that defines `MODULE`,
  sorted by `order`. Module names and orders: `inventory` 10, `recycle_bin` 20,
  `deletion_history` 30, `users` 40, `malware` 50, `images` 60, `video` 70,
  `audio` 80, `documents` 90, `timeline` 100, `carve` 110.
* **Presets** (`forensic_analyze/presets.py`): `quick` = inventory, recycle_bin,
  deletion_history, malware; `standard` = quick + users, images, video, audio,
  documents, timeline; `full` = the standard modules, with `deletion_history` also searching
  unallocated space for old USN records; `custom` = a checklist (which never offers `carve`).
* **Carving is its own choice** (`presets.CARVE_LEVELS`: `no`, `index`, `chosen`, `all`; tasks
  4H.4, 4H.6), in no preset:
  flag `--carve-level`, run config key `carve` (default `no`), copied to `run.json`
  `plan.carve` and to the module option `carve`. Level `chosen` also takes the kinds of find
  to keep (`presets.CARVE_FAMILIES`): flag `--carve-pick a,b`, run config key and module
  option `carve_pick` (a list), `run.json` `plan.carve_pick`; the level without a kind is a
  usage error, and an empty answer in the wizard means `index`. The `carve` module is planned only when the
  level is not `no`. Before the run the wizard measures the unallocated space
  (`forensic_analyze/carveplan.py`: the NTFS allocation map, else the whole volume) and
  refuses a level the output drive has no room for
  (`presets.carve_estimate`). A run config written before this key existed means `all` when
  its preset was `full` or its module list named `carve`.
* **Carving works on the read-only target itself** (task 4H.5): no copy of the unallocated
  space is made on the output drive. `extract.volume_source(ctx, volume)` hands one volume to a
  tool that takes a device and no offset: as root a kernel read-only loop device over the
  volume's bytes (`sandbox.open_volume`; read-only flag checked, group of the evidence device,
  detached afterwards), passed to the tool with `ctx.tool(..., devices=...)`; without root the
  target path, for a volume at byte 0 only. The carver is asked for free space only, and its
  own log says per volume whether it could: `run.json` gets, in the `carve` module's `details`,
  `duplicates` (`dropped` or `not_checked`) and `volumes`: a list of `{index, fs_type, method:
  "in_place"|"copy", method_reason, scope: "free_space"|"whole_volume"|"unallocated_copy"|
  "skipped", allocation_map_read_by_carver}`. Method `copy` (the earlier way: `blkls` into
  `modules/carve/export/`, deleted when the volume is done) is used only where the carver
  cannot read the target: an E01 image, or a volume at an offset in a run that is not root.
  A find whose SHA-256 is in the hash triage's batch files (`modules/malware/triage/`) is
  deleted, counted (`dropped_in_inventory`) and listed in `modules/carve/dropped.jsonl`.
  `carved.jsonl` lines also carry `carve_method`, `sector_ranges` and `partial`; a find made
  of more than one run of sectors has `partial: true` and its `carved_file` row the label
  `partial`. The room carving needs is a fifth of the space searched plus 1 GiB, plus the
  copy where the method is `copy` (`presets.carve_estimate(level, bytes, copied_bytes)`).
* **Carve levels `index` and `chosen`** (task 4H.6) list every find and keep none, or only the
  picked kinds. The carver runs as for `all`, but may write at most
  `presets.CARVE_INDEX_FILE_CAP` (1 GiB) per find, and while it runs each find it reports
  (`report.xml`, one `<fileobject>` per find as it is closed) is hashed and deleted. If what
  waits in `modules/carve/carved/v<N>/` ever passes `presets.CARVE_INDEX_SCRATCH_BYTES`
  (4 GiB) the carver is stopped, the folder emptied and the volume gets a `carve_failed` row
  and no entries (fail closed). The room needed is that budget plus 1 GiB whatever the
  drive's size (`chosen`: plus a fifth of the space searched). A find cut at the size limit
  is hashed from its sectors on the read-only source. `modules/carve/carve-index.jsonl` has
  one object per find that is not an inventory duplicate: `{id: "v<volume>-<first sector>",
  source_volume, carve_method, name, type, family, offset_bytes, size_bytes, sector_size,
  sector_ranges, partial, sha256, md5, over_size_limit, hashed_from:
  "carved_file"|"source", kept}`; each has a `carved_index_entry` row (`source_record`
  `modules/carve/carve-index.jsonl#id=<id>`, no `path`). A kept find is written by AIRLOCK
  from the recorded sectors, cut to the recorded size, to
  `modules/carve/carved/v<N>/chosen/<id>.<type>`, and kept only when its SHA-256 equals the
  recorded one (else deleted, with a `carve_failed` row); it then is a carved file like any
  other (`carved_file` row, `carved.jsonl` line with `carve_id`, screening). `run.json`
  `details` of the module gets `level`, `index: {entries, file, file_limit_bytes,
  scratch_budget_bytes}`, `picked`, and per volume `scratch_peak_bytes`.
* **Carving as a follow-up** (task 4H.7): `forensic-analyze --carve RUN_DIR [--carve-level
  index|chosen|all] [--carve-pick a,b] [--carve-id ID[,ID]] [--force]` on a run whose status
  is `complete`, with its target attached. A run with no `ok` carve module is carved at the
  level given (the `carve` module, `carve.MODULE`); a run carved at `index` or `chosen` has
  finds of its `carve-index.jsonl` kept, named by kind (`--carve-pick`) or by entry id
  (`--carve-id`, module option `carve_ids`), through `carve.MORE` (`CarveMore`, `appends =
  True`): the carver does not run again, each find is written from its recorded sectors and
  kept only when its SHA-256 equals the recorded one, new kept files are screened, and an
  entry whose `carve_method` is `copy` gets a `carve_failed` row (its sectors cannot be read
  again). A run carved at `all` has nothing to add. Order, fail closed: (1)
  `signing.check_before_resign` with no file excused (refused unless `--force`); (2) the
  target is resolved and must be read-only; (3) it must be the run's target: same size and
  serial as `run.json` `target`, and the same `target.sample` (`{bytes_each_end, sha256}`:
  SHA-256 over the first and the last MiB, recorded by every run from this task on); a run
  with no sample is checked by the target's whole SHA-256 against `hashes`; a copy-first run
  by the SHA-256 of its image files against `image.files_sha256`. Nothing in the run folder
  is written before all three pass. After that the follow-up is recorded whatever happens:
  `run.json` `followups[]` gets `{number, kind: "carve", started_utc, finished_utc, argv,
  carve_before, level, pick, ids, forced, target_check, status: ok|failed, error, module,
  thresholds, case_hashsets, write_requests, write_requests_copy}`; a device is traced for
  the follow-up (`logs/blktrace-followup-<n>`), and write requests set `integrity.ok` false.
  The volumes found must equal the recorded ones (index, offset, size, file system, label and
  BitLocker; a `role` a run recorded before task 4I.23 lacks does not count). Rows are added after the earlier ones
  (`carve` has the highest module order), so every earlier `finding_id` stays; exports, the
  summary and the report are made again, and the run is signed through `signing.resign`
  (reason `carving follow-up <n>`). `status` stays `complete` and `config` is unchanged.
* **Which pictures are described, and descriptions on request** (task 4M.7). Every picture
  is screened. The `images` module (`MediaModule.sampled = True`) describes every flagged
  picture that may be described and, of the cleared ones, a sample: with `N` pictures
  selected and a sample size `S` (`describe.sample_pictures` in the AI config
  `ai-tiers.json`, default 1000; `airlock_ai.config.sample_pictures()`), a cleared picture is
  described when `N <= S` or `media.sample_rank(ref) * N < S`, where `ref` is
  `v<volume_index>:<inode>` and the rank is the first 8 bytes of SHA-256(`ref`) as a
  big-endian number over 2^64 (`media.in_sample`): fixed for a drive, and a larger sample
  holds a smaller one. The run setting `describe_pictures` (`RunConfig`, `run.json`
  `config`, `--describe-pictures sample|all`, default `sample`; no wizard question)
  describes every cleared picture when `all`. A step that left cleared pictures without a
  description counts them in `counts.describe_on_request` and emits one row
  (`artifact_type` `ai_describe_sample`, `derivation` `observed`, no `path`) that says how
  many, names the menu entry and the command, and says each was screened. The model server
  is started with `--image-max-tokens <llama.image_max_tokens>` (AI config, default 1024; 0
  leaves the model's own limit) when the tier has a picture part.
  `forensic-analyze --describe-more [RUN_DIR] [--describe-count N] [--describe-folder
  FOLDER] [--force]` describes more of them on a run whose status is `complete` and whose
  `images` module is `ok`, with its target attached. Without `RUN_DIR` it is the menu
  (`forensic_analyze.describemore.choose`: the run, then the next sample-size batch, a
  number, a folder or all, then a confirmation). The pictures waiting are found from the
  rows (`images.undescribed(run_dir, folder)`): refs with a `screen_nudity` row in the part
  files of `images` and `describe_more`, less those with an `ai_image`, `model_declined`,
  `ai_description_withheld`, `screen_error`, `image_export_error` or `image_not_analysed`
  row or a `sensitive_flag`; `FOLDER` is a path prefix by whole components, compared
  case-folded; `N` takes the next ones in sample order (`images.first_in_order`); neither
  means all. The step is `describe_more` (`images.MORE`, `DescribeMore`, `appends = True`,
  order 120, the highest; not in the module registry, `KNOWN_ORDER` or `KNOWN_TITLES`, so
  no run or profile can name it). Each picture is copied out of the target read-only again,
  screened (the run's saved screening result when it has one) and described only when
  cleared; a picture that is no longer cleared gets its new screening rows and is not
  described; no copy is kept. With no local model the step fails. The checks and their
  order are those of carving as a follow-up (`check_before_resign`, read-only target, same
  target), and nothing in the run folder is written before they pass; refusals start
  "Nothing was described". `run.json` `followups[]` gets `{number, kind: "describe",
  started_utc, finished_utc, argv, count, folder, waiting, left, stopped_early, forced,
  target_check, status: ok|failed, error, module, thresholds, case_hashsets,
  write_requests, write_requests_copy}` (`waiting`: pictures the request covered; `left`:
  cleared pictures of the run still without a description afterwards). The `describe_more`
  module record is added to `modules` the first time and summed after that (`findings`,
  `counts`, `duration_s`), with `details.left`. A failed request keeps the part file as it
  was; one the analyst stops keeps the descriptions made. Rows are added after every
  earlier one, so each earlier `finding_id` stays; the run is signed through
  `signing.resign` (reason `describe-more follow-up <n>`). Because carve rows come before
  these rows, carving as a follow-up is refused once `describe_more` has findings. The
  results page shows how many cleared pictures still wait (`describemore.waiting(doc)`:
  `details.left`, else the `images` record's `counts.describe_on_request`).
* **Quick and full video screening, and the full pass on request** (task 4N.11). The run
  setting `video_screening` (`RunConfig`, `run.json` `config`, `--video-screening
  quick|full`, default `quick`; wizard step `videos`, between `copies` and `carve`) decides
  what the `video` module does. `full` is the screening of task 4B.7 with transcript and
  description. `quick` scores a sample of key frames: `ffmpeg -skip_frame nokey` with a
  frame kept when at least `max(video.frame_interval_s, duration / S)` seconds passed since
  the last kept one, `S` being `video.sample_frames` in the AI config `ai-tiers.json`
  (default 20, at least 1; `airlock_ai.config.sample_frames()`). The coverage of a sample
  is `sampled: true, complete: false`, so its verdict is `flagged` when a frame is flagged
  and `error` otherwise, never `clear` (fail closed), and it is not saved as a screening
  result. A sampled video with no flagged frame gets the rows `screen_sampled` and
  `screen_sampled_labels` (AI output, `sensitive_flag` null, so `--open` refuses it), its
  copy is deleted, and it is not transcribed or described; it is counted in
  `counts.sampled`, and one row (`artifact_type` `video_sample`, `derivation` `observed`,
  no `path`) says how many, names the menu entry and the command, and says none is
  cleared. A flagged sample is handled like any flagged video. Carved videos in a quick
  run are sampled and removed like the others.
  `forensic-analyze --video-more [RUN_DIR] [--video-count N] [--video-folder FOLDER]
  [--force]` screens sampled videos over their whole length on a run whose status is
  `complete` and whose `video` module is `ok`, with its target attached; without `RUN_DIR`
  it is the menu (`forensic_analyze.videomore.choose`). The videos waiting are found from
  the rows (`video.sampled_left(run_dir, folder)`): refs with a `screen_sampled` row in the
  `video` part file and no row in `describe_more`; carved videos are not among them.
  `FOLDER` and `N` work as for `--describe-more`. The rows go to the same on-request step,
  `describe_more` (`media.MORE_STEP`; class `video.VideoMore`), after every earlier row, so
  each earlier `finding_id` stays. Each video is copied out of the target read-only again,
  screened in full, and when cleared transcribed and described; no copy is kept. Checks,
  order and signing are those of `--describe-more` (reason `video-screening follow-up <n>`);
  refusals start "Nothing was screened". `run.json` `followups[]` gets the same record
  with `kind: "video"`; in the `describe_more` module record this request's counts carry
  the prefix `videos_` and `details.videos_left` holds the sampled videos still waiting
  (beside the picture follow-up's `details.left`). The results page shows that number
  (`videomore.waiting(doc)`: `details.videos_left`, else the `video` record's
  `counts.sampled`).
  Speech: `whisper_runner` transcribes with `vad_filter=True` (faster-whisper's bundled
  Silero VAD, default parameters), recorded in `prompts/whisper_settings.txt`, whose
  SHA-256 every transcript row carries. A transcript saved under the earlier settings
  (`prompts/whisper_settings_no_vad.txt`, `audio.EARLIER_SETTINGS`) is still reused for
  the same file and model, and its row carries the earlier settings' hash.
* **Opening the file of a finding** (task 4H.14, `forensic_analyze.opener`,
  `Run.open_file`): `forensic-analyze --open RUN_DIR --finding F-000123`, as root, for the
  sudo user's desktop. The file is found through `case.sqlite` `files` (the finding's
  `finding_ids`) and the inventory index (`inode`), or is the run's carved copy. Refused
  before anything is written: a file screening flagged (`sensitive_flag` 1; task 4H.15), a
  picture or video with no screening result, a file the run did not hash (`files` hashes,
  else the hash triage lists by path and size, used only when one file matches), a run that
  does not verify as it stands, and a target that is not the run's (the carving checks
  above). The copy is made with `icat` through the read-only evidence handle (write tracer
  on), into `<scratch>/<finding>-<random>/` (`AIRLOCK_OPEN_SCRATCH`, default
  `/run/airlock/open`, the analyst's, 0700) and checked against the run's SHA-256 (else MD5);
  a mismatch deletes it. `followups[]` gets `{number, kind: "open", started_utc,
  finished_utc, argv, by, finding_id, path, inode, carved_path, expected, copy,
  target_check, status: ok|hash_mismatch|failed, error, write_requests}` and the run is
  signed again (reason `open follow-up <n> (<finding>)`); merge, exports and report are
  not made again. The viewer, and before it any conversion (office to PDF with LibreOffice,
  PDF pages to pictures with `pdftoppm`, at most 50 pages), runs as the analyst in a
  transient unit: `PrivateNetwork`, `PrivateDevices`, `ProtectSystem=strict`,
  `ProtectHome=tmpfs`, `PrivateTmp`, `NoNewPrivileges`, `ReadWritePaths=` the scratch folder,
  `InaccessiblePaths=` OUTPUT, ASSETS, the state folder, `/media` and `/mnt`; never the
  desktop's session bus (the viewer gets a private one from `dbus-run-session` that can
  start no service). Viewers: eog (pictures, rendered pages), totem (audio, video),
  gnome-text-editor (text). The scratch folder is deleted when the viewer closes.
* **NTFS extraction helpers** (`forensic_analyze/extract.py`, owned by the NTFS
  modules package): `extract_system_file(ctx, volume, name) -> Path` for `$MFT`,
  `$UsnJrnl:$J`, `$LogFile`, `$Secure:$SDS` (cached under `<run>/extract/v<index>/`);
  `export_file(ctx, volume, inode, dest_dir) -> Path` (icat, read-only).
* **Inventory index**: the `inventory` module writes
  `<run>/modules/inventory/files.jsonl`, one sorted line per file:
  `{"volume_index", "inode", "path", "size_bytes", "allocated", "deleted",
  "mtime", "atime", "ctime", "crtime"}`. Media, malware, and users modules read
  it through `forensic_analyze.inventory_index.iter_files(run_dir, *, extensions=None)`.
* **AI helpers** (`pylib/airlock_ai/`, owned by the AI package): `probe.choose_tier()`,
  `screen.screen_paths(paths, out_csv, thresholds) -> list[ScreenResult]`,
  `describe.describe_paths(paths, out_csv, tier) -> list[DescribeResult]`. The
  CLI commands `ai-probe`, `ai-selftest`, `evidence-screen`, `evidence-describe` wrap them.
* **Hash triage** (`pylib/airlock_hashsets/`, owned by the hash-set package):
  `triage.triage_paths(paths, out_csv) -> list[TriageResult]`, wrapped by
  `evidence-triage-hash`. Applied sets are found through `/etc/airlock/hashsets.json`
  (`airlock_hashsets.config`). In `findings.jsonl` the `malware` module writes hits
  (`artifact_type` `hash_hit`, `clamav_hit`, `yara_hit`) with category `malware`, and
  `nsrl_known_good` (known software, not "safe"), `hashset_status` (one per applied set) and
  `hash_triage_error` (a file that could not be checked) with category `hash`.
  Case hash lists (`airlock_hashsets.caselist`, task 4H.1) are imported with
  `forensic-import --case-hashes FILE [--name NAME] [--replace]` (also `--list-case-hashes`,
  `--remove-case-hashes NAME`) into `<state>/case-hashsets/<id>/`: plain lines of MD5, SHA-1
  or SHA-256, one kind per list, any other format refused by name. A file on a list gets a
  `case_hash_hit` row, and each list used a `hashset_status` row, both with category
  `case_hash` and `hashset_name` set to the list's name; such a row is never category
  `malware`, and the file is still checked against every other set. `run.json` records the
  lists a run could use under `case_hashsets` (`id`, `name`, `algorithm`, `count`,
  `source_name`, `source_sha256`, `imported_utc`). The triage CSV has a `case_hits` column
  and the verdict `case_match`. The `v_hash_hits` view holds all three categories, and the
  report puts `case_hash` first.
* **Report** (`pylib/evidence_report/`, owned by the report package):
  `render.build(run_dir, *, use_model: bool) -> tuple[Path, Path]` (html, md),
  wrapped by `evidence-report RUN_DIR`. The runner calls it with no other flags before
  signing, so both files are in `outputs.sha256`.
* **Viewers** (`forensic_analyze/viewer.py`, `forensic-view`, task 4H.2): the only way a
  browser or database viewer is started on the image. It opens `<run>/report.html` (GNOME Web,
  `--private-instance`) or `<run>/case.sqlite` (DB Browser for SQLite, `--read-only`) and no
  other file name; an argument with a scheme is refused. `--review` (task 4I.27) builds
  `<output>/review/<case>/<run>/review.html` with `forensic_analyze.review.build(run_dir)` and
  opens it in GNOME Web with `ReadOnlyPaths=` on that folder and on the run folder. `--home`
  (task 4J.4) does the same for `index.html` there (`forensic_analyze.homepage.build`), which
  forensic-analyze writes after signing (never inside the run folder) and opens with
  `viewer.open_detached` when a run ends. The review page
  holds evidence text only as JSON data shown with `textContent`; its file list is in parts of
  5,000 rows beside it (`review-data/part-NNNN.js`, each `RV.part(n, [...])`, task 4J.14) and the
  page holds the counts and which parts hold each category. Its text search (task 4L.3) reads
  `review-data/ix-<hex of the UTF-8 of a word's first two characters>.js` (`RV.ix(key, {word:
  [text numbers]})`, words lower-cased runs of `\w`, 2 to 40 characters) and
  `review-data/tx-NNNN.js` (`RV.tx(n, [[text number, text], ...])`, about 1 MiB each), made from
  the database's `texts`; the page data's `texts` holds {docs: [finding_id, path, kind label,
  part], keys, left_out}. Its Content Security Policy allows
  only inline script and style, scripts and images from `file:`, and it shows a picture only when
  `files.sensitive_flag` is 0 (or the thumbnail row says it was kept) and the kept copy's entry
  in the verified `outputs.sha256` has the SHA-256 and size the findings record. The viewer runs as the user who called
  `sudo`, in a transient systemd unit with `PrivateNetwork=yes` and `ReadOnlyPaths=<run>`.
  It writes nothing to the run folder; `viewer_opened` and `refused` go to the session log.
  `forensic-view --self-test` exits 0 only if a process started with the same setting sees no
  network device but `lo`, in a namespace that is not the system's.
* **Escalation** (`airlock_ai/escalate.py`, `forensic-escalate`): writes
  `<run>/ESCALATED`, then stops the process named in `<run>/forensic-analyze.pid`. The runner
  writes that pid file when it starts and removes it when it ends (it is never hashed),
  checks for `ESCALATED` before every module and before merging, and stops with status
  `escalated` without merging, exporting or signing. An escalated run cannot be resumed.
* **Clock correction** (`Run.clock_correction`, task 4J.8): on a complete run only, after
  `signing.check_before_resign`, `followups[]` gets `{number, kind: "clock_correction", utc,
  argv, by, offset_seconds, meaning, reason, corrected: {started_utc, finished_utc}, status}`
  (add `offset_seconds` to AIRLOCK's own times; the recorded times are never changed); the
  report is written again and the run signed again (reason `clock correction <n>`).

## 9. Run folder (on OUTPUT or the chosen output drive)

```
<output>/cases/<case_id>/<run_id>/       run_id = R-<YYYYMMDDTHHMMSSZ>-<6 hex>
  run.json            replayable config + results (sorted keys)
  findings.jsonl      system of record
  findings.csv        flat export (4D.6, 4D.7)
  findings.bodyfile   TSK 3.x bodyfile for mactime (4D.10)
  case.sqlite         views (4D.5)
  report.html report.md
  modules/<name>/     intermediates, raw tool output, findings.part.jsonl
  modules/<name>/screen-results.jsonl  (4K.9) one screening result per line, by content, no path:
                      {sha256, verdict, category, nudity_score, label_scores, reasons,
                      backend, model_ids, model_sha256, label_prompts_sha256,
                      thresholds_sha256, error, detections}; read by later runs of the case
  modules/<name>/describe-results.jsonl  (4K.10) one model answer per line, by content, no
                      path: {key: [content sha256 (the picture, or the data block for text),
                      model_sha256, mmproj_sha256, prompt_id, prompt_sha256, llama settings
                      sha256 (4M.7: a picture's covers `image_max_tokens`, a text's does
                      not), output rules sha256 or ""], status (described, model_declined,
                      description_withheld; never error), description, model_id, model_sha256,
                      mmproj_sha256, prompt_id, prompt_sha256, tier, seed, detail}; read like
                      screen-results.jsonl (an earlier run's only while its signed list verifies).
                      A whole video described by llama-mtmd-cli (4L.2): content = the video's
                      sha256, model and mmproj = the tier's files' sha256, rules
                      "llama-mtmd-cli --video frames<=16 tokens<=256" (4M.4: the limits
                      the tool was given)
  modules/<name>/transcripts/<copy>.txt  (4L.3) a transcript whole (audio and video steps);
                      its ai_audio_transcript row's source_record points here
  modules/<name>/transcripts.jsonl  (4L.2) one transcript per line, by sound, no path:
                      {key: [sha256 of the WAV given to the speech model, model sha256,
                      settings sha256], text, segments, language, duration, model_id,
                      model_sha256, settings_sha256}; never a failed one; read like
                      screen-results.jsonl
  logs/               per-run JSON-lines log
  outputs.sha256      sha256sum-format list of every file above
  outputs.sha256.sig  signature with the per-OUTPUT signing key (private key on the root
                      filesystem; OUTPUT/.airlock/signing holds only key-id and pub.pem)
  outputs.sha256.prev-<n>[.sig|.pub.pem]  earlier signed lists, kept when a report re-run, a
                      purge or a carving follow-up re-signs (it verifies first and refuses on
                      other changes)
<output>/cases/<case_id>/case.json   case record (4K.1, `forensic_analyze.caserecord`): rebuilt
                      from the case's runs after each signed run, never a source of truth:
                      {schema, case_id, runs: [{run_id, status, finished_utc, used, not_used,
                      drive, drive_check, builds_on}], drives: [{key, identity, anchor, runs,
                      steps: {<module>: {title, status, findings, reason, run_id,
                      finished_utc}}, done}]}; a run is used only when complete and its signed
                      list verifies for run.json; the anchor is the drive's first full hash
                      run.json `builds_on` (4K.2): the case's earlier usable runs of the
                      same drive when the run started ([] for the first)
                      run.json `hashes` with `config.drive_check` "anchor" (4K.3, flag
                      `--drive-check anchor|full`; a drive read directly whose case has an
                      anchor): {passes: 0, method: "anchor", anchor: {run_id, which, sha256,
                      md5, finished_utc, duration_s}, check: {serial, size_bytes,
                      sample_sha256, bytes_each_end, utc}, match: null}; findings carry the
                      anchor's sha256 as evidence_sha256
                      run.json `inputs_from` (4K.4): [{what: "file list", path:
                      "modules/inventory/files.jsonl", run_id, sha256, for: [steps]}] when a
                      step in presets.NEEDS_FILE_LIST runs without inventory: the earlier run's
                      list (same drive by sample, its signed list verifies) is copied in and
                      signed with this run; with none usable, inventory is planned first
                      run.json `closing` (4K.7, `config.close_case`, flag `--close-case`; no
                      steps, a full hash): {utc, anchor, sha256, md5, match (null without an
                      anchor), runs: [{run_id, status, used, not_used, drive_check}]}; a hash
                      that differs from the anchor, or no anchor, is an integrity problem. The
                      case record marks the drive `closed` and takes the closing hash as the
                      next anchor
<output>/review/<case_id>/index.html   case page (4K.5, `forensic_analyze.casepage.build`):
                      written from the case record after each signed run, never signed
<output>/review/<case_id>/case.sqlite   the case's runs laid together (4K.5,
                      `forensic_analyze.caseview.build`), only when two or more runs can be:
                      each step's rows from the newest run where it ended ok (else skipped),
                      read from that run's findings.jsonl (its signed list verifies, its
                      per-step counts in run.json add up to its rows; else the run is left
                      out) with finding_id "<run_id>/F-NNNNNN" and the drive's first
                      evidence_id; tables files (export_sqlite's SQL, view v_files),
                      case_accounts, case_runs, layers {run_id, drive, layer, steps, why},
                      texts and texts_fts (4L.3, finding_id "<run_id>/F-NNNNNN", each text
                      read from its own run's folder), export_info; no findings table (each
                      run's case.sqlite keeps those)
<output>/review/<case_id>/review.html (+ review-data/)   review page over that database
                      (`review.build_case`): a file's runs are those its finding IDs name;
                      its kept copy is looked for in them, newest first
<output>/review/<case_id>/report.html, report.md, report-provenance.json, logs/report.jsonl
                      case report (4K.6, `evidence-report --case <output>/cases/<case_id>`,
                      `evidence_report.casereport.build`; run by the runner after the layers,
                      never signed; removed when fewer than two runs can be laid together):
                      every run with its drive check and what it gives, the runs left out, and
                      per category the rows by run with that run's own checked paragraph from
                      its logs/report-provenance.json (reused only while that file and
                      findings.jsonl verify against its signed list and no step of that run
                      that wrote the category was done again later). Only the interpretation
                      and conclusions are drafted, from those statements, with case-local IDs
                      F-NNNNNN mapped to "<run_id>/F-NNNNNN" for the verifier. Provenance:
                      runs {run_id, steps, signed_list_sha256, report_record}, left_out,
                      reused, model, prompts, sections, outputs
<output>/review/<case_id>/<run_id>/askdb.jsonl   "ask the database" record (4H.13): one line
                      per question (question, SQL, model and prompt SHA-256, row count,
                      any AI summary with its label); beside the run, never inside it, so
                      the signed list is untouched
```

## 10. Tests

* `tests/run-unit.sh`: pytest over `tests/unit` with `pylib` and `scripts` on
  `sys.path`.
* `tests/run-functional.sh`: runs every `tests/functional/test_*.sh`. Each
  test sources `tests/functional/lib.sh`, exits 0 pass, 1 fail, 77 skip (with
  one line saying which prerequisite is missing: root, loop devices,
  a tool, a VM).
* Tests that need the booted image live in `tests/vm/` and are run inside the
  guest by `tests/run-qemu-tests.sh` (goss files from `tests/goss/` too). With
  `--functional REGEX` the harness also runs matching `tests/functional/test_*.sh` in the
  guest, from a copy of the tracked repository files, with the same exit codes.
  Interface inside the guest:
  * Each `tests/vm/*.sh` runs as root and exits 0 pass, 77 skip (last output line says why),
    anything else fail. It gets `AIRLOCK_TEST_DIR` (the copied test folder),
    `AIRLOCK_TEST_FIRMWARE` (`uefi`, `uefi-sb` or `bios`), `AIRLOCK_TEST_NIC` (`1` when a
    restricted network card is attached, else `0`), `AIRLOCK_TEST_DISK_EXT4`,
    `AIRLOCK_TEST_DISK_SWAP`, `AIRLOCK_TEST_DISK_SIG`, `AIRLOCK_TEST_DISK_NTFS`
    (`/dev/disk/by-id/virtio-airlock-<ext4|swap|sig|ntfs>`, or empty when that disk is not
    attached) and `AIRLOCK_SIGDISK_SHA256` (the host's SHA-256 of the LVM/mdraid/swap
    signature disk before boot).
  * goss runs with `--vars-inline` `{"disks": {"ext4", "ntfs", "sig", "swap"}, "firmware",
    "nic", "provision": false}`. `forensic-provision`'s self-test runs the same files with
    `"provision": true` and empty `disks`, so checks that need test disks or a running desktop
    are wrapped in `{{ if not (index .Vars "provision") }}`.
  * Base-image helpers the tests may call are in `/opt/airlock/libexec` (section 2).
* No sexual, violent, or otherwise sensitive media anywhere in the repo.
  Image fixtures are generated shapes and text.

## 11. Lint

`scripts/lint.sh` runs everything available: shellcheck (every file with a
bash shebang), yamllint, ansible-lint (production profile), ruff, `packer fmt
-check` + `packer validate -syntax-only`, PSScriptAnalyzer when `pwsh` has it,
`scripts/check-pins.py`. CI runs the same script.

## 12. Wording rules (from the build plan's hard rules)

* The software read-only layer is the "software read-only policy", never a
  "write blocker".
* AI output is labelled "AI-generated", carries model and prompt SHA-256, and
  is triage, never evidence.
* Reports say "account SID", never a person's name.
* No automated age or child detection, anywhere.
* Text attributed to an outside source (a standard, a guideline, a report) is quoted word for
  word from the official publication, in quotation marks, with a citation: authors, title,
  number, publisher, date, section or page, and DOI (written `doi:...`, as a report page holds
  no links) or URL. The same words are used everywhere the source is cited: code takes them
  from `airlock_common.citations`, and `tests/unit/test_citations.py` checks the docs against
  it. AIRLOCK's own explanation is kept apart from the quotation and never presented as the
  source's words.
