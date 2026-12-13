# Deployment files

A deployment file says in one place what a drive is made with: the staging profile and its
features (model tiers, hash sets, tools), the sizes of the drive's partitions, and the case
defaults. One command builds, tests, writes, stages and smoke-boots a drive from it:

```bash
sudo ./make-usb.sh --deploy deploy/reference.yml
```

`reference.yml` is the example: a 256 GB or larger drive for a workstation with an 8 GB
graphics card and 64 GB of memory. Copy it and change it. The format is in
`docs/dev/contract.md` section 6a; `python3 scripts/deploy_file.py check FILE` checks a file
without doing anything else.

| Key | Meaning |
|---|---|
| `schema` | `1` |
| `name` | Short name (lower-case letters, digits, hyphens). The drive records the profile as `deploy-<name>`. |
| `description` | One line for people. |
| `profile` | The shipped profile to start from: `default`, `minimal`, `full` or `ci`. |
| `features` | Features that differ from that profile: `ai_tiers` (a list such as `[tier0, tier1]`) and the true/false features of contract section 6. |
| `drive.min_size_gb` | Refuse a smaller drive (GB). |
| `drive.assets_gib` | The least ASSETS size on the drive (GiB). ASSETS is always made big enough for what the profile stages, plus some spare room; this asks for more. |
| `drive.archive_gib` | Make a new ARCHIVE partition of this size at the end of the drive (GiB). |
| `drive.keep_archive` | `true` keeps the ARCHIVE partition the drive already has. |
| `drive.headroom_gb` | Spare space the drive needs beyond the image (GB). |
| `case_defaults` | `examiner`, `agency`, `case_id_prefix`: offered as defaults when a case is opened. |

A key that is not in this table is refused, so a file cannot quietly carry a setting this
version does not apply.

## One file, many drives

Make every drive by writing it with `make-usb.sh`; never copy a drive that has been used. The
file names no drive and holds no key or token:

- the drive to erase is chosen and confirmed each time it is written;
- the optional abuse.ch key is asked for, or read from `--abuse-key-file`, each time;
- each drive makes its own run-signing key the first time it signs a run, on its own root
  partition, so two drives made from one file sign with different keys
  (`tests/unit/test_deploy_file.py`). A copied drive would carry the first drive's key, and
  its runs could not be told apart from the first drive's.
