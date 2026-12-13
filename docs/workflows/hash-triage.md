# Hash triage: known software and known malware

`evidence-triage-hash` and the `malware` module of `forensic-analyze` hash every file and
check it against hash sets and signatures that are already on the drive. Nothing goes online.
Known software is set aside; matches to known malware are flagged.

## What is checked, in order

1. **Hashes.** MD5, SHA-1, and SHA-256 of each file, in one read-only pass.
2. **NSRL (known software).** The NIST NSRL RDSv3 "Modern minimal" database. The SHA-256 is
   looked up first. SHA-1, then MD5, are used only for older NSRL rows that have no SHA-256.
   The CSV and the findings say which hash matched. A file that matches is **known software**,
   not "safe": it is not scanned further.
3. **ClamAV.** `clamscan` (never the daemon) with ClamAV's `main.cvd` and `daily.cvd`, plus the
   **MalwareBazaar** list of known-malware SHA-256 values, converted to a ClamAV `.hsb` file.
   ClamAV cannot scan files of 2 GiB or more; those are still checked against MalwareBazaar.
4. **YARA.** The Neo23x0 signature-base rule pack, compiled at setup.
5. **ssdeep.** A fuzzy hash of each remaining file. If lists of known ssdeep hashes are installed
   (see below), similar files are reported with a score from 0 to 100. A fuzzy match means
   *similar content*, not the same file, so it is marked `inferred`. Exact matches are `observed`.

Every scanner runs in the parser sandbox (no network, unprivileged user, time and memory limits)
and only sees neutral names (`f0000000`, `f0000001`, ...). A file name from the evidence is
never given to a tool, so a hostile name cannot fake or hide a result.

## Getting the hash sets onto the drive

They come from the host computer, like everything else:

* Pick a profile with the features you need when you run `fetch-assets` (`default` stages
  ClamAV and YARA; `full` adds NSRL). MalwareBazaar is off in every profile (its export moved,
  and its data is for not-for-profit use only); a profile file can still turn it on. It needs
  your abuse.ch Auth-Key; the fetcher uses it for the download only and never writes it to
  the drive.
* On first boot `forensic-provision` checks each file and sets it up:
  ClamAV databases must pass `sigtool` (ClamAV's own signature) and are copied to
  `/opt/hashsets/clamav/`; the MalwareBazaar export becomes
  `/opt/hashsets/clamav/malwarebazaar.hsb` (its snapshot date and SHA-256 go to the session
  log); YARA packs are compiled into `/opt/yara/<pack>/rules.yarc`.
* To update later, rerun the fetcher with `--refresh` on the host, plug the drive back in, and
  run `sudo forensic-import`.

### Where NSRL lives

The NSRL database is large (release 2026.03.1: an 18.8 GB zip holding a 182 GB SQLite file), so it
is never part of the image. With the `full` profile, provisioning extracts it from ASSETS to the
first of these with room for it plus 16 GiB (`tools_hashsets_nsrl_keep_free_gib`):

* the root file system (`/opt/hashsets/nsrl/`): on a big drive, root grows at first boot to half
  the free space, up to 256 GiB, so a 512 GB or larger drive has room;
* the OUTPUT partition (`OUTPUT/nsrl/`), when it is mounted (on a big drive OUTPUT gets the rest
  of the drive at first boot).

It checks the free space first and refuses before writing, naming the sizes, when neither has
room. `nsrl_on_image: true` offers only the root file system.
* Or, on any drive, copy an extracted `RDS_<release>_modern_minimal.db` to any drive yourself and set
  `nsrl_path` in `/etc/airlock/airlock.conf.json` to the file or its folder.

Lookup order: `nsrl_path`, then `/opt/hashsets/nsrl/` (when `nsrl_on_image: true`), then
`OUTPUT/nsrl/`. The database is opened read-only and never written to. Without NSRL, triage still
runs; it just cannot set known software aside, and says so.

### Optional ssdeep lists

Put lists made with `ssdeep -s FILES > name.ssdeep` in `/opt/hashsets/ssdeep/`. A `name.json`
next to a list may give `{"name": "...", "version": "..."}` for the report.

## Running it

```
evidence-triage-hash FOLDER_OR_FILES... -o /srv/airlock/output/triage.csv
evidence-triage-hash --list paths.txt -o /srv/airlock/output/triage.csv
```

* Give folders (searched recursively; links are not followed), files, or a list file with one
  path per line. A typical source is an image mounted read-only with `evidence-mount`.
* The CSV must not go inside the folder being checked; the command refuses and tells you to
  write to the OUTPUT drive.
* Flagged files are printed with what matched, then one summary line. `--quiet` prints only the
  summary. `--no-sandbox` runs the scanners without the sandbox (only for troubleshooting).

Inside `forensic-analyze`, the `malware` module does the same for every live, deleted, and carved
file the inventory lists. It copies each file out read-only into a temporary folder, triages it,
and deletes the copy straight away. The raw CSVs stay in `modules/malware/triage/`.

## Case hash lists

An agency or a case may bring its own list of hashes. AIRLOCK keeps such a list apart from the
malware sets and from NSRL, and it never calls a match "malware": a match says only that a
file has the same hash as an entry in the named list.

1. Put the list on a drive AIRLOCK can read. It must be a text file with one hash on each
   line: MD5, SHA-1 or SHA-256, all of one kind. Blank lines and lines starting with `#` are
   skipped.
2. Import it: `sudo forensic-import --case-hashes /path/to/list.txt --name "Agency list"`.
   AIRLOCK checks every line, prints how many hashes it kept and the SHA-256 of the list
   file, and writes both to the session log. The list file itself is not kept.
3. Run `forensic-analyze` (or `evidence-triage-hash`) as usual. Every run from then on checks
   each file against every imported list.

Any other format is refused, and the message names it: JSON exports, NSRL files, SQLite
databases, CSV or other tables, checksum-tool output (a hash and a file name on each line),
compressed archives and binary hash sets. AIRLOCK does not guess which column holds the hash.
Make a plain list with the tool the format came from. A list that mixes kinds of hash is
refused too: put each kind in its own list.

In the findings a file on a list has a `case_hash_hit` row in category `case_hash`, with the
list's name in `hashset_name`. Each list a run used has a `hashset_status` row in the same
category that gives the list file's SHA-256 and how many files were on the list, so a run
with no match still shows that the list was checked. `run.json` records the lists under
`case_hashsets`. The report shows case hash lists first in its results.

`sudo forensic-import --list-case-hashes` shows what is imported;
`sudo forensic-import --remove-case-hashes NAME` stops using a list. A list that is damaged
or cannot be opened is reported as a problem and is never treated as "no match".

## Reading the results

CSV columns: `path`, `size_bytes`, `md5`, `sha1`, `sha256`, `verdict`, `case_hits`, `nsrl`,
`nsrl_match_algorithm`, `hash_hits`, `clamav_hits`, `yara_hits`, `ssdeep`, `fuzzy_hits`, `notes`.
Each YARA hit names its rule's author when the rule gives one (`author: ...`), as the
signature-base licence (DRL 1.1) asks; keep it when you quote a hit in a report.
The file is UTF-8 with a byte order mark; any cell that a spreadsheet could read as a formula
starts with a `'`, and control characters in names are shown escaped.

| `verdict` | Meaning | What to do |
|---|---|---|
| `case_match` | On a case hash list you imported (`case_hits` names it). | Review it first. The list's maker says what a match means. The file was still checked against every other set: read the other columns too. |
| `known_good` | In NSRL: known published software. | Usually skip it. Known software can still be misused. |
| `flagged` | Matched MalwareBazaar, a ClamAV signature, a YARA rule, or an ssdeep list. | Review it. Treat it as hostile: do not open it on this or any other machine. |
| `no_match` | Not in any set. | Not evidence of anything. New or rare malware matches nothing. |
| `error` | Could not be read. | See `notes`; re-image the source if needed. |

Findings from the module: `hash_hit` (MalwareBazaar, or an ssdeep list with a `score`),
`clamav_hit`, `yara_hit` (category `malware`); `nsrl_known_good`, `hashset_status` (which sets
and versions were used), and `hash_triage_error` (files that could not be checked) (category
`hash`); `case_hash_hit` and one `hashset_status` row per case hash list (category
`case_hash`). Each row names the set (`hashset_name`), its version or snapshot date
(`hashset_version`), and the algorithm that matched (`match_algorithm`).

## Limits

* Hash sets only find what someone has already seen. A clean result is not proof of anything.
* MalwareBazaar and ClamAV change daily; the result is only as new as the snapshot on the drive
  (shown in every row and in the session log).
* YARA rules that depend on the file name or path (`filename`, `filepath`, `extension`, ...) do
  not fire: those values are never passed, by design.
* The `malware` module skips files over 2 GiB (listed as `hash_triage_error`). Export such a file
  and run `evidence-triage-hash` on the copy.
* The session log records each run: counts, the CSV and its SHA-256, the hash sets and versions
  used, and the tool versions.
