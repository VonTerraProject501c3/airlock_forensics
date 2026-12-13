# 1. The AIRLOCK drive

The AIRLOCK drive has up to six partitions. You only ever work with two of them: `ASSETS` (what
AIRLOCK needs) and `OUTPUT` (what it found).

| Partition | Size | What it holds | Written by |
|---|---|---|---|
| `BIOSBOOT` | 1 MiB | Start-up code for older PCs. | The build only. |
| `EFI` | 512 MiB | Start-up code for newer PCs (Secure Boot capable). | The build only. |
| `ASSETS` | What your profile needs, plus spare room | The tools, hash lists and AI models that were downloaded on another computer and copied here, with a signed list (the manifest) of every file and its hash. | The fetcher, on the computer that made the drive. |
| `OUTPUT` | The rest of the drive | Your results: one folder per case, one folder per run. Readable on Windows (exFAT). | AIRLOCK, during a run. |
| `AIRLOCK_ROOT` | 64 to 256 GiB on a drive with room; on a small drive, all that the other partitions leave | The system itself: Ubuntu, the tools, the signing key for your results. | The build, and first boot. |
| `ARCHIVE` | Optional, at the end | A copy of the downloads, kept by whoever builds the drive. AIRLOCK never mounts or changes it. | The build computer only. |

## First boot

The first time the drive starts, it sets itself up from `ASSETS` with no network: it checks
every staged file against the signed manifest, installs what the profile asked for, grows the
system partition and `OUTPUT` to fill the drive, tests itself, and restarts. This happens once.

## What is read-only

* **Every drive you connect starts read-only.** A rule in the system marks each new disk
  read-only the moment it appears, before anything else can touch it. That is the software
  read-only policy. It is not a write blocker; use a hardware write blocker for evidence.
* **The AIRLOCK drive itself is the exception:** its partitions are writable, because results go
  to `OUTPUT`.
* **A second output drive** can be made writable with `evidence-unlock-output`. You type the
  drive's name to confirm, and it stays writable only until it is unplugged or the PC restarts.
  Never unlock an evidence drive.

## The dock

The dock on the left holds AIRLOCK's entries in the order of the work: **AIRLOCK start here**,
session start, the guided analysis, review findings, the report, ask the database, help, check
this PC, and a terminal. They are fixed. Files is not on it on purpose: an evidence drive is never
opened there. The case database stays in the menu.

## No network, ever

The running system has no network: network services are switched off, radios are blocked,
and nothing in AIRLOCK downloads, updates or listens. Session start checks this and warns if a
network device or radio is on. The windows that show results (the report, the review page, the
database) run in a network space of their own with nothing in it, so even a link inside a
document cannot reach anything.

## Keeping the drive current

The system on the drive does not update itself. Session start warns when the image is more than
90 days old: make a new drive from a current image then. New hash lists or models are added by
running the fetcher again on the build computer and `forensic-import` on AIRLOCK.
