# 6. When something goes wrong

Every AIRLOCK message that stops something says why and what to do. This page covers the ones
you are most likely to meet. When in doubt, nothing has been written to the evidence drive:
AIRLOCK refuses before it acts.

## The drive does not start

* **The PC does not list the USB drive** in its boot menu: try another USB port, or turn on USB
  boot in the firmware settings. On a PC with BitLocker, have its recovery key before you change
  any firmware setting, and prefer the one-time boot menu.
* **Secure Boot refuses it**: some PCs trust only Microsoft's newer 2023 certificate. See
  `docs/hardware-matrix.md`.
* **First boot fails** and the PC powers off: the drive's `ASSETS` files are probably incomplete.
  Run the fetcher again on the build computer, then boot again.

## Session start warnings

| Warning | What to do |
|---|---|
| The image is older than 90 days | It has no security fixes since it was built. Make a new drive from a current image. |
| A drive other than the AIRLOCK drive is writable | Unplug it, or check it is the output drive you unlocked on purpose. |
| A radio or network device is on | Switch the radio off on the PC (a hardware switch or the firmware) before you go on. |
| Files on ASSETS are missing or changed | Run the fetcher again on the build computer, then `forensic-import`. Steps that need the missing files are skipped and say so. |
| The clock was not checked, or is off | Run session start again and compare with a trusted clock. |
| The AI is not on the graphics card chosen for it | Choose a fallback (the processor is the safe choice), then run **AIRLOCK check this PC** and keep its result. |

## The guided analysis refuses

| Message says | Why, and what to do |
|---|---|
| the drive is not read-only, or is mounted | Something mounted it or made it writable. Unplug it, plug it in again (it starts read-only), and do not open it in Files. |
| it may not fit on the output drive | The message names the drive, its size and free space, and what the run writes there: records, and a copy of each picture, video, sound file and document it reads. Untick the steps it names (Images, Video, Audio, Documents), choose a lower carving level, use a larger output drive, or go ahead: a run that fills the drive stops and can be resumed. |
| a BitLocker volume needs its key | Give the recovery key file with `--bitlocker-key-file`. Without it that volume is not read. |
| an earlier run did not finish | Continue it (the default) rather than starting again; finished steps are kept. |

## During a run

* **It seems stuck.** Slow is normal on big drives: hash triage reads every file, and the final
  hash of a drive read directly reads the whole drive (hours on a large disk). Long steps print
  how far they are, and every step prints "Still working on ..." after 5 quiet minutes; if even
  that stops, something is wrong. The run's log (`OUTPUT/cases/<case>/<run>/logs/run.jsonl`)
  and `logs/progress.json` show the last thing it did.
* **A step failed.** The run goes on without it. The report lists failed steps first, with the
  reason. You can run that step again later in a new run with Custom.
* **`OUTPUT` filled up.** The run stops and says so. Free room (purge the copies of an earlier run
  with `forensic-analyze --purge-run`) and continue the run from the menu.
* **The power went off.** Start again and continue the run; finished steps are not repeated.
* **Write requests were counted** (exit code 3, integrity warnings): something tried to write to
  the drive. Read `run.json` before relying on the run, and note it in your case record.

## Reading the results

* **The AI answers look like garbage** (symbols, repeated characters): the model is not running
  where it should. Run **AIRLOCK check this PC**; if it says the card is not used, choose the
  processor at the next session start.
* **No pictures in the review page**: either screening has not cleared any, or the run's signed
  list does not verify (the page says which). `forensic-analyze --verify RUN_FOLDER` shows what
  changed.
* **A storage drive's files show account SIDs but no names**: storage drives do not record names.
  Examine the computer's system drive in the same case, then write the storage run's report again
  with `evidence-report --case-accounts RUN_FOLDER`.

## If you find something that must be reported

Stop. Do not open, copy or move the file. Run `forensic-escalate` (AIRLOCK offers it), preserve
the drive, and contact the authority responsible. Escalation records only the path, the finding
ID and the hash.

## Commands you may be told to run

The menu entries start everything you normally need. These commands exist for the cases above;
each has `--help`.

| Command | What it does |
|---|---|
| `forensic-session-start` | Starts a new session log (menu: AIRLOCK session start). |
| `forensic-analyze` | The guided analysis; also `--resume`, `--verify`, `--purge-run`, `--carve`, `--open`, `--skip-step`. |
| `forensic-view` | Opens the report, the database, or the review page (`--review`). |
| `forensic-askdb` | The ask-the-database window. |
| `forensic-escalate` | Stops a run and records a file for the authorities without touching it. |
| `forensic-import` | Applies files restaged on `ASSETS`, offline; also imports a case hash list (`--case-hashes`). |
| `forensic-provision` | The first-boot set-up from `ASSETS` (runs by itself). |
| `evidence-report` | Writes a run's report again; `--case-accounts` takes in the case's other runs. |
| `evidence-hash` | SHA-256 and MD5 of a drive or image, read-only. |
| `evidence-triage` | A first look: partitions, file systems and a hash, read-only. |
| `evidence-triage-hash` | Hash triage of a folder against the hash lists. |
| `evidence-screen`, `evidence-describe` | Screening and descriptions of files, on their own. |
| `evidence-mount` | A quick look inside an image file, mounted read-only. Never a drive. |
| `evidence-unlock-output` | Makes a second output drive writable. Never an evidence drive. |
| `airlock-check` | Graphics devices and the local AI on this PC (menu: AIRLOCK check this PC). |
| `airlock-help` | Questions about using AIRLOCK, answered from these guides (menu: AIRLOCK help). |
| `ai-probe`, `ai-selftest`, `ai-benchmark` | Which model fits this PC, whether it answers correctly, and how fast. |
