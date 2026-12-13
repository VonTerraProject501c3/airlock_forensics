# 3. The guided analysis

Menu entry **AIRLOCK guided analysis** opens `forensic-analyze`. It asks a few questions, then
runs on its own. Every question also has a command-line flag (see `docs/workflows/guided-analysis.md`).

## Before the questions

* **An unfinished run** on `OUTPUT` (stopped, power cut, `OUTPUT` full) is offered first: you can
  continue it instead of starting again.
* **Answers from session start** (authority, clock, write blocker) are reused for this boot.
* **Case details** from the last run are offered as "same as last time?", so usually only the
  exhibit ID of the new drive is typed.

## The questions

1. **Which drive or image.** Attached drives are listed with model, serial number, size and file
   systems; the AIRLOCK drive itself is never listed. You type the drive's name back to
   confirm. A drive that is not read-only, or is mounted, is refused.
2. **Read directly, or copy first.**
   * *Read directly* (the default) reads the drive in place and keeps no copy of it. It is
     faster and needs no room for the whole drive. But if the drive fails or is returned,
     nothing can be examined again; every run says so. This is documented triage.
   * *Copy first* makes a forensic copy (an E01 file, or a raw copy with `ddrescue` for a weak
     drive), checks it against the drive's hash, and analyses the copy. `OUTPUT` must have room
     for the whole drive.
3. **Where results go.** The `OUTPUT` partition, unless you unlocked another output drive.
4. **What to look at.** First a quick selection, then a checklist of every step, ticked from it;
   each line says what the step finds, what it writes and how fast it is, and you can tick or
   untick any step. The quick selections:
   * **Quick**: File inventory, Recycle bin, Deletion history, Malware and hash triage.
   * **Standard**: Quick, plus Users and accounts, Images, Video, Audio, Documents, Timeline.
   * **Full**: Standard, plus a search of unused space for old deletion records (slow).
   * **Custom**: what you get when you change the ticks (or start from nothing ticked).
   A case builds up over runs: when the case already examined this drive, a screen first lists
   the steps done and in which run, and those steps start unticked, so the new run adds only
   what is new. Tick one to do it again (for example after a tool update).
   Such a run also asks how to check the drive: the case's first run hashed it in full, so by
   default this run only checks it is the same drive (seconds instead of hours). Closing the case
   hashes it in full again.
   Steps that read the file list (Recycle bin, Malware, Users, Images, Video, Audio, Documents)
   use the list an earlier run made of the same drive, checked against that run's signature; if
   none can be used, the file list step runs first.
5. **Carving** (its own question; the default is no). See below.

**Back and changing your mind.** Every list, text and checklist screen has a **Back** button (in
a plain terminal, type `<`): it returns to the previous question you answered. After the last
question a "Ready to start" screen lists your answers; pick one to change it, start, or stop
without starting. Nothing is written until you start.

Before the run starts, AIRLOCK shows the time and the room on `OUTPUT` for each step and in
total, with the closing hash of the drive as its own line. The fast steps that read the file table
are estimated from the drive's size. The content steps (hash triage, pictures, video, sound,
documents, timeline) depend on how many files of each kind there are: they are estimated from an
earlier run of the same drive when there is one, and otherwise as soon as the file list (the first
step) is done, when the run prints a new estimate for the rest. They also depend on where the AI
runs: much faster on the graphics card than on the processor. If the room does not fit, AIRLOCK
says so before anything is written. The table below gives rough times per step.

## The steps

Times are rough, per 100 GiB of drive on a USB 3 SSD; content steps depend more on how many
files there are than on the drive's size.

| Step | What it finds | What it copies to OUTPUT | Rough time |
|---|---|---|---|
| File inventory | Every file and folder, live and deleted, with its times, size and owner, from the file table. | The file table and other system files it reads (`extract/`), and a file list. | minutes |
| Recycle bin | Files moved to the Recycle Bin: original path, deletion time, the account that deleted it, and whether the content is still there. | The small Recycle Bin records. | minutes |
| Deletion history | Deletions and renames recorded in the NTFS change journal, including files no longer listed anywhere. | The change journal and the NTFS log (can be gigabytes on a big drive). | minutes |
| Users and accounts | What each volume is (a Windows or Linux system, or storage); account names from the drive's own records; who owns each file; USB drives connected and what each account opened; shortcut files and Jump Lists. | Registry hives, shortcut files and Jump Lists (small). | about 5 min |
| Malware and hash triage | Hashes every file; files on a case hash list; known software (NSRL) set aside; matches from ClamAV, MalwareBazaar, YARA and ssdeep. | Nothing but its results. It reads every file, so it is slow on big drives. | about 30 min |
| Images | Picture metadata (camera, capture time, GPS), screening, descriptions of cleared pictures, and pictures from Windows thumbnail caches. | A copy of each picture; flagged ones are deleted at once. | about 30 min |
| Video | Metadata and a quick screening of about 20 frames a video; a video with none flagged is reported as sampled, not cleared. The wizard's "full" choice, or "AIRLOCK screen videos in full" in the menu afterwards, screens each video over its whole length and adds a transcript and a description. | A copy of each video; flagged ones are deleted at once. | about 60 min |
| Audio | Metadata, a transcript, a summary. | A copy of each sound file. | about 60 min |
| Documents | Metadata (author fields as recorded text), the text, OCR of scanned pages, a summary. | A copy of each document. | about 20 min |
| Timeline | Every time stamp on the drive in one sorted list (Plaso), or the file system times when Plaso is not installed. | The timeline. | about 2 hours |

Each step runs in a sandbox: as a user with no rights, with no network, seeing the drive
read-only and able to write only its own results folder. A step that fails is shown at once and
the run goes on; the report lists failed and skipped steps first.

### Copies, or memory only

The question after the steps asks whether to keep copies. **Keep copies on the output drive** is
the default. **Memory only** keeps no copy of any file from the drive: each picture, video, sound
file and document (and each file the hash triage reads) is read into memory, analysed, and
deleted; only the records stay. AIRLOCK uses at most a quarter of the free memory (16 GiB at
most); a file larger than half of that does not fit, and you choose what happens to it: a
temporary copy on the output drive, deleted as soon as its analysis is done, or leave it out (a
row says so). Carved finds are written by the carver to the output drive and, in a memory-only
run, deleted once analysed. With memory only, the review window has no pictures to show.

### Why copies are made, and where

Screening and describing a picture or document needs the file itself, so the content steps copy
each file to `OUTPUT/cases/<case>/<run>/modules/<step>/export/`. A picture or video that
screening flags, or that could not be screened, is deleted at once and never shown; only its
hashes are recorded. You can delete every remaining copy at the end of the run (the purge option)
or later with `forensic-analyze --purge-run`: the findings, report and descriptions stay.

## Carving

Carving searches the drive's unused space for deleted files that the file system no longer
lists. It is slow and can need a lot of room, so it is asked separately and is never part of a
preset. The first carving question is "Do not carve" (the default) or "Measure the unused space
and choose a carving level"; only the second measures (a few minutes on a large drive), then shows
the time and room each level needs. A level that does not fit is not offered.

| Level | What you get |
|---|---|
| `no` | No carving (the default). |
| `index` | A list of every find (type, size, place on the drive, hashes); nothing is kept. Fixed room, about 5 GiB, whatever the drive's size. |
| `chosen` | The list, and the kinds of file you pick (pictures, video, audio, documents) are kept. |
| `all` | Every find is kept. |

Kept pictures and video are screened like any other. A Recycle Bin record whose content is gone
is matched to carved finds of exactly the same size and kind, as a probable match. You can carve a
finished run later with the drive attached again: `forensic-analyze --carve RUN_FOLDER`.

## During the run

* Each step says when it starts. Long steps say how far they are and the time left
  ("Images: 1,200 of 5,000 pictures (24%), about 40 min left"), at most every 30 seconds, and any
  step that has said nothing for 5 minutes prints "Still working on ...". The latest is also in
  the run's `logs/progress.json`.
* **Reading the whole drive** (the hash at the end, and the copy and its check in copy-first
  mode) can take hours: about 9 hours for a 5 TB USB hard disk. Before it starts the run says how
  long to expect, then every 30 seconds how far it is, how fast and how long is left ("Hashing
  the drive: 1.22 TB of 5.00 TB (24%), 152 MB/s, about 6.9 h left").
* **After the steps** the run writes the results (findings, CSV, case database, timeline file),
  the report and the signature. Each says when it starts and when each part is done, with its
  size and time, and the "Still working on ..." line covers them too.
* **Skip a step**: type `s` and Enter in the run's terminal (or run `forensic-analyze --skip-step
  RUN_FOLDER` from another one). The step stops at its next pause, what it found so far is kept,
  the report lists it as skipped by you, and the next step starts. Carving cannot be skipped once
  it has started, because its finds must be screened first; stop the run with Ctrl+C twice instead.
* The drive is opened once, read-only, by the system; steps read it through that.
* Write requests to the drive are counted before and after; the answer should be 0.
* A drive read directly is hashed (SHA-256 and MD5) **after** the analysis, so results are ready
  first; on a large drive the hash takes hours. A copy, or an image file, is hashed before and
  after, and the two must match.
* **Copying text and Ctrl+C**: to copy text from the run's window, select it and press
  Ctrl+Shift+C. Ctrl+C does not stop the run at once: it says how to copy and that a second
  Ctrl+C within 10 seconds stops the run. The step or tool that was running carries on after a
  single Ctrl+C. A stop is recorded in `run.json` with what was running.
* If the run is stopped (power cut, `OUTPUT` full, Ctrl+C twice), continue it from the menu: finished
  steps are not run again, and results already written from them are not written again. A
  stopped drive hash starts again from the beginning: a hash cannot be continued part way.

At the end every file of the run is listed with its hash in `outputs.sha256`, and that list is
signed with a key kept on the AIRLOCK drive. Any later change to the run shows up.
