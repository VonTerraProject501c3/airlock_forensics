# 4. Reading the results

Each run gets its own folder, `OUTPUT/cases/<case>/<run>/`, named by the time it started. The
menu entries open the newest run; each window has no network and cannot change the run.

| Menu entry | What it opens |
|---|---|
| **AIRLOCK results** | The results page of the newest run: start here. |
| **AIRLOCK report** | The report, `report.html`. |
| **AIRLOCK review findings** | The review page: files by category, details, and cleared pictures. |
| **AIRLOCK case database** | `case.sqlite`, read-only, in DB Browser for SQLite. |
| **AIRLOCK ask the database** | Questions in plain words about the run, answered from the database. |

## The results page

When a run ends its results page opens by itself, and the terminal prints its link. It says
whether the run is complete, hashed and signed; links to the report and the review page; lists
each results file with its size and how to open it (files too big for a browser, such as a
large `findings.csv`, are named, not linked); and lists the steps with their outcome, the kept
copies of evidence files and the case's other runs. It is written beside the run, in
`OUTPUT/review/<case>/<run>/index.html`, not in the signed run folder.

When the drive is read directly, its hash is taken after the steps and can take hours (about 9
hours for a 5 TB USB hard disk). The results page and the review page open as soon as the steps
are done, marked "the drive is still being hashed": the findings can be read straight away.
Pictures and kept copies are shown once the run is signed; the page opens again then.

**The case page.** A case builds up over runs, so each results page links "Everything the case
holds, from all its runs" (`OUTPUT/review/<case>/index.html`): per drive, its anchor hash, each
step's latest result with a link to the run that has it, and every run of the case, with why a
run is left out (for example a signature that does not verify). It is rebuilt after every run.
Once a case has two or more runs, the case page also links **the case report**
(`OUTPUT/review/<case>/report.html`): every run, how the drive was checked in each, the runs
left out and why, and the results by category, each saying which run it comes from. Each
category's AI paragraph is the one that run's own report drafted and checked, not drafted
again; only the case's interpretation and conclusions are new. Each run's own report stays as
it was.

**Closing a case.** When the case is finished, open **AIRLOCK close a case** from the menu and
pick the case and the drive. It runs no step: it hashes the drive in full once more (hours on a
large hard disk), compares the hash with the case's first full hash (the anchor) and signs a
record of every run of the case. A match shows the drive did not change from the first run to
the last; a hash that differs is shown as an integrity problem. A run after closing starts from
the closing hash.

## The report

Read it top to bottom:

1. **Run and evidence**: the case details, the drive (model, serial, size), what each volume is
   (a Windows or Linux system, or storage), the hashes, the write-request count (should be 0),
   the write-blocker answer and the clock record.
2. **Summary**: steps that failed or were skipped come first, so nothing missing is overlooked;
   then counts per step.
3. **Results by category**. Each starts with counts made by code. Accounts, devices and the
   accounts of other drives in the same case are tables made by code. A paragraph labelled
   *AI-generated draft* may follow: every sentence cites finding IDs and was checked by code
   against those findings, but it is still a draft for you to check.
4. **Limitations**: what this kind of analysis cannot show, the limits of reading a drive directly,
   and every error and deviation of the run.

Finding IDs (`F-000123`) point to single lines of `findings.jsonl`, the record everything else
is made from. Cite them. In the report each one is a link: it opens the review page at the file
it is about.

In the review page each file's details say where it is on the drive (volume and metadata
address, or "carved"), and link its kept copy when the run kept one, it is in the signed list,
screening cleared it where screening applies, and the viewer can show that kind (pictures, PDF,
plain text, common video and sound). Other kept copies are named, not linked. To open any file
of the drive itself, use "Open the file of the selected row" in AIRLOCK ask the database: it is
copied out read-only, checked against its recorded hash, and the opening is recorded.

## The review page

Categories on the left (pictures, pictures from thumbnail caches, video, audio, documents,
deleted, carved, Recycle Bin, hash-set results, flagged, AI-described), filters above the list
(search, deleted only, owner account, extension), details on the right.

**Search inside documents and transcripts** (the box at the top, shown when the run extracted
any text) looks through the whole text of every document, every transcript and every scanned
page the model read, not just their names. Type one or more words: a text is listed when it has
a word starting with each of them (`walnut cab` finds "walnut cabinet"), with the passage around
the first hit marked. Click a hit to see its file's details. Transcripts and pages read by the
model are AI-generated: triage, not evidence. The same text is in the database (below).

Pictures show as a grid. **A picture is shown only when screening cleared it** and its kept copy is
in the run's signed list with the hash the findings record. A flagged picture is a grey tile with
its labels and is never shown; so is one that could not be screened. The page is built beside
the run, in `OUTPUT/review/<case>/<run>/`, so the signed run is not changed.

## The database

`case.sqlite` holds every finding, plus ready-made views. The most useful:

| View or table | What it shows |
|---|---|
| `v_files` | One row per file: path, size, deleted, times, owner and account name, hashes, hash-set result, screening, description, finding IDs. |
| `v_timeline` | Every finding with a time, in time order. |
| `v_deleted` | Deleted files and deletion records. |
| `v_recycle_bin` | Recycle Bin records. |
| `v_accounts` | Accounts, computers and the clues that may name them. |
| `v_activity` | USB drives and what each account opened. |
| `case_accounts`, `case_devices` | Accounts and drives across the runs of the same case. |
| `recycle_carved_matches` | Carved finds that may be Recycle Bin files whose content is gone. |
| `texts`, `texts_fts` | The whole text of each document, transcript and page the model read, with a full-text index: `SELECT t.path, snippet(texts_fts, 0, '[', ']', '...', 12) FROM texts_fts JOIN texts t ON t.text_id = texts_fts.rowid WHERE texts_fts MATCH 'walnut cabinet'`. |

## Asking questions

**AIRLOCK ask the database** turns a question in plain words into one read-only database query.
You see the query and its rows, and can change the query and run it again. "Answer from these
rows" asks the model to answer from the rows; its answer is labelled AI output and lists the
finding IDs it used, and any ID that was not among the rows is flagged. The questions of one
window are a conversation: you can follow up ("only the pictures", "and the videos?"), and the
Conversation pane lists every question and answer. "New conversation" starts afresh. Every
question is recorded beside the run.

## Opening a file

From the ask window, a row with a finding ID can be opened: AIRLOCK copies the file out of the
attached drive again, checks it against the recorded hash, and shows it in a viewer with no
network; the copy is deleted when the viewer closes, and the opening is recorded in the run. A
flagged or unscreened file is refused.

## Escalation

If a file is on a case hash list, or you see something that must go to the authorities, stop:
**`forensic-escalate`** stops the analysis, makes the copied files read-only, and records only the
path, the finding ID and the hash. It never opens, copies or deletes the file. AIRLOCK offers it
when a case hash list matches and at the end of a run.

## Checking a run later

`forensic-analyze --verify RUN_FOLDER` checks every file of the run against the signed list. A
valid signature shows the files match the list that AIRLOCK signed; compare the key's fingerprint
with the one in the session log or your notes to tie the run to this AIRLOCK drive.

## Drives of the same case

Run each drive of a case under the same case ID. A storage drive does not record account names;
a computer's system drive does. When both are in the case, each run's tables name the accounts
and show which USB drives each computer recorded. For a run made before the other, write its
report again with `evidence-report --case-accounts RUN_FOLDER` to take the newer run in.
