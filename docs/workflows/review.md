# Reviewing a finished run (`forensic-view`)

A finished run is read on AIRLOCK itself, in two windows. Milestone 4H; task 4H.2.

| Menu entry | Opens | With |
|---|---|---|
| AIRLOCK report | `report.html` of the newest run | GNOME Web |
| AIRLOCK case database | `case.sqlite` of the newest run, read-only | DB Browser for SQLite |
| AIRLOCK ask the database | questions in plain words about the newest run (task 4H.13) | its own window |

The first two entries run `forensic-view`; the third runs `forensic-askdb`. To open an older run,
give its folder:

```
forensic-view [RUN_FOLDER | report.html | case.sqlite] [--database]
forensic-view --self-test
```

## What the window can and cannot do

* **No network.** The viewer is started by systemd with a network namespace of its own that
  holds only a loopback device. AIRLOCK has no network in any case; this also keeps the viewer
  away from services on the same machine. A link in the report, or an address typed into the
  address bar, loads nothing. `forensic-view --self-test` checks this, and the image tests run it.
* **Files only.** `forensic-view` opens `report.html` and `case.sqlite` of a run folder and
  nothing else. An address (`http:`, `file:`, anything with a scheme) is refused before a viewer
  starts.
* **The run folder is read-only in the window.** The viewer cannot change the report, the
  database or any other file of the run, whatever its menus offer. DB Browser is also started
  with `--read-only`.
* **One row per file.** In the database, open the view `v_files` (Browse Data) to sort and
  filter files by path, size, times, hash result, flag and description. Each row lists the
  findings it was gathered from; `docs/schema.md` explains the columns.
* **Nothing is kept.** GNOME Web runs as a private instance: no history or profile is kept
  from one look to the next.
* **Not offered elsewhere.** The two programs' own desktop entries are hidden, so the menu,
  "Open With" and a double-click in Files never start them outside `forensic-view`.

Every opening and every refusal is written to the session log (`viewer_opened`, `refused`).

The report cites evidence text (file names, document text) as escaped text only
(hard rule 9); the viewer adds a second barrier, because whatever the page holds, it cannot
reach a network.

## Review findings: files, details and cleared pictures (task 4I.27)

Menu entry **AIRLOCK review findings** (or `forensic-view --review [RUN_FOLDER]`) builds a page
for the newest run (or the one named) and opens it in the same window with no network. On the
left are the categories: pictures, pictures from thumbnail caches, video, audio, documents,
deleted, carved, Recycle Bin, hash-set results, flagged, and AI-described. Above the list you can
search the path or name, show deleted files only, and pick an owner account or an extension.
Pick a file to see its details: times, owner, hashes, the screening result, the AI description
(labelled as triage, not evidence) and the finding IDs to cite.

Pictures show as a grid. A picture is shown only when screening cleared it and its kept copy is
in the run's signed list with the hash the findings record. Every other picture is a grey tile
that says why: flagged (with its labels; the picture is never shown), not screened, no kept
copy, or not verified. The page is written to `<output>/review/<case>/<run>/review.html`, beside
the run, so the signed run folder is not changed; build it again by opening it again.

## Ask the database (task 4H.13)

When a run ends in a terminal on the desktop, a window opens by itself: "Ask the database".
It can also be opened from the menu (AIRLOCK ask the database) or with `forensic-askdb
[RUN_FOLDER]`.

1. Type a question, for example "which deleted pictures were over 1 MB?". The local model
   writes one database query from it. It sees the names of the tables and columns, never a
   row from the evidence.
2. The query runs read-only, as one statement, for at most 20 seconds and 500 rows. Anything
   other than reading (writing, attaching another database, changing settings) is refused.
   The window shows the query, how many rows it gave and the rows. The query can be edited
   and run again.
3. "Answer from these rows (AI)" asks the model to answer from the rows. Its answer is marked as
   AI output: it is not a finding and not evidence. It says how many rows it saw (a long
   result is cut to fit the model), which finding IDs it cites, and warns about any cited ID
   that was not among the rows. Check every row it cites in the table or the report.

**A conversation** (task 4I.19). The questions you ask in one window are one conversation, so a
follow-up works: after "which files were deleted?" you can ask "only the pictures". The model
writes each new query with the earlier questions and queries in view, and each answer with the
earlier answers in view, but it answers only from the rows of the current question and never sees
earlier rows; a finding ID it cites from anywhere else is flagged. The "Conversation" pane lists
every question, its query, its row count and its AI answer. "New conversation" forgets the
earlier questions. The model keeps at most the last six questions in view. Each recorded
question carries its conversation ID and turn number.

"Larger model (slower)" loads the largest model this computer can hold, using system memory
when the card is too small, for this window only; closing the window puts the usual model
back. The window can reach only the model on this computer, cannot change the run folder, and
records every question in `OUTPUT/review/<case>/<run>/askdb.jsonl`, beside the signed run.

## Opening the file of a finding (task 4H.14)

In the "ask the database" window, select a row that has a finding ID and press "Open the file
of the selected row" (or run `sudo forensic-analyze --open RUN_FOLDER --finding F-000123`).
Keep the target attached: the file is copied out of it again, read-only.

1. AIRLOCK checks that the run is unchanged and that the attached target is the one the run
   was made from, then copies the file out by its file-system address and checks the copy
   against the hash the run recorded. A copy that does not match is deleted.
2. The opening is recorded in the run (who, when, which finding, the hash) and the run is
   signed again; the earlier signed list is kept.
3. The copy opens in a viewer that has no network, cannot change anything but its own scratch
   folder and cannot read the output or asset drives. PDF and office files are shown as page
   pictures (the first 50 pages). The copy is deleted when the viewer closes.

Only unflagged files open here. A file that screening flagged is refused, and so is a picture
or video that screening did not clear (deliberate viewing of a flagged file is task 4H.15), and
a file the run did not hash.

## Escalation is offered at once (task 4H.16)

* While a run is going, as soon as hash triage finds files on a case hash list, AIRLOCK says
  so and shows the command that stops everything: `sudo forensic-escalate --run RUN_FOLDER`.
* When the run ends, it asks whether to escalate now (the answer defaults to no). With no
  terminal, it prints the command instead.
* After you view a flagged file on purpose, it asks again.
* In the "ask the database" window, "Open the file of the selected row" does not open a file
  that is on a case hash list or was flagged; it explains and offers "Escalate now".

Each offer says what escalation does: it stops the analysis and anything it started, makes the
export folders read-only, and records only the path, the finding ID and the SHA-256. It never
opens, copies, moves or deletes the file. Every answer is written to the session log.

