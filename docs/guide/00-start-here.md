# Start here: your first analysis

This page opens by itself when session start ends; reopen it any time with **AIRLOCK start
here**, the first entry on the dock. It walks you through one analysis from start to finish. Keep it open beside the terminal. Everything here is explained in more depth in the
[guide](README.md).

## Before you begin

1. Session start has finished and shows "No warnings" (or warnings you understand; see
   [when something goes wrong](06-when-something-fails.md)).
2. You have the authority to examine the drive.
3. Connect the evidence drive, through a hardware write blocker if you have one. Do not open it in
   Files: AIRLOCK reads it itself, read-only.

## Start the guided analysis

Answer **Y** in the terminal when it asks "Start the guided analysis now?", or open **AIRLOCK
guided analysis** from the menu later. It asks these questions; the answer in bold is the usual
one.

| Question | What to answer |
|---|---|
| An earlier run did not finish: continue it? | **Yes**, if it is the same drive. Finished steps are kept. |
| Same case details as last time? | **Yes** for another drive of the same case; then type the new exhibit ID. |
| Which drive or image? | The evidence drive, by its model, serial number and size. Type its name (for example `sdb`) to confirm. |
| Read directly, or copy first? | **Read directly** for triage. **Copy first** when the result may go to court and `OUTPUT` has room for the whole drive. |
| Where do results go? | **The OUTPUT partition.** |
| What to look at? | A quick selection: **Standard** for a first look at everything, **Quick** when time is short. The next screen lists every step, ticked from it: untick what you do not need (for example the slow hash triage). |
| Keep copies of files? | **Keep copies** as usual. **Memory only** if no copy of the drive's files may be kept: only the records stay. |
| Carve the unused space? | **No** at first. Choose `index` to see what carving would find, without keeping anything. |

Every screen has **Back**, and a last "Ready to start" screen lists your answers so you can
change one before anything starts. Before it starts, it shows the time and space for each step and
in total, and says so if
`OUTPUT` is too small. Steps that depend on the number of pictures, videos and documents are
estimated again once the file list is done. Then it runs on its own; the [guided analysis](03-the-analysis.md) page says what each step finds and copies.

## While it runs

* You can leave it. Each step is shown as it starts, and a failed step does not stop the run.
* If it is stopped (power, a full `OUTPUT`, Ctrl+C twice), start the guided analysis again and
  continue. To copy text from the window, use Ctrl+Shift+C.
* If AIRLOCK says a file matched a case hash list, read the message and consider escalating.

## When it ends

The **results page** opens by itself: links to the report and the review page, every results
file with its size and how to open it, the steps and the case's other runs. **AIRLOCK results**
in the dock opens it again. From there:

1. **AIRLOCK report**: read the summary first: failed and skipped steps are listed at the top.
2. **AIRLOCK review findings**: files by category, with cleared pictures and every detail.
3. **AIRLOCK ask the database**: questions in plain words, with the rows they come from.
4. **AIRLOCK help**: questions about using AIRLOCK, answered from this guide.

See [reading the results](04-the-results.md).

## Three things never to do

* Never unlock an evidence drive for writing.
* Never open, copy or move a file that screening flagged or that matched a case hash list.
* Never treat an AI description or answer as evidence: check it against the findings it cites.
