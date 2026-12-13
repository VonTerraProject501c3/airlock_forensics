# How AIRLOCK works

This guide is for the person examining a drive with AIRLOCK. It explains, in plain words, what
each part does, what it writes, and what to do when something goes wrong. It is on the AIRLOCK
drive itself, so you can read it with no network: `/opt/airlock/repo/docs/guide/`. To ask a
question about it instead, open **AIRLOCK help** from the menu: it answers only from these guides
and quotes the section it used, or says when they do not cover the question.

AIRLOCK is a complete computer system on a USB drive. You start a PC from it, connect the drive
you want to examine (the **evidence drive**), and AIRLOCK reads that drive without changing it,
finds what is on it, and writes the results to its own `OUTPUT` partition. It never uses a
network. Everything it needs (tools, hash lists, AI models) was copied onto the drive before.

## The order of work

1. [The AIRLOCK drive](01-the-drive.md): its partitions, and what lives where.
2. [Session start](02-session-start.md): what happens when the desktop opens, and the
   questions it asks.
3. [The guided analysis](03-the-analysis.md): each choice in `forensic-analyze`, each step,
   what it finds, what it copies, and how long it takes.
4. [Reading the results](04-the-results.md): the report, the review window, the database, and
   asking questions about a run.
5. [The local AI](05-the-ai.md): what the models do, where they run, and their limits.
6. [When something goes wrong](06-when-something-fails.md): what the common messages mean and
   what to do.

The forensic practice behind these choices (authority, preservation, triage or a full copy, chain
of custody, documentation, contraband and escalation, reporting) is in two practice guides, each
point tied to its published source and to what AIRLOCK does about it. They are not legal advice.

* [The incident response view](practice-incident-response.md): an organisation examining its own
  systems after a security incident.
* [The law-enforcement view](practice-law-enforcement.md): examinations that may be used in a
  criminal case.

## Five things to remember

* **Authority first.** Only examine a drive when you have the owner's permission or the legal
  authority to do so. AIRLOCK asks, and records your answer.
* **A hardware write blocker is the real protection.** AIRLOCK also keeps every attached drive
  read-only in software (its *software read-only policy*). That is a second layer, not a write
  blocker.
* **Nothing is changed on the evidence drive.** AIRLOCK never mounts it for analysis; it reads it
  read-only and counts any write requests the kernel sees (the answer should be 0).
* **Copies are made, and you can choose fewer.** Pictures, video, audio and documents are copied
  to `OUTPUT` so they can be screened and described. Pictures and video that screening flags are
  deleted at once and never shown.
* **AI output is a draft.** Every AI-written line is labelled with the model and prompt that made
  it. It is never evidence. Check it against the findings it cites.

## Where things are on the running system

| What | Where |
|---|---|
| This guide and the other documents | `/opt/airlock/repo/docs/` |
| Results of each run | `OUTPUT/cases/<case>/<run>/` (on the desktop: the OUTPUT drive) |
| The review page and the questions you asked | `OUTPUT/review/<case>/<run>/` |
| The session log | `/var/log/forensic-session/current.log` |
| Settings (screening thresholds, AI choice) | `/etc/airlock/`, `/run/airlock/` |
| Commands | `/usr/local/bin/` (the AIRLOCK menu entries start them for you) |
