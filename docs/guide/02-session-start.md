# 2. Session start

When the desktop opens, a terminal starts **AIRLOCK session start** (`forensic-session-start`).
It opens a new session log, the record of everything you do until the next session start. You
can run it again from the menu at any time; each run starts a new log.

It runs seven steps and announces each as it starts, "Step 3 of 7: Checking the clock", with what
it does, why, and roughly how long. Only the first steps need you; after the write-blocker
question you can walk away.

## The three questions

They come first, so you can walk away while the checks run.

1. **Authority.** Do you have the owner's permission or the legal authority to examine the
   drives you will use? If you answer no, AIRLOCK stops. Your answer is recorded.
2. **The clock.** AIRLOCK has no network, so nothing sets the PC's clock. The first time, pick
   your time zone (it is remembered on the drive). You see the PC's time in your zone and in
   UTC. Look at a trusted clock (a phone on network time) and **type the time it shows**, as
   HH:MM in your zone; Enter alone is not an answer. Within two minutes the clock is recorded as
   right; otherwise AIRLOCK records the difference and **never changes the clock**: every run
   and report shows the difference, so every time can be corrected. A difference of whole hours
   means the PC keeps its clock in local time, as Windows does; AIRLOCK says so.

   If you find out later that the clock was off during a run, open
   **AIRLOCK correct a run's clock** from the menu on the same PC. It shows the PC's time, you
   type the time a trusted clock shows, and it lists the finished runs, ticking those whose own
   clock check did not find the difference. Each run you keep ticked gets a signed correction:
   its own times are kept, and the report says how to correct them.
3. **A hardware write blocker.** Are you using one? Say which. The answer is recorded and the
   guided analysis reuses it for this boot.

## What it records

After the questions it records, each as one line in the log:

* the system and its version, every tool's version (a missing tool is recorded as missing);
* every drive attached, and whether each one is read-only;
* radios (Wi-Fi, Bluetooth) and network devices, of which there should be none but the internal
  loopback;
* how old this AIRLOCK image is;
* **the integrity of AIRLOCK's own files:** every file on `ASSETS` is hashed and compared with
  the signed manifest. This is the step "Checking that AIRLOCK's own files are intact", and it
  can take some minutes. A missing or changed file is a warning.

## The local AI check

Then it loads the local AI model once, to check that it runs on the graphics card chosen for it
and that it answers a simple question correctly. This takes up to a few minutes. When it ends it
prints one line, for example which model, on which card, and how fast.

If the model could not run on the card chosen for it, you are asked how the AI should work until
the PC is restarted:

| Choice | What it means |
|---|---|
| `cpu` (the default) | Use the processor: slower, but dependable. |
| `integrated` | Use the built-in graphics: faster than the processor, but on some PCs it gave unreadable answers. |
| `off` | No AI until the next boot: no descriptions, summaries or questions. Everything else works. |

Then run **AIRLOCK check this PC** (`airlock-check`) and keep its result: it shows where the model
really runs on this PC, and writes the details to `OUTPUT/checks/` to send back.

## The summary

Session start ends with the log's path, the image's build date, the AI line, and any warnings:

* the image is older than 90 days: make a new drive from a current image;
* a drive other than the AIRLOCK drive is writable;
* a radio or a network device is on;
* files on `ASSETS` are missing or changed: run the fetcher again on the build computer;
* the clock was not checked, or is more than a minute off.

No warnings means you can start. The Start-here guide then opens in its own window, and the
terminal asks "Start the guided analysis now?" (Enter means yes). Answer no to start it later
from the menu (**AIRLOCK guided analysis**).
