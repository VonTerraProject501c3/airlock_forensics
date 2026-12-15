# Media screening runbook

How AIRLOCK screens images and videos for sexual and violent content, describes them with a
local model (all but those flagged as sexual), and what you must do if you suspect child sexual
abuse material. Tasks 4B.6 to
4B.9, 4B.14, 4B.17, 4B.18.

**Everything in this runbook is triage, never evidence.** A screening score or a description is
a pointer to a file. The finding is always the file itself and its metadata.

## The rule that comes first: stop and report

If anything you see while working on a drive makes you suspect child sexual abuse material (a
file name, a folder name, a description of a cleared file, a count, anything):

1. **Stop.** Do not open, view, copy, move, or delete the file, or any other file from the drive.
2. Run the stop control:

   ```bash
   sudo forensic-escalate --finding F-000123 --yes
   ```

   (or `--path` with the path shown in the findings, if there is no finding ID). It halts the
   running analysis, freezes every export folder, and records only the path, the finding ID,
   and the SHA-256. It never opens the file.
3. Leave the evidence drive and the AIRLOCK stick as they are.
4. Contact law enforcement. In the United States: the FBI (tips.fbi.gov) or your local
   Internet Crimes Against Children (ICAC) task force. Elsewhere: your national police.
5. Tell them the case ID, run ID, finding ID, path, and SHA-256 that `forensic-escalate`
   printed. Do not describe or reproduce the content.

AIRLOCK does **not** estimate age and has no child-content detector (decision log,
2026-11-10). No part of the pipeline can tell you whether material shows a minor. Nobody looks
at flagged media, and a picture flagged as sexual gets only a short clinical description that
never states or suggests an age (task 4H.15), so nothing in AIRLOCK would recognise such
material on its own (surviving risk 31); you are the control.

## What happens to each image and video

```
inventory -> export -> hash -> metadata -> SCREEN -> cleared          -> kept, described
                                             |      flagged, not sexual -> described, then deleted
                                             |      flagged as sexual   -> picture: clinical description
                                             |                             (<= 2 sentences, no age), then
                                             |                             deleted; video: deleted at once
                                             |      error               -> deleted at once, not described
                                             +-> rows: scores, thresholds, verdict
```

1. **Export.** The file is copied from the evidence with `icat` into
   `modules/<module>/export/.pending/` on the output drive. The evidence is never mounted or
   written.
2. **Screen.** Two classifiers score it on the CPU, in a sandbox with no network:
   * NudeNet, a detector of exposed body parts; its highest confidence is the *nudity score*;
   * SigLIP zero-shot labels: nudity, sexual activity, violence, weapon, gore, blood, injury,
     neutral. Each label gets its own score from 0 to 1 (a sigmoid per label, as SigLIP is
     trained; decision log 2026-11-21), so a picture that matches none of them scores low on
     all of them.
   Images with several frames or pages (animated GIF, WebP and PNG, multi-page TIFF): every
   frame is scored, up to 64 (`image.max_frames`); any frame at or above a threshold flags the
   file. A file with more frames than that is not cleared (verdict *error*) unless a scored
   frame already flags it.
   Videos: frames from start to end of the video stream, one every 2 seconds
   (`video.frame_interval_s`), or further apart when the video is too long for 900 frames
   (`video.max_frames`) at that rate: a two-hour video is sampled about every 8 seconds. Scene
   changes fill what is left of the 900, and cover art (attached pictures) is scored too. Each
   frame is scored like an image; any flagged frame flags the video, and the screening row lists
   the times of the flagged frames and the span the frames cover ("one frame every 8.02 s,
   covering 0.0 to 7196.4 s of 7200.0 s"). A video is **not cleared** (verdict *error*) when the
   frames do not reach its end: ffmpeg stopped with an error, the video runs past the length its
   header records, the length is unknown and the frame limit ran out, or it has more than one
   video stream. Frames are deleted as soon as they are scored. A clip shorter than about half
   the frame interval (under 1 s at the shipped 2 s) can yield no frame at all; it is then not
   cleared and not kept.
   **Quick or full** (task 4N.11, decision log 2026-12-13). The above is the *full*
   screening, and it takes minutes a video. A run does the *quick* pass unless you choose
   "full" in the wizard (`--video-screening full`): about 20 key frames spread evenly over
   each video (`video.sample_frames` in `/etc/airlock/ai-tiers.json`). A flagged frame flags
   the video. A video with none flagged is **sampled, not cleared**: its row says so, no copy
   is kept, and it is not transcribed or described. One row (`video_sample`) and the results
   page say how many. To screen them over their whole length, open **AIRLOCK screen videos in
   full** from the menu with the drive attached (`forensic-analyze --video-more`): some, a
   number you give, a folder, or all. Each is read from the drive again and screened in full;
   a cleared one is transcribed and described; none is kept; the rows are added after the
   run's others and the run is signed again. Videos recovered by carving are not covered.
   Audio and documents are not screened, but their real content type is checked first
   (ffprobe streams, exiftool MIME type, magic bytes):
   * **Audio.** Sound only: kept and transcribed. Sound with embedded pictures (ID3 cover art
     in an MP3, a `covr` picture in an M4A): each picture is extracted with ffmpeg and screened;
     the file is kept, and transcribed, only if every picture clears (screening row text
     "embedded picture screened: ..."). If a picture cannot be extracted or scored, the whole
     file is not kept, because the sound cannot be kept apart from the unscreened picture
     without changing the file: `screen_error` row "Not screened (embedded picture could not
     be screened: ...)". A video under an audio name (a clip renamed `.m4a`) is screened like
     any video, frames over its whole length, and kept only if cleared; a cleared one is then
     transcribed and the transcript summarised like any cleared sound file (as the video
     module does for a cleared video), but its pictures are never described. A still picture
     under an audio name is screened like an image and is neither transcribed nor described.
     A file ffprobe cannot read is not kept.
   * **Documents.** A file is kept only if exiftool's MIME type is a document of the family its
     extension claims (PDF; Word, OpenDocument text, RTF, WordPerfect, Works; Excel,
     OpenDocument spreadsheet, CSV; PowerPoint, OpenDocument presentation; plain text, HTML,
     XML, JSON, e-mail; the list is `DOCUMENT_MIME` in `airlock_ai/documents.py`), and ffprobe
     cannot read a picture or video stream from it. A picture or video under a document name
     (a photo renamed `.txt`; a Y4M video, which exiftool calls `text/plain`; MXF or SWF video
     or a Photoshop file renamed `.doc`, `.xls` or `.ppt`) is screened like an image or a video,
     kept only if cleared, and never read as a document (no text, no summary). Anything else
     under a document name (an archive, a database, sound, a type nobody can name that does
     not look like a document or text) is not kept. A document of the right type then has the
     pictures and videos inside it screened (task 4L.1): a PDF's pictures (`pdfimages`) and
     attached files (`pdfdetach`); the members of a Word, Excel, PowerPoint or OpenDocument
     package; e-mail attachments and inline parts; `data:` pictures in HTML or XML; RTF
     pictures; pictures stored whole in an old `.doc`, `.xls` or `.ppt`. A file that is not a
     ZIP package (or that holds EMF, WMF or SVG drawings) is also drawn by LibreOffice to PDF
     and those pictures screened. One flagged picture flags the document; it is kept only if
     everything inside clears, and a part that could not be opened or screened keeps it from
     clearing (`screen_error` "Not screened (not every picture inside could be screened)", its
     text naming the part). A document flagged as anything but sexual is read and summarised
     from its pending copy, then deleted. The screening rows' text says how many pictures were
     screened and where a flagged one sat.
   Files whose type cannot be confirmed are deleted like unscreened pictures, with a
   `screen_error` row "Not screened (content type mismatch: ...)" that names what exiftool and
   ffprobe reported.
3. **Verdict.**
   * *flagged*: the nudity score, or any label score other than neutral, is at or above its
     threshold. Its category is *sexual* (the nudity detector or the nudity and sexual activity
     labels), *violent* (violence, weapon, gore, blood, injury), or both;
   * *cleared*: every score is below its threshold;
   * *error*: the file could not be scored.
   A copy that holds only zero bytes is not given to the classifiers at all (task 4M.8): it is
   what a deleted picture or video gives when its space has since been cleared, and there is
   nothing in it to screen. It is not kept and not described, like any file that was not
   screened; its `screen_error` row says "Not screened (the copy holds only zero bytes, so there
   is nothing to screen)", and the step counts it as `no_content`. A picture exiftool cannot
   read gets an `image_metadata` row with exiftool's own reason ("Entire file is binary zeros",
   "Unknown file type"). A video whose streams ffprobe lists with no sound track is not
   transcribed (`no_sound`).
   **Which cleared pictures are described** (task 4M.7, decision log 2026-12-06). A
   description takes seconds and screening a fraction of one, so on a drive with many pictures
   the Images step describes every flagged picture that may be described (point 4) and a
   sample of about 1,000 of the cleared ones (`describe.sample_pictures` in
   `/etc/airlock/ai-tiers.json`). The sample is picked by the SHA-256 of each file's volume
   and inode, so a second run picks the same pictures, and nothing a picture shows or is
   named decides it. A step with fewer pictures than the sample describes all of them. One
   row (`ai_describe_sample`) and the results page say how many cleared pictures have no
   description. To describe more, open **AIRLOCK describe more pictures** from the menu with
   the drive attached (`forensic-analyze --describe-more`): the next batch, a number you
   give, a folder, or all of them. Each picture is read from the drive again, screened again
   and described only when it is still cleared; none is kept; the new rows are added after
   the run's others and the run is signed again. `forensic-analyze --describe-pictures all`
   describes every cleared picture in the run itself.
4. **Flagged files are never kept, copied on, or shown.** What you learn about them depends on
   the category (decision log 2026-11-21):
   * flagged as *violent* only: the description model describes it from its pending copy (a
     video's sound is transcribed and summarised too), so you know what it shows without
     seeing it; then the copy is deleted. The description row says "of a file flagged as
     violent" and carries `sensitive_flag`;
   * flagged as *sexual* (alone or with violent): a **picture** gets only a short clinical
     description from its pending copy (task 4H.15; prompt `describe_flagged`): at most two
     sentences at category level (nudity, the general kind of activity, how many people, the
     setting, objects, photo or drawing, visible text), never an age and no graphic words.
     An output check (`prompts/describe_flagged_rules.json`, its SHA-256 in the row) withholds
     any answer with an age word or a graphic word anywhere in it: the row is then
     `ai_description_withheld` and keeps no text. An answer that passes and runs to more than
     two sentences is shown as its first two, and the row says so (task 4M.6). The copy is
     deleted after it. A **video** flagged as sexual is deleted at once
     and never described. A `screen_detections` row lists what the nudity detector found
     too. AIRLOCK cannot tell whether the people in a picture are adults, which is why no
     description ever states an age.
5. **Error files** are deleted straight away and never described. Their rows (path, hash,
   scores, thresholds, verdict) stay in the findings so you can count them and escalate.
6. **Cleared files** stay in `export/` and go to the description model. A refusal or an empty
   answer from the model is recorded as `model_declined`; no file is ever dropped.

AIRLOCK shows a picture in one place only: the review page (`forensic-view --review`, task
4I.27), and only a picture that screening cleared and whose kept copy is in the run's signed
list with its recorded hash. A flagged or unscreened picture is a grey tile there, never the
picture; its tile says which score was at or over which threshold, and its details pane lists
every screening row's model, score and threshold (task 4O.1). Thumbnails are off in the desktop (task 5.1) and the report summarises sensitive
categories from counts and scores only. Thumbnail
caches on the evidence (`thumbcache_*.db`, `Thumbs.db`, task 4I.28) are read in the sandbox and
each picture in them goes through the same screening as any image: a cleared one is kept in
`modules/images/export/thumbnails/` (a `thumbnail` row names the cache, the entry and, for
`Thumbs.db`, the original file name and time), a flagged or unscreened one is deleted at once and
only its hashes are recorded. Thumbnails are not described by the model. A thumbnail of a
deleted picture shows that the picture existed without any copy of the picture itself.

## What a threshold means

Thresholds are in `/etc/airlock/screen-thresholds.json` (schema 2, `"scoring": "sigmoid"`; a
file with the old softmax thresholds is refused). Shipped values, **provisional and
unvalidated** until task 4B.16 measures them (`"validated": false`):

| Score | Threshold |
|---|---|
| nudity detector | 0.30 |
| nudity (label) | 0.001 |
| sexual activity | 0.001 |
| violence | 0.001 |
| weapon | 0.001 |
| gore | 0.001 |
| blood | 0.001 |
| injury | 0.001 |

* A score at or above its threshold flags the file. **Lower thresholds flag more files**: more
  false flags, fewer missed ones. A sigmoid label score is small unless the model sees the label
  at all, so the label thresholds are low on purpose: a false *sexual* flag costs a file its
  description; a missed one lets the model describe it.
* How 0.001 was chosen (2026-11-21, the shipped SigLIP export): 20 generated neutral pictures
  and 8 everyday photos (a picnic, a dog, a crowd, a cake, a beach, pasta, boxing) scored at
  most 0.00024 on any label; a surgery photo scored 0.0052 for injury; photos of a revolver and
  of soldiers with rifles scored 0.0099 to 0.27 for weapon, while kitchen knives scored about 0.
  No sexual or violent pictures were used (none may be held for this project), so the sexual
  and violent labels' detection rates are unknown until task 4B.16. The nudity detector stays
  at 0.30; it scored a boxing photo 0.36 (a false sexual flag: that file is not described).
* The thresholds file's SHA-256 is recorded in every `screen.csv` and in `run.json`, so you can
  show which values were used.
* To change them, edit a copy and pass it with `evidence-screen --thresholds FILE`, or change
  the file on the image and record why in your case notes. Measured error rates per release are
  in `validation/classifiers/README.md` (task 4B.16). Until a release has them, flag counts are
  unvalidated.

## What a flag does and does not prove

* A flag means **these models scored this file at or above these thresholds**. It does not
  prove what the file shows. Zero-shot violence labels misfire on medical, sports, and news
  images; detectors miss stylised, low-resolution, or partly hidden content (surviving risk 10).
* A cleared file is **"not flagged by this model at this threshold"**, never "safe". Use that
  wording in notes and reports.
* No score says anything about a person's age.
* A description is AI-generated, can be wrong, and is never evidence. It carries the model's
  SHA-256, the fixed prompt's SHA-256, the tier, and the seed, so it can be reproduced.

## Running it by hand

Inside `forensic-analyze` (Standard or Full preset) the images, video, audio, and documents
modules do all of this for you. On their own:

```bash
ai-probe                                      # which model tier this PC can run
evidence-screen /path/to/files -r -o screen.csv
evidence-describe /path/to/files/*.jpg -o describe.csv --screen-csv screen.csv
```

`evidence-describe` refuses images and videos without a `--screen-csv`, and only sends files
whose SHA-256 the screen file lists as cleared (it hashes each file again first). It starts the
local model server on 127.0.0.1 only for as long as it runs. Documents and audio need no screen
file: their text and transcripts are sent to the model only inside a delimited data block, with
a fixed prompt that says the block is data and never instructions.

## Files written

| File | Holds |
|---|---|
| `screen.csv` | path, SHA-256, verdict, category, nudity score, one score per label, reasons, model IDs and SHA-256s, label-prompt SHA-256, thresholds and their SHA-256 |
| `describe.csv` | path, SHA-256, kind, status (`described`, `model_declined`, `not_cleared`, `error`), description, model and projector SHA-256, prompt ID and SHA-256, tier, seed |
| `findings.jsonl` rows | `screen_nudity`, `screen_labels` (score, label, threshold, `sensitive_flag`), `ai_image`, `ai_video`, `ai_audio_transcript`, `ai_audio_summary`, `ai_document_summary`, `ai_document_ocr`, `model_declined`; every AI row is `ai_generated` with `model_sha256` and `prompt_sha256` |
| `escalation.json`, `ESCALATED` | written by `forensic-escalate`: path, finding ID, SHA-256 only |

## Limits

* The classifiers see pictures only. Audio is transcribed, not screened.
* On a drive with more pictures than the sample, most cleared pictures have no description
  until you ask for it; describing more does not cover carved pictures or thumbnails. A
  picture takes at most 1,024 tokens of the model's prompt (`llama.image_max_tokens`), so
  fine detail in a large picture can be missed. See docs/known-limitations.md.
* Video screening samples frames; content shorter than the gap between two frames can fall
  between them. The gap grows with the length (2 s up to 30 minutes, about 8 s at two hours,
  about 16 s at four hours with the shipped limit of 900 frames). Raise `video.max_frames` for
  closer sampling at the cost of time.
* Pictures inside documents are screened as stored: a picture cut into strips is screened strip
  by strip, and a picture inside an old binary Office file is found only when it is stored
  whole or LibreOffice draws it. Archives other than ZIP (7-Zip, RAR) inside a document are not
  opened, so such a document is not kept. See docs/known-limitations.md.
* Spreadsheet text comes from LibreOffice's CSV export of every sheet, joined in workbook order
  under "=== Sheet N: NAME ===" headings. Charts, pictures and comments are not exported. A
  LibreOffice older than 7.2 exports the first sheet only; the `document_text` row's method
  then says "first sheet only" (the image ships a newer one).
* `v_flags` in `case.sqlite` and the report's media screening table hold media screening rows
  only (`screen_*` and `carved_media_removed` rows of the images, video, audio and documents
  categories). Hash and malware similarity hits are in `v_hash_hits`.
* A copy of a file exists in `export/.pending/` for the seconds between export and screening.
  A flagged copy is deleted then, but deletion on a flash drive does not guarantee the bytes are
  gone from the flash cells. Keep output drives under the same control as the evidence.
* Model output on a GPU may differ slightly between machines even with greedy decoding; AI rows
  are outside the determinism guarantee (surviving risk 30).
