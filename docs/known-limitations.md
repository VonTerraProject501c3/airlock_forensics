# Known limitations

Read this before you rely on anything AIRLOCK reports. Every validation report and every case
report (`evidence-report`) links here. It lists what the tool cannot show, in plain words. Each
item says where it comes from: NIST IR 8354, a surviving risk in `docs/decision-log.md` (risk number), or
what the validation suite (`docs/validation.md`) measured.

## The three limitations every report states (NIST IR 8354)

In NIST's words, each followed by what it means for AIRLOCK:

1. **"As with any crime scene, not all evidence may be discovered."** A tool finds what its
   parsers understand. Overwritten, encrypted, damaged, or unfamiliar data can be missed.
   "Not found" never means "not there".
2. **"When recovering deleted files, the results may include extraneous material."** A deleted
   file's clusters can be reused. What comes back can mix the old file with later data, and a
   carved file can be a fragment or two files joined.
3. **"Examiners need to understand the meaning and significance of digital artifacts retrieved
   as they can change over different versions of operating systems or applications."** A
   recycle bin record, a USN record, or a timestamp rule means what it meant on the Windows
   version that wrote it. Check the meaning for the version on the drive.

Source: J. R. Lyle, B. Guttman, J. M. Butler, K. Sauerwein, C. Reed and C. E. Lloyd, *Digital
Investigation Techniques: A NIST Scientific Foundation Review*, NIST IR 8354, National
Institute of Standards and Technology, November 2022, chapter 5, page 52.
doi:10.6028/NIST.IR.8354 (<https://doi.org/10.6028/NIST.IR.8354>)

## What the analysis covers

* **NTFS only for most modules.** File inventory, recycle bin, deletion history, users, and
  timestomp patterns read NTFS volumes only. On exFAT and FAT volumes only the timeline and
  carving run; inventory and deleted-file listing are reported as unsupported. Measured on the
  synthetic exFAT set.
* **Small deleted files cannot be carved.** NTFS keeps files smaller than about 700 bytes
  inside their MFT record. Once deleted, they are not in unallocated space, so carving cannot
  bring them back. Measured: the first synthetic run missed three small deleted pictures until
  they were made larger.
* **Carved files have no name, folder, or times.** Only content and offset are known.
* **Orphan files can have one source** (task 4J.13). A deleted file whose folder record was
  reused is listed by MFTECmd under `PathUnknown`; The Sleuth Kit lists it under `$OrphanFiles`.
  On one development run fls's `$OrphanFiles` came back empty (exit 0) while MFTECmd listed
  many such files, so they were single-source rows and were missing from the file list other
  steps read (it comes from The Sleuth Kit). The cause was not reproduced on test volumes. A run
  where this happens now says so in a `coverage_limit` row with both counts and what fls says
  when the folder is listed on its own (`modules/inventory/fls-v<N>-orphans.body`).
* **Carving in place has three gaps** (task 4H.5). An E01 image is not carved in place: the
  packaged PhotoRec has no EWF support, so its unused space is copied to the output drive first.
  On a file system whose allocation map the carver cannot read, the whole volume is searched,
  and copies of live files are dropped only when the hash triage read those files (it skips
  files over its size limits, and a Custom run may leave it out). The `partial` mark comes from
  the carver's own log: a find it wrongly took for one contiguous run is not marked.
  bulk_extractor reads the whole volume in place, so its feature counts include used space.
  Each kind of feature gives at most 1,000 `feature` rows per volume, the first by offset; the
  row that counts the kind says how many more are only in the feature file
  (`modules/carve/bulk-v<N>/<kind>.txt`), and a value longer than 512 characters is cut in
  its row (task 4H.8). The text around a find (the feature file's third column) is not in a row.
* **A carve index is a list of leads, not of files** (task 4H.6). At the levels `index` and
  `chosen` a find that is not kept is hashed and deleted unseen: it is not screened, described
  or checked against the hash sets, so its entry says only type, size, sectors and hashes. A
  volume whose finds pile up past the fixed 4 GiB scratch budget is stopped and gets no list;
  carve it at the level `all`. For an E01 image the sectors of an entry count from the start
  of the copy of the unused space, which is deleted, so they cannot be read on the image
  itself. The carver's own bookkeeping file and its log stay in the run folder.
* **The carve set is a made layout** (task 4H.9). In `carve-synthetic.img` the picture in two
  parts was written whole and a live file's clusters were then moved between its parts in the
  image, because the file system driver does not fragment a file on request. The result on disk
  is what a fragmented deleted file leaves, but it is one layout with one gap: it does not show
  how the carver does on files in many parts. The `features` class is scored only where
  bulk_extractor is installed.
* **Carving later has limits** (task 4H.7). `--carve RUN_DIR` shows the drive is the same one by
  its size, serial and a hash of its first and last MiB, not by hashing all of it (except for a
  run made before that sample was recorded). Finds listed from an E01 image cannot be kept
  later: carve that image again in a new run. A find that was kept and then removed
  (`--purge-run`, or deleted by screening) is still marked kept in the list and is not written
  again. A run carved at the level `all` cannot be carved again.
* **Most cleared pictures of a large drive have no description until asked for** (task 4M.7).
  A run describes its flagged pictures and a fixed sample of about 1,000 cleared ones; the
  sample is picked by a hash of each file's place on the drive, not by what a picture shows,
  so a picture that matters can be outside it. Every picture is still screened. Describing
  more later (`--describe-more`) needs the drive attached again and reads each picture from it
  again; it does not cover carved pictures or pictures from thumbnail caches; in a
  memory-only run with spilling off, a picture too big for memory is left out without a row;
  and once it has added rows, the run cannot be carved later (carve in a new run of the
  case). The limit of 1,024 tokens a picture means the model sees a large picture at a lower
  resolution than before, so small text in it is more often missed. The time per picture at
  that limit is a planning figure until it is measured on real hardware.
* **NSRL known-file matches lag NIST by up to two quarterly releases.** The pinned set is the
  newest full Modern Minimal release (2026.03.1); NIST publishes later releases only as deltas,
  and AIRLOCK does not apply them. A file added to the NSRL after that release is not marked
  known.
* **The `full` profile needs a big drive for NSRL.** The pinned NSRL database is 182 GB
  unpacked. Provisioning puts it on root when root has room for it plus 16 GiB (a drive of about
  512 GB or more with the larger ASSETS), else on OUTPUT; on a smaller drive it refuses the NSRL
  step. There, copy the extracted database to another drive and set `nsrl_path`, or turn `nsrl`
  off in the profile.
* **Times shown to the second.** File system times in the timeline and the inventory index come
  from The Sleuth Kit at whole-second precision. The raw records keep 100-nanosecond precision.
* **Timestomp rows are inferences, not observations.** They point to patterns that changed times
  often leave, and each pattern has innocent causes (copying, extracting archives). A change made
  to both the `$STANDARD_INFORMATION` and `$FILE_NAME` times leaves none of these patterns and is
  not reported. Measured: a change made through `ntfs-3g` is not detected.
* **Accounts, devices and activity come from Windows and Linux records only** (tasks 4I.24 to
  4I.26). Account names, USB device history and each account's activity are read from Windows
  hives (`SAM`, `SOFTWARE`, `SYSTEM`, each profile's `NTUSER.DAT` and `UsrClass.dat`) and Linux
  `/etc/passwd`; macOS accounts and activity are not read. UserAssist entries in the pre-Windows 7
  layout are skipped. ShellBags name root folders, volumes and folders; other shell items
  (network places, control panel, phones) are listed by item type only, and a folder gets a time
  only when it was the most recent entry of its key. A drive is matched to a computer by the USB
  serial number the computer recorded and the serial the drive reports here, and by the volume
  serial number shortcut files record (NTFS volumes only); MBR disk signatures and GPT partition
  IDs in `MountedDevices` are listed but not matched to drives in the case. A matching serial
  says the numbers are the same, not that it is the same device: some devices and USB adapters
  report serials that are not unique.
* **Thumbnail caches are read by one parser and not described** (task 4I.28). Pictures cut out
  of `thumbcache_*.db` and `Thumbs.db` are screened and kept only if cleared, but no second
  reader checks the cut, and the model does not describe them. A `thumbcache` entry names the
  picture only by the cache's hash; `Thumbs.db` keeps the original name.
* **A whole-video description sees at most 16 frames** (task 4M.4). They are spread evenly
  over the video's length, each held to 256 tokens, so a short event between two frames is
  not in the description, and a video whose length cannot be read is not described.
  Screening is not limited this way: it covers the whole video or the video is not cleared.
  The limits are checked on the call only; how much memory a long video takes on real
  hardware is still to be measured.
* **One parser is often all there is.** The second parsers (EZ Tools, Dissect) are not always
  available: EZ Tools are staged only with the `eztools` feature, and Dissect reads the recycle
  bin only on a recognised Windows system. Rows marked `single_source` were not cross-checked.
* **Large drives are slow.** The Dissect MFT listing in the inventory module takes about 60
  milliseconds per file on the authoring machine, so a drive with several hundred thousand files
  needs hours for that step. Measured by the scale test (`validation/scale/`, task 4G.15).
* **The AI parts are triage.** Classifier flags have no independent error rates yet (risk 32,
  task 4B.16), so flag counts are unvalidated. Violence detection is weaker than nudity
  detection and gives false positives on medical, sports, and news pictures (risk 10). A file
  that is not flagged was "not flagged by this model at this threshold", not "safe".
* **Media screening samples video, and reads documents only as far as it can open them.** A
  video is screened from start to end, but only at sampled frames: one every 2 seconds, further
  apart for videos longer than 30 minutes (about 8 seconds at two hours), so a short scene
  between two frames can be missed. Videos whose frames do not reach the end, clips under about
  1 second (no frame is sampled), images with more than 64 frames or pages, and audio or
  document files whose content type cannot be confirmed (a document must have a document MIME
  type of its extension's family) are not cleared and not kept. An audio file whose cover art
  cannot be extracted and screened is not kept either, sound included. The pictures inside a
  document are screened (task 4L.1) and a document is kept only when they all clear, so a
  document whose inside cannot be read (password-protected, damaged, a 7-Zip or RAR
  attachment, a document nested more than one level deep, more than 2,000 pictures) is not kept.
  What the screening sees is each stored picture whole: a picture cut into strips is screened
  strip by strip, and in old binary Office files (`.doc`, `.xls`, `.ppt`) a picture is found
  only when it is stored whole or LibreOffice draws it (docs/workflows/media-screening.md).
* **A quick video pass is a sample, not a screening.** Unless the full screening is chosen, the
  Video step scores about 20 key frames of each video (task 4N.11). A video with no flagged
  frame is reported as "sampled": it is not cleared, not kept, not transcribed and not
  described, and `--open` refuses it, until "AIRLOCK screen videos in full" screens it over
  its whole length. A sample finds much less than the full pass: anything between two of its
  frames is missed. Carved videos in a quick run are sampled and removed, and the full pass on
  request does not cover them. Silent stretches are not given to the speech model (voice
  activity detection), so very quiet or masked speech can be left out of a transcript.
* **No one views flagged media, and AIRLOCK never estimates age.** Nothing in the pipeline would
  recognise child sexual abuse material unless the operator sees a sign elsewhere (risks 11
  and 31). If you suspect it: stop, do not open or copy the file, preserve the drive, and contact
  law enforcement.
* **AI-drafted report text can be wrong after the verifier passes.** The verifier checks that the
  cited values appear in the cited rows, not that the sentence means the right thing (risk 29).
  The examiner reviews every draft. AI fields can also differ between machines (risk 30).

## What the drive and the session can and cannot prove

* **The software read-only policy is not a write blocker.** Root can clear the read-only flags,
  and logging is not enforcement (risk 1). The write tracer counts write requests to the target;
  a count of zero is evidence, not a guarantee. Use a hardware write blocker with a NIST CFTT
  report on real evidence. The policy's own test results are in `validation/cftt/`.
* **An output-drive unlock is tied to one attach of one drive, as far as sysfs can tell.** The
  marker matches the disk's `diskseq`, WWN, serial and size. On kernels with `diskseq` (5.15 and
  later, including the image's) any re-plug or media change ends the unlock; a card reader that
  reports a media change re-locks the card. A drive with no `diskseq`, WWN or serial is refused.
* **The live ISO stops booting rather than scan other disks.** If the AIRLOCK medium is not
  found within 60 seconds, or an attached disk cannot be set read-only in the initramfs, the
  boot stops at the initramfs shell. When the read-only step failed, leaving that shell retries
  it; it does not skip it.
* **Mounting a hostile file system exposes kernel code.** `evidence-mount` is a convenience;
  analysis without mounting is the safe path (risk 2).
* **Read-directly mode leaves nothing to re-examine.** If the drive fails or is returned, no copy
  exists and no other tool can be run later (risk 28). A Full or carving run on a failing drive reads it
  several times and can finish it off (risk 15).
* **Times in logs are only as good as the PC clock.** There is no time sync (risk 27). The
  session records the operator's clock check; use it.
* **The parsers age.** The drive gets no security patches. Parser bugs fixed upstream stay until
  you reflash; the session warns once the image is older than 90 days (risk 26).
* **A build from the archive still needs Ubuntu's package snapshot.** `build.sh --mirror` takes
  every pinned file and hashed pip package from an archive drive, but apt still reads the
  dated `snapshot.ubuntu.com`. If that service went away, the Ubuntu packages would have to be
  mirrored too (a partial copy of the dated snapshot keeps Ubuntu's own signatures).
* **EZ Tools pins go out of date.** Their download links carry no version, so each upstream
  release replaces the file, and the fetcher refuses it (the SHA-256 no longer matches) until a
  newer AIRLOCK commit pins the new release. Until then, stage with a profile file whose
  features set `eztools` to false (`--profile FILE`); the second parsers are then missing, as
  the analysis says.
* **Staged files can be swapped.** Anyone holding the drive can change a hash set or a model on
  ASSETS. The check at each boot detects it and turns the feature off; it does not prevent it
  (risk 22).
* **No legal validation.** AIRLOCK has not been validated by any court, lab accreditation body,
  or regulator (risk 9). The validation suite shows what it found on known images; adopt it in
  your own validation before relying on it.
* **Actions are attributed to account SIDs, never people.** A SID shows which account owned or
  changed something, not who used the keyboard.
* **The run signature checks consistency, not who held the output drive.** The private key is on
  the AIRLOCK drive's root filesystem (root only), but the public key travels with the run.
  Anyone holding the output drive can change files, write a new `outputs.sha256` and sign it with
  a key of their own, and the commands in the run folder then pass. Only comparing the public-key
  SHA-256 with a record kept off the output drive (the `signing_key_created` and `outputs_signed`
  entries in the session log of the AIRLOCK drive that made the run, or your case notes) shows
  the key is AIRLOCK's. Root on the AIRLOCK drive, or anyone who can read its unencrypted root
  filesystem, can sign with the real key. Runs signed before the key moved used a key stored on
  the output drive, and their signatures prove nothing against a drive holder. Re-signing
  (`evidence-report`, `--purge-run`) refuses changed runs unless `--force` is given; a forced
  re-sign is logged and the earlier lists are kept as `outputs.sha256.prev-<n>`, but someone who
  can edit the drive can also delete those.

## What the validation suite does not cover yet

* The public reference sets (NIST CFReDS, Digital Corpora) are listed but not pinned: their
  hosts were not reachable when the list was written (task 4F.2). Until they are fetched and
  their ground truth converted, results come from the synthetic images only.
* The synthetic NTFS image has no live USN journal (`ntfs-3g` does not write one), so the live
  journal parser is checked by unit tests only; carved USN records are checked.
* EZ Tools and the AI models could not be obtained in the authoring environment; their rows
  were validated with stand-ins only.
* Autopsy's search server (Solr 8) is bound to 127.0.0.1 only by the
  `SOLR_OPTS="$SOLR_OPTS -Djetty.host=127.0.0.1"` line the role adds to the zip's
  `autopsy-solr.in.sh`; Autopsy's `autopsy-solr` script never reads `SOLR_JETTY_HOST`, so the
  launcher's export of it does not bind anything. goss checks that the line is in the file;
  this is checked against a stand-in zip only, and no VM test yet opens a case and checks that
  nothing listens off loopback (the goss listener check runs with no case open).
