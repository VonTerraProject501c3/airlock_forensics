# 5. The local AI

AIRLOCK runs its AI models on the PC itself, with no network. They help you sort through a lot
of material quickly. They are never evidence, and everything they write is labelled with the
model and the prompt that made it (by their SHA-256 hashes), so the work can be repeated.

## What the models do

| Job | Model | Where it is used |
|---|---|---|
| **Screening** pictures and video frames | A nudity detector, and a picture classifier with labels for nudity, sexual activity, violence, blood, gore, injury and weapons | Images, Video, and pictures from thumbnail caches and carving |
| **Descriptions** of cleared pictures and video | The vision-language model | Images, Video |
| **Transcripts** of speech | A speech-to-text model | Video, Audio |
| **Summaries** of documents and transcripts | The vision-language model | Documents, Audio, Video |
| **Drafts** in the report | The vision-language model | The report's AI-generated paragraphs |
| **Questions** about a run | The vision-language model | AIRLOCK ask the database |

Screening decides what is kept: a picture or video that is flagged, or that could not be
screened, is deleted at once and never shown. A flag means a score passed a threshold; it does not
prove what a file shows. AIRLOCK never tries to estimate anyone's age.

## How many pictures are described

Every picture is screened. A description takes much longer (seconds for each picture on a
graphics card, a minute or so on the processor), so a run describes every flagged picture that
may be described and about 1,000 of the cleared ones. Which cleared ones is fixed by where each
file sits on the drive, not by what it shows, so a second run picks the same pictures. A drive
with fewer pictures than that has all of them described.

The results page says how many cleared pictures have no description yet. To have more described,
attach the drive again and open **AIRLOCK describe more pictures** from the menu. It asks which
run, then how many: the next batch, a number you type, every picture in one folder, or all of
them, and shows the time each choice takes. Each picture is read from the drive again and
screened again; none is kept. The new descriptions are added to the run's findings and the run
is signed again. You can stop it part-way and keep what was described.

**Videos are sampled first.** Screening a whole video takes minutes, so a run looks at about 20
frames spread over each video unless you chose the full screening in the wizard. A video with a
flagged frame is flagged. A video with none is reported as **sampled, not cleared**: a sample
can miss anything between two frames, so the video is not kept, transcribed or described, and
it cannot be opened from its finding. The results page says how many videos were only sampled.
To screen them over their whole length, attach the drive again and open
**AIRLOCK screen videos in full** from the menu. It asks which run and which videos (some, a
number you type, a folder, or all) and shows a rough time. A video that clears is then
transcribed and described; none is kept.

## Which model, on which part of the PC

At boot, `ai-probe` measures the graphics memory and picks the largest model that fits:

| Graphics memory | Model size |
|---|---|
| under 4 GB, or the processor only | 2B (the smallest) |
| 4 to 6 GB | 4B |
| 6 to 10 GB | 8B |
| 10 to 20 GB | 8B, higher precision |
| 20 GB and over | 32B |

Only the models staged on `ASSETS` can be used (the `default` profile stages the first three;
`full` stages all five). A PC with a separate graphics card and built-in graphics uses the
separate card when it has at least 4 GB.

Session start then checks that the model really runs there and answers correctly. If it does not,
you choose: the processor (dependable, slower), the built-in graphics (faster, but unreliable on
some PCs), or no AI for this boot. **AIRLOCK check this PC** (`airlock-check`) shows the graphics
devices, where the model runs, whether its answer was right and how fast it is, in one line; give
that result to whoever maintains your drives. `ai-selftest` runs the same test alone, and
`ai-benchmark` measures speed for each model.

## What to trust, and what not

* **Descriptions and summaries** can be wrong, can miss things, and can describe what is not
  there. Use them to decide what to look at, then look.
* **Report drafts** pass a code check that every value they cite is in the finding they cite.
  That check cannot tell whether a sentence means the right thing. You review every draft.
* **Answers in the ask window** come from the rows shown above them. Check the rows; a cited
  finding ID that was not among the rows is flagged.
* **A garbled reply** (mostly symbols, or the same few characters repeated) is treated as a
  failed answer and recorded as such, never shown as an answer. If you see many, the model is
  probably not running on the right device: run **AIRLOCK check this PC**.
* **Screening thresholds** are set in `/etc/airlock/screen-thresholds.json`. They are provisional
  and not yet measured against a validated test set. A file not flagged is "not flagged by this
  model at this threshold", not "safe".
* **Speed**: on the processor, a description can take a minute or more per picture. A run
  describes only a sample of the cleared pictures for that reason (see above); asking for all of
  them on a large drive can take days.
