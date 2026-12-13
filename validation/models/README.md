# Model benchmark (task 4H.12)

`ai-benchmark` on the drive measures every staged model tier the PC can run, through the same
sandboxed model server the analysis uses. Run it on the PC the drive is meant for (the
reference is a workstation with an 8 GB graphics card and 64 GB of memory); a build host
without such a card cannot stand in for it.

## What it measures

For each tier whose model files are staged:

| Mode | When | Use |
|---|---|---|
| `gpu` | the card holds the tier (its `min_vram_gib`) | all AI work; fails unless every layer is on the card |
| `cpu` | tier0 | all AI work on a PC with no usable card |
| `split` | the tier is too big for the card (`-ngl auto`, llama.cpp fits what it can) | the "ask the database" window only, where a few slow answers are acceptable |

Each run records the load time, tokens per second on a fixed neutral prompt, and the layers on
the card. With `--images DIR`, each picture in the folder is described with the image prompt in
force (`describe_image`; the flagged-image prompt of 4H.15 once it exists), and the run counts
answered, declined and empty replies, seconds per picture and sentences per answer. With
`DIR/expected.csv` (`file,words`, words separated by `;`), an answer containing one of a
picture's words is a hit; category words only, never age (hard rule 6).

## What it does not hold

No pictures or prompts with sensitive content are in this repository (hard rule 5), and the
project decided not to keep a neutral stand-in set either (decision log 2026-11-29): generated
shapes say nothing about how a model describes real photographs, so their numbers would prove
nothing. The refusal and accuracy figures exist only for a folder that a person
assembles and keeps on the PC.

## Results

`ai-benchmark` writes `OUTPUT/benchmarks/<UTC>/summary.json`: per run the tier, mode, model and
prompt SHA-256, times and counts, and the PC by capacity (usable card memory, system memory).
It names no file, description or device, so it can be copied into `results/` here as the
recorded result for those model hashes. `details.jsonl` (each answer, labelled AI-generated)
stays on OUTPUT.
