"""AIRLOCK help (task 4I.20): a conversation about using AIRLOCK, answered only from the guides.

``airlock-help`` (menu entry "AIRLOCK help") answers questions such as "how do I continue a
stopped run?" from the guides on the drive (``docs/guide/``, tasks 4I.21 and 4I.22), never from
the model's own knowledge:

1. The guides are split into sections (one per ``##`` heading) and the sections that best match
   the question are found by word overlap, weighted by how rare each word is (no model).
2. The local model gets the question, the earlier questions and answers of this conversation,
   and those sections, each in a data block, with the ``help_answer`` prompt: answer only from the
   sections and cite the section used as ``[file#heading]``, or reply ``NOT_COVERED``.
3. Code checks the citations: an answer that cites no section it was given is not shown as an
   answer; the help says the guides do not cover the question and lists the closest sections.
   For each section cited, the start of that section is quoted from the guide itself (by code,
   not by the model), so the analyst can read the source.

With the AI off, or no section matching, it shows the closest sections only. Answers are
labelled as AI output with the model and prompt SHA-256. Nothing here reads evidence.
"""

from __future__ import annotations

import argparse
import contextlib
import math
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from airlock_ai import config as cfgmod
from airlock_ai import datablock, llm
from airlock_common import paths, sessionlog

TOOL = "airlock-help"
AI_LABEL = "AI-written answer from the AIRLOCK guides; check the quoted section"
NOT_COVERED = "NOT_COVERED"
TOP_SECTIONS = 3
SECTION_CHARS = 3500
QUOTE_CHARS = 500
HISTORY_TURNS = 4
HISTORY_CHARS = 2500
ANSWER_TOKENS = 450
_WORD = re.compile(r"[a-z0-9][a-z0-9'-]*")
_CITE = re.compile(r"\[([A-Za-z0-9._-]+\.md#[^\[\]]+)\]")
STOP = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "can",
        "do",
        "does",
        "for",
        "from",
        "how",
        "i",
        "if",
        "in",
        "is",
        "it",
        "its",
        "me",
        "my",
        "of",
        "on",
        "or",
        "the",
        "this",
        "to",
        "was",
        "what",
        "when",
        "where",
        "which",
        "who",
        "why",
        "will",
        "with",
        "you",
        "your",
    }
)


class HelpError(RuntimeError):
    """The question could not be answered; the text says why."""


@dataclass(frozen=True)
class Section:
    file: str
    heading: str
    text: str

    @property
    def ref(self) -> str:
        return f"{self.file}#{self.heading}"


@dataclass
class Answer:
    text: str
    covered: bool
    given: list[str]
    cited: list[str] = field(default_factory=list)
    quotes: list[tuple[str, str]] = field(default_factory=list)
    model_id: str = ""
    model_sha256: str = ""
    prompt_sha256: str = ""
    label: str = AI_LABEL


def guide_dir() -> Path:
    return paths.repo_dir() / "docs" / "guide"


def load_sections(folder: Path | None = None) -> list[Section]:
    """Every ``##`` section of every guide file (the text before the first one under the title)."""
    out: list[Section] = []
    for p in sorted((folder or guide_dir()).glob("*.md")):
        heading, lines = "", []
        for line in p.read_text(encoding="utf-8").splitlines():
            if line.startswith("# ") and not heading and not lines:
                heading = line[2:].strip()
                continue
            if line.startswith("## "):
                if "".join(lines).strip():
                    out.append(Section(p.name, heading, "\n".join(lines).strip()))
                heading, lines = line[3:].strip(), []
                continue
            lines.append(line)
        if "".join(lines).strip():
            out.append(Section(p.name, heading, "\n".join(lines).strip()))
    return out


def _words(text: str) -> list[str]:
    return [w for w in _WORD.findall(text.lower()) if w not in STOP and len(w) > 1]


def search(sections: list[Section], question: str, k: int = TOP_SECTIONS) -> list[Section]:
    """The ``k`` sections that share the most rare words with the question (heading words
    count double); none when nothing matches."""
    terms = set(_words(question))
    if not terms or not sections:
        return []
    docs = [Counter(_words(s.heading) * 2 + _words(s.text)) for s in sections]
    n = len(docs)
    scored = []
    for i, d in enumerate(docs):
        score = 0.0
        for t in terms:
            if d[t]:
                df = sum(1 for x in docs if x[t])
                score += math.log(1 + n / df) * (1 + math.log(d[t]))
        if score > 0:
            scored.append((score, -i, sections[i]))
    scored.sort(reverse=True)
    return [s for _score, _i, s in scored[:k]]


def quote(section: Section) -> str:
    text = " ".join(section.text.split())
    return text if len(text) <= QUOTE_CHARS else text[:QUOTE_CHARS].rsplit(" ", 1)[0] + " ..."


@dataclass
class Conversation:
    turns: list[tuple[str, Answer]] = field(default_factory=list)

    def history(self) -> str:
        parts = [
            f"Question: {q}\nAnswer: {a.text if a.covered else '(not covered by the guides)'}"
            for q, a in self.turns[-HISTORY_TURNS:]
        ]
        return "\n\n".join(parts)[-HISTORY_CHARS:]


def not_covered(found: list[Section], why: str = "") -> Answer:
    closest = "; ".join(s.ref for s in found)
    text = "The guides do not cover this question" + (f" ({why})" if why else "") + "."
    if closest:
        text += f" The closest sections are: {closest}."
    return Answer(text, False, [s.ref for s in found], quotes=[(s.ref, quote(s)) for s in found])


def answer(
    client: llm.LlamaClient | None,
    sections: list[Section],
    question: str,
    conversation: Conversation | None = None,
) -> Answer:
    """One turn. With no client (AI off), the closest sections only."""
    found = search(sections, question)
    if not found:
        out = not_covered([], "no section matches its words")
    elif client is None:
        out = not_covered(found, "the AI is off, so here are the closest sections")
    else:
        out = _ask_model(client, found, question, conversation)
    if conversation is not None:
        conversation.turns.append((question, out))
    return out


def _ask_model(
    client: llm.LlamaClient,
    found: list[Section],
    question: str,
    conversation: Conversation | None,
) -> Answer:
    prompt = cfgmod.load_prompt("help_answer")
    info = llm.model_info(client)
    body = "\n\n".join(f"[{s.ref}]\n{s.text[:SECTION_CHARS]}" for s in found)
    text = datablock.wrap(question, kind="analyst question", max_chars=2000)
    earlier = conversation.history() if conversation is not None else ""
    if earlier:
        text += "\n" + datablock.wrap(earlier, kind="earlier questions and answers",
                                      max_chars=HISTORY_CHARS)  # fmt: skip
    text += "\n" + datablock.wrap(body, kind="guide sections", max_chars=SECTION_CHARS * 4)
    reply = client.chat(prompt.text, text=text, seed=42, max_tokens=ANSWER_TOKENS)
    if reply.garbled:
        raise HelpError(f"{llm.GARBLED_DETAIL}. Check the AI with airlock-check")
    given = {s.ref: s for s in found}
    if reply.declined or NOT_COVERED in reply.text:
        return not_covered(found)
    cited = [c for c in dict.fromkeys(_CITE.findall(reply.text)) if c in given]
    if not cited:  # an answer that names no section it was given is not an answer from them
        return not_covered(found, "the answer did not point to a section of them")
    return Answer(
        text=reply.text.strip(),
        covered=True,
        given=list(given),
        cited=cited,
        quotes=[(c, quote(given[c])) for c in cited],
        model_id=info.model_id,
        model_sha256=info.model_sha256,
        prompt_sha256=prompt.sha256,
    )


def render(a: Answer) -> str:
    lines = []
    if a.covered:
        lines += [f"[{a.label}]", a.text, ""]
    else:
        lines += [a.text, ""]
    for ref, text in a.quotes:
        lines += [f"From the guide, {ref.replace('#', ', section ')}:", f"  {text}", ""]
    if a.covered:
        lines.append(
            f"Model {a.model_id} SHA-256 {a.model_sha256}; prompt SHA-256 {a.prompt_sha256}"
        )
    lines.append(f"The guides are in {guide_dir()}.")
    return "\n".join(lines)


INTRO = (
    "AIRLOCK help. Ask how to use AIRLOCK, for example 'how do I continue a stopped run?'. "
    "Answers come only from the guides on this drive, with the section they used. Type 'new' "
    "to start a new conversation, 'quit' to leave."
)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog=TOOL, description=INTRO)
    ap.add_argument("--question", help="answer one question and exit")
    ap.add_argument("--no-ai", action="store_true", help="show the closest sections only")
    args = ap.parse_args(argv)
    sections = load_sections()
    if not sections:
        print(f"{TOOL}: the guides are not on this drive ({guide_dir()}).", file=sys.stderr)
        return 1
    client: llm.LlamaClient | None = None if args.no_ai else llm.LlamaClient(timeout=900)
    with contextlib.ExitStack() as stack:
        if client is not None:
            try:
                print("Loading the local model ...")
                stack.enter_context(llm.LlamaServer(client))
            except (llm.LlmError, OSError) as exc:
                print(f"The AI is not available ({exc}); showing the closest sections instead.")
                client = None
        return _loop(client, sections, args.question)


def _next(questions: list[str] | None) -> str | None:
    """The next question: from ``--question``, else typed; None to stop."""
    if questions is not None:
        return questions.pop() if questions else None
    try:
        return input("\nQuestion: ").strip()
    except (EOFError, KeyboardInterrupt):
        return None


def _loop(client: llm.LlamaClient | None, sections: list[Section], one: str | None) -> int:
    conv = Conversation()
    questions = [one] if one else None
    if questions is None:
        print(INTRO)
    while (q := _next(questions)) is not None:
        if q.lower() in ("quit", "exit"):
            break
        if q.lower() == "new":
            conv = Conversation()
            print("New conversation.")
            continue
        if not q:
            continue
        try:
            a = answer(client, sections, q, conv)
        except (HelpError, llm.LlmError) as exc:
            a = not_covered(search(sections, q), f"the AI failed: {exc}")
        print(render(a))
        with contextlib.suppress(OSError):
            sessionlog.log_event(TOOL, "help_question", covered=a.covered, cited=a.cited)
    return 0
