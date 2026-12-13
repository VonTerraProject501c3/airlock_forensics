"""The guide as web pages (task 4I.8): ``docs/guide/*.md`` rendered to HTML for the viewer.

``build(out_dir)`` writes one ``.html`` page per guide file, links between them rewritten from
``.md`` to ``.html``, with ``index.html`` opening the Start-here page. The pages are AIRLOCK's
own text, but every character is still escaped: only the small Markdown subset the guide uses
becomes markup (headings, paragraphs, lists, tables, code, bold, italic, links to other guide
pages and anchors). A link to anything else (an address, a file outside the guide) is shown as
text, not a link. Standard library only. ``forensic-view --guide`` opens the result with no
network.
"""

from __future__ import annotations

import html
import re
from pathlib import Path

from airlock_common import paths

START = "00-start-here"
_LINK = re.compile(r"\[([^\]]+)\]\(([^)\s]+)\)")
_CODE = re.compile(r"`([^`]+)`")
_BOLD = re.compile(r"\*\*(.+?)\*\*")
_ITALIC = re.compile(r"(?<![*\w])\*([^*\s][^*]*?)\*(?![*\w])")
_GUIDE_LINK = re.compile(r"^([A-Za-z0-9._-]+)\.md(#[A-Za-z0-9._-]*)?$")
STYLE = """
:root{--bg:#fbfbf9;--fg:#1d1d1b;--muted:#5f5f5a;--line:#d9d9d4;--accent:#2b5c8a}
@media (prefers-color-scheme:dark){:root{--bg:#1c1c1b;--fg:#e9e9e4;--muted:#a3a39c;
--line:#3a3a37;--accent:#8db7e0}}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.55 system-ui,sans-serif}
main{max-width:860px;margin:0 auto;padding:24px 20px 60px}
nav{border-bottom:1px solid var(--line);padding:10px 20px;font-size:14px}
nav a{margin-right:14px}a{color:var(--accent)}
table{border-collapse:collapse;width:100%;margin:12px 0}
td,th{border:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}
code{background:#0000000f;padding:1px 4px;border-radius:4px}
pre{background:#0000000f;padding:10px;overflow:auto}
"""


def guide_dir() -> Path:
    return paths.repo_dir() / "docs" / "guide"


def _inline(text: str) -> str:
    """Escape ``text``, then turn the guide's inline Markdown into markup."""
    out: list[str] = []
    pos = 0
    for m in _LINK.finditer(text):
        out.append(_spans(text[pos : m.start()]))
        label, target = m.group(1), m.group(2)
        g = _GUIDE_LINK.match(target)
        if g:
            href = f"{g.group(1)}.html{g.group(2) or ''}"
            out.append(f'<a href="{html.escape(href)}">{_spans(label)}</a>')
        elif target.startswith("#") and re.fullmatch(r"#[A-Za-z0-9._-]+", target):
            out.append(f'<a href="{html.escape(target)}">{_spans(label)}</a>')
        else:
            out.append(_spans(label) + f" ({_spans(target)})")
        pos = m.end()
    out.append(_spans(text[pos:]))
    return "".join(out)


def _spans(text: str) -> str:
    parts = re.split(r"(`[^`]+`)", text)
    out = []
    for p in parts:
        if p.startswith("`") and p.endswith("`") and len(p) > 1:
            out.append(f"<code>{html.escape(p[1:-1])}</code>")
        else:
            s = html.escape(p)
            s = _BOLD.sub(r"<strong>\1</strong>", s)
            s = _ITALIC.sub(r"<em>\1</em>", s)
            out.append(s)
    return "".join(out)


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


_ITEM = re.compile(r"^\s*([*-]|\d+\.) ")


def _table(lines: list[str], i: int) -> tuple[str, int]:
    rows = []
    while i < len(lines) and lines[i].strip().startswith("|"):
        cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
        if not all(re.fullmatch(r":?-{3,}:?", c) for c in cells):
            rows.append(cells)
        i += 1
    head, *body = rows or [[]]
    cells_h = "".join(f"<th>{_inline(c)}</th>" for c in head)
    cells_b = "".join("<tr>" + "".join(f"<td>{_inline(c)}</td>" for c in r) + "</tr>" for r in body)
    return f"<table><thead><tr>{cells_h}</tr></thead><tbody>{cells_b}</tbody></table>", i


def _list(lines: list[str], i: int) -> tuple[str, int]:
    ordered = bool(re.match(r"^\s*\d+\. ", lines[i]))
    items: list[str] = []
    while i < len(lines) and (
        _ITEM.match(lines[i]) or (lines[i].startswith("  ") and lines[i].strip() and items)
    ):
        m = re.match(r"^\s*(?:[*-]|\d+\.) (.*)$", lines[i])
        if m and not lines[i].startswith("   "):
            items.append(m.group(1))
        else:
            items[-1] += " " + lines[i].strip()
        i += 1
    tag = "ol" if ordered else "ul"
    return f"<{tag}>" + "".join(f"<li>{_inline(x)}</li>" for x in items) + f"</{tag}>", i


def _code(lines: list[str], i: int) -> tuple[str, int]:
    j = i + 1
    while j < len(lines) and not lines[j].strip().startswith("```"):
        j += 1
    return f"<pre>{html.escape(chr(10).join(lines[i + 1 : j]))}</pre>", j + 1


def render(markdown: str) -> tuple[str, str]:
    """``(title, body HTML)`` of one guide file."""
    lines = markdown.splitlines()
    out: list[str] = []
    title = ""
    para: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        block = None
        if line.strip().startswith("```"):
            block = _code
        elif line.strip().startswith("|"):
            block = _table
        elif _ITEM.match(line):
            block = _list
        if para and (block is not None or not line.strip() or re.match(r"^#{1,4} ", line)):
            out.append(f"<p>{_inline(' '.join(para))}</p>")
            para = []
        if block is not None:
            piece, i = block(lines, i)
            out.append(piece)
            continue
        if m := re.match(r"^(#{1,4}) (.+)$", line):
            level, text = len(m.group(1)), m.group(2).strip()
            title = title or text
            out.append(f'<h{level} id="{_slug(text)}">{_inline(text)}</h{level}>')
        elif line.strip():
            para.append(line.strip())
        i += 1
    if para:
        out.append(f"<p>{_inline(' '.join(para))}</p>")
    return title, "\n".join(out)


def build(out_dir: Path, guide: Path | None = None) -> Path:
    """Write every guide page to ``out_dir``; return the Start-here page."""
    src = guide or guide_dir()
    files = sorted(src.glob("*.md"))
    if not files:
        raise FileNotFoundError(f"the guide is not on this drive ({src})")
    out_dir.mkdir(parents=True, exist_ok=True)
    nav = " ".join(
        f'<a href="{html.escape(p.stem)}.html">{html.escape(_nav_name(p))}</a>' for p in files
    )
    for p in files:
        title, body = render(p.read_text(encoding="utf-8"))
        page = (
            '<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
            "style-src 'unsafe-inline'\">"
            f"<title>{html.escape(title or p.stem)}</title><style>{STYLE}</style></head>"
            f"<body><nav>{nav}</nav><main>{body}</main></body></html>\n"
        )
        (out_dir / f"{p.stem}.html").write_text(page, encoding="utf-8")
    start = out_dir / f"{START}.html"
    (out_dir / "index.html").write_text(start.read_text(encoding="utf-8"), encoding="utf-8")
    return start


def _nav_name(p: Path) -> str:
    names = {"README": "Guide", START: "Start here"}
    if p.stem in names:
        return names[p.stem]
    return re.sub(r"^\d+-", "", p.stem).replace("practice-", "practice: ").replace("-", " ")
