"""Task 4L.1: the pictures inside a document are screened, and a document is kept only when
they all clear. Generated neutral pictures only (hard rule 2.3.5); the stub screening backend
flags or fails them by SHA-256 (tests/fixtures/ai/stub-scores.json)."""

from __future__ import annotations

import base64
import gzip
import json
import shutil
import struct
import zipfile
from pathlib import Path

import pytest
from test_module_images import (
    NEUTRAL,
    STUB_SCORES,
    media_ctx,
    run_dir,  # noqa: F401 - pytest fixture
    sha,
    stage_inventory,
)

from airlock_ai import docparts
from forensic_analyze.modules import documents

FLAGGED = NEUTRAL / "shapes-squares.png"  # stub: flagged as sexual
CLEARED = NEUTRAL / "landscape.png"
FAILS = NEUTRAL / "text-render.png"  # stub: the classifier fails
GIF_1PX = bytes.fromhex(
    "47494638396101000100800000000000ffffff21f90401000000002c00000000010001000002024401003b"
)
EMF_HEAD = b"\x01\x00\x00\x00" + b"\x00" * 36 + b" EMF" + b"\x00" * 40

needs_poppler = pytest.mark.skipif(
    shutil.which("pdfimages") is None or shutil.which("exiftool") is None,
    reason="needs poppler-utils and exiftool",
)


def docx(path: Path, media: dict[str, bytes]) -> Path:
    """A minimal word-processor package (content types, one paragraph) with ``media``."""
    ns = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.'
            'org/package/2006/content-types"><Default Extension="xml" ContentType="application/'
            'xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxml'
            'formats-officedocument.wordprocessingml.document.main+xml"/></Types>',
        )
        z.writestr(
            "word/document.xml",
            f'<w:document xmlns:w="{ns}"><w:body><w:p><w:r><w:t>Chairs for the office.'
            "</w:t></w:r></w:p></w:body></w:document>",
        )
        for name, data in media.items():
            z.writestr(name, data)
    return path


def encrypt_member(path: Path, name: str) -> None:
    """Set the 'encrypted' flag of member ``name`` in its local and central headers."""
    data = bytearray(path.read_bytes())
    raw = name.encode()
    for sig, flag_at, name_at in ((b"PK\x03\x04", 6, 30), (b"PK\x01\x02", 8, 46)):
        pos = data.find(sig)
        while pos != -1:
            if data[pos + name_at : pos + name_at + len(raw)] == raw:
                (flags,) = struct.unpack_from("<H", data, pos + flag_at)
                struct.pack_into("<H", data, pos + flag_at, flags | 1)
            pos = data.find(sig, pos + 4)
    path.write_bytes(bytes(data))


def eml(path: Path, attachment: bytes, *, html_picture: bytes | None = None) -> Path:
    b64 = base64.encodebytes(attachment).decode()
    html = ""
    if html_picture is not None:
        uri = base64.b64encode(html_picture).decode()
        html = (
            "--B\nContent-Type: text/html; charset=utf-8\n\n"
            f'<p>Chairs.</p><img src="data:image/png;base64,{uri}">\n'
        )
    path.write_text(
        "From: a@example.invalid\nTo: b@example.invalid\nSubject: chairs\nMIME-Version: 1.0\n"
        'Content-Type: multipart/mixed; boundary="B"\n\n'
        "--B\nContent-Type: text/plain\n\nThe chairs arrive on Tuesday.\n"
        f"{html}"
        "--B\nContent-Type: image/png\nContent-Transfer-Encoding: base64\n"
        f'Content-Disposition: attachment; filename="plan.png"\n\n{b64}--B--\n',
        encoding="ascii",
    )
    return path


def rtf_with_picture(path: Path, png: bytes) -> Path:
    path.write_text(
        r"{\rtf1\ansi Chairs. {\pict{\*\blipuid 00112233445566778899aabbccddeeff}"
        r"\pngblip\picw8\pich8 " + png.hex() + "}}",
        encoding="ascii",
    )
    return path


def test_docparts_cuts_out_what_may_hold_pictures(tmp_path: Path):
    png, other = CLEARED.read_bytes(), FLAGGED.read_bytes()
    ole = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 500 + png + b"\x07" * 300 + GIF_1PX
    pkg = docx(
        tmp_path / "a.docx",
        {
            "word/media/image1.png": png,
            "word/media/image2.emz": gzip.compress(EMF_HEAD),
            "word/embeddings/oleObject1.bin": ole,
            "word/media/secret.png": other,
            "customXml/item1.xml": b'<x src="data:image/png;base64,'
            + base64.b64encode(other)
            + b'"/>',
        },
    )
    encrypt_member(pkg, "word/media/secret.png")
    out = docparts.run(pkg, tmp_path / "out1")
    assert out["error"] == ""
    where = {p["where"]: p for p in out["parts"]}
    assert where["word/media/image1.png"]["kind"] == "image"
    assert (tmp_path / "out1" / where["word/media/image1.png"]["file"]).read_bytes() == png
    carved = sorted(w for w in where if w.startswith("word/embeddings/oleObject1.bin > picture"))
    assert len(carved) == 2  # the PNG and the GIF, whole, found by their structure
    at = "word/embeddings/oleObject1.bin > picture at byte 508"  # after the 508-byte header
    assert (tmp_path / "out1" / where[at]["file"]).read_bytes() == png
    assert "customXml/item1.xml > data URI 1 (image/png)" in where
    assert out["vector"] == 1  # the EMF, gzip-compressed
    assert out["unopened"] == [{"where": "word/media/secret.png", "why": "an encrypted member"}]

    msg = docparts.run(eml(tmp_path / "m.eml", png, html_picture=other), tmp_path / "out2")
    kinds = sorted((p["kind"], p["where"]) for p in msg["parts"])
    assert kinds == [
        ("image", "e-mail part 2 (text/html) > data URI 1 (image/png)"),
        ("image", "e-mail part 3 (plan.png)"),
    ]

    rtf = docparts.run(rtf_with_picture(tmp_path / "r.rtf", png), tmp_path / "out3")
    assert [p["where"] for p in rtf["parts"]] == ["RTF pict 1"]
    assert (tmp_path / "out3" / rtf["parts"][0]["file"]).read_bytes() == png

    deep = tmp_path / "deep.zip"
    inner = png
    for i in range(docparts.MAX_DEPTH + 1):
        z = tmp_path / f"z{i}.zip"
        with zipfile.ZipFile(z, "w") as zf:
            zf.writestr("x", inner)
        inner = z.read_bytes()
    deep.write_bytes(inner)
    assert "nested more than" in docparts.run(deep, tmp_path / "out4")["error"]


@needs_poppler
def test_a_document_is_kept_only_when_the_pictures_inside_clear(
    run_dir: Path,  # noqa: F811
    monkeypatch,
    tmp_path: Path,
):
    note = tmp_path / "note.txt"
    note.write_text("Meeting moved to Tuesday.\n", encoding="utf-8")
    locked = docx(tmp_path / "locked.docx", {"word/media/image1.png": CLEARED.read_bytes()})
    encrypt_member(locked, "word/media/image1.png")
    stage_inventory(
        run_dir,
        {
            "/Docs/flagged.docx": docx(
                tmp_path / "f.docx",
                {
                    "word/media/image1.png": CLEARED.read_bytes(),
                    "word/media/image2.png": FLAGGED.read_bytes(),
                },
            ),
            "/Docs/clear.docx": docx(
                tmp_path / "c.docx",
                {
                    "word/media/image1.png": CLEARED.read_bytes(),
                    "word/media/image9.png": CLEARED.read_bytes(),
                },
            ),
            "/Docs/fails.eml": eml(tmp_path / "e.eml", FAILS.read_bytes()),
            "/Docs/locked.docx": locked,
            "/Docs/note.txt": note,
        },
        monkeypatch,
    )
    ctx, rows = media_ctx(
        run_dir, "documents", options={"preset": "standard", "ai_describe": False}
    )
    res = documents.MODULE.run(ctx)
    assert res.status == "ok", res.reason
    assert res.counts["inside_screened"] == 4
    assert (res.counts["kept"], res.counts["cleared"]) == (1, 1)
    assert (res.counts["flagged"], res.counts["not_screened"]) == (1, 2)
    exported = sorted(p.suffix for p in (ctx.workdir / "export").iterdir() if p.is_file())
    assert exported == [".docx", ".txt"]
    labels = {r["path"]: r for r in rows if r["artifact_type"] == "screen_labels"}
    assert "2 pictures inside screened, 1 distinct" in labels["/Docs/clear.docx"]["text"]
    assert "flagged: the document > word/media/image2.png" in labels["/Docs/flagged.docx"]["text"]
    nud = {r["path"]: r for r in rows if r["artifact_type"] == "screen_nudity"}
    assert nud["/Docs/flagged.docx"]["sensitive_flag"] is True
    assert "not kept" in nud["/Docs/flagged.docx"]["message"]
    errs = {r["path"]: r for r in rows if r["artifact_type"] == "screen_error"}
    assert set(errs) == {"/Docs/fails.eml", "/Docs/locked.docx"}
    for r in errs.values():
        assert r["message"].startswith("Not screened (not every picture inside could be")
    assert "an encrypted member" in errs["/Docs/locked.docx"]["text"]
    assert "/Docs/note.txt" not in nud  # nothing inside: no screening rows
    text = {r["path"] for r in rows if r["artifact_type"] == "document_text"}
    assert text == {"/Docs/note.txt"}  # flagged as sexual or unscreened: never read
    assert not list((ctx.workdir / "screen").glob("inside-*"))  # parts are deleted


@needs_poppler
def test_a_document_flagged_as_violent_is_read_then_deleted(
    run_dir: Path,  # noqa: F811
    monkeypatch,
    tmp_path: Path,
):
    scores = json.loads(STUB_SCORES.read_text(encoding="utf-8"))
    tri = NEUTRAL / "shapes-triangle.png"
    scores["files"][sha(tri)] = {"labels": {"neutral": 0.1, "violence": 0.9}, "nudity": 0.0}
    stub = tmp_path / "scores.json"
    stub.write_text(json.dumps(scores), encoding="utf-8")
    stage_inventory(
        run_dir, {"/Docs/report.eml": eml(tmp_path / "r.eml", tri.read_bytes())}, monkeypatch
    )
    monkeypatch.setenv("AIRLOCK_SCREEN_BACKEND", f"stub:{stub}")
    ctx, rows = media_ctx(
        run_dir, "documents", options={"preset": "standard", "ai_describe": False}
    )
    res = documents.MODULE.run(ctx)
    assert res.status == "ok", res.reason
    assert res.counts["flagged"] == 1 and not res.counts.get("kept")
    assert not [p for p in (ctx.workdir / "export").iterdir() if p.is_file()]
    kinds = {r["artifact_type"] for r in rows}
    assert "document_text" in kinds  # read from the pending copy before it was deleted
    lab = next(r for r in rows if r["artifact_type"] == "screen_labels")
    assert lab["label"] == "violence" and "e-mail part 2 (plan.png)" in lab["text"]


@needs_poppler
@pytest.mark.skipif(shutil.which("soffice") is None, reason="needs LibreOffice")
def test_a_document_that_is_not_a_package_is_drawn_and_its_pictures_screened(
    run_dir: Path,  # noqa: F811
    monkeypatch,
    tmp_path: Path,
):
    stage_inventory(
        run_dir,
        {"/Docs/memo.rtf": rtf_with_picture(tmp_path / "m.rtf", FLAGGED.read_bytes())},
        monkeypatch,
    )
    ctx, rows = media_ctx(
        run_dir, "documents", options={"preset": "standard", "ai_describe": False}
    )
    res = documents.MODULE.run(ctx)
    assert res.status == "ok", res.reason
    assert res.counts["flagged"] == 1
    lab = next(r for r in rows if r["artifact_type"] == "screen_labels")
    assert "drawn by LibreOffice to PDF" in lab["text"]
    assert "the document > RTF pict 1" in lab["text"]
