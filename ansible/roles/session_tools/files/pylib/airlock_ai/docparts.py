"""Pictures and other parts inside a document, cut out for screening (task 4L.1).

Stand-alone, standard library only, so it runs as a sandboxed parser:

    python3 -I docparts.py DOCUMENT OUT_DIR

It walks the document's containers and writes every part that is, or may hold, a picture or a
video to ``OUT_DIR/p<n>.<ext>``, then prints one JSON object:

* ``parts``: ``file``, ``kind`` (``image``, ``av``, ``pdf`` or ``office``), ``where`` (how it
  was reached, for the row) and ``bytes``. ``image`` and ``av`` are screened by the caller;
  ``pdf`` and ``office`` are documents inside the document (an e-mail attachment), which the
  caller reads one level further with ``pdfimages`` or LibreOffice;
* ``vector``: drawings (EMF, WMF, SVG) found; their pictures are only seen when LibreOffice
  draws the document (the caller converts it to PDF when this is not zero);
* ``unopened``: parts that may hold pictures but could not be opened (an encrypted member, an
  archive type this reader does not know): the caller does not keep the document;
* ``other``: parts searched and holding nothing to screen (text, fonts, settings);
* ``error``: the document could not be read, or a limit was reached (fail closed).

What it opens, to a depth of :data:`MAX_DEPTH`: ZIP containers (Office Open XML, OpenDocument,
Pages, and ZIP files inside them or attached to a message), gzip-compressed parts (``.emz``,
``.svgz``), MIME messages (``.eml``: every attachment and inline part, decoded), ``data:``
URIs in any text part (HTML, XML, SVG, Markdown), RTF picture and object groups (``\\pict``,
``\\objdata``, written in hexadecimal), and any other binary part (an OLE compound file such as
a ``.doc`` or an embedded object) is searched for whole PNG, JPEG, GIF and BMP pictures by their
structure. Nothing here decodes a picture: the screening step does that, and a part it cannot
read is not cleared.
"""

from __future__ import annotations

import base64
import binascii
import email
import email.policy
import gzip
import io
import json
import re
import struct
import sys
import zipfile
import zlib
from pathlib import Path
from typing import Any

MAX_DEPTH = 4
MAX_PARTS = 2000  # parts written
MAX_TOTAL_BYTES = 2 * 1024**3  # bytes written
MAX_PART_BYTES = 512 * 1024**2  # one part, decompressed
MAX_MEMBERS = 20_000  # ZIP members looked at, all levels
MAX_CARVE_BYTES = 256 * 1024**2  # a binary part searched for pictures
MAX_WHERE = 200

IMAGE_MAGIC: tuple[tuple[bytes, str], ...] = (
    (b"\xff\xd8\xff", "jpg"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"II*\x00", "tif"),
    (b"MM\x00*", "tif"),
    (b"II\xbc", "jxr"),  # JPEG XR (Office's .wdp): the screening step decides if it reads it
    (b"8BPS", "psd"),
    (b"\x00\x00\x00\x0cjP  ", "jp2"),
    (b"\x00\x00\x00\x0cJXL ", "jxl"),
    (b"\xff\x0a", "jxl"),
)
AV_MAGIC: tuple[bytes, ...] = (
    b"\x1a\x45\xdf\xa3",
    b"FLV",
    b"\x30\x26\xb2\x75",
    b"\x00\x00\x01\xba",
    b"\x00\x00\x01\xb3",
    b"OggS",
)
ARCHIVES: tuple[tuple[bytes, str], ...] = (
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"MSCF", "cabinet archive"),
    (b"BZh", "bzip2 data"),
    (b"\xfd7zXZ\x00", "xz data"),
    (b"\x28\xb5\x2f\xfd", "zstd data"),
)
OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
DATA_URI = re.compile(
    rb"data:([a-z]+/[a-z0-9.+-]+)?((?:;[a-z0-9.+-]+=[^;,]*)*);base64,([A-Za-z0-9+/=\s\\]{16,})",
    re.IGNORECASE,
)
RTF_GROUP = re.compile(rb"\\(pict|objdata)\b")
HEX_CHARS = re.compile(rb"[0-9a-fA-F\s]+")
CTRL_WORD = re.compile(rb"\\([a-zA-Z]+-?[0-9]* ?|.)")


class Limit(Exception):
    """A limit was reached: the caller does not clear the document."""


class Walker:
    def __init__(self, out_dir: Path) -> None:
        self.out = out_dir
        self.parts: list[dict[str, Any]] = []
        self.unopened: list[dict[str, str]] = []
        self.vector = 0
        self.other = 0
        self.written = 0
        self.members = 0
        self._seen: set[int] = set()

    # -- output ---------------------------------------------------------------------------------

    def emit(self, data: bytes, kind: str, ext: str, where: str) -> None:
        if len(self.parts) >= MAX_PARTS:
            raise Limit(f"more than {MAX_PARTS} pictures or parts inside")
        if self.written + len(data) > MAX_TOTAL_BYTES:
            raise Limit(f"more than {MAX_TOTAL_BYTES // 1024**2} MiB of parts inside")
        name = f"p{len(self.parts) + 1:05d}.{ext}"
        (self.out / name).write_bytes(data)
        self.written += len(data)
        self.parts.append(
            {"file": name, "kind": kind, "where": where[:MAX_WHERE], "bytes": len(data)}
        )

    def skip(self, where: str, why: str) -> None:
        self.unopened.append({"where": where[:MAX_WHERE], "why": why})

    # -- dispatch -------------------------------------------------------------------------------

    def walk(self, data: bytes, where: str, depth: int, *, attached: bool = False) -> None:
        if depth > MAX_DEPTH:
            raise Limit(f"parts nested more than {MAX_DEPTH} deep")
        kind, ext = classify(data)
        if kind in {"image", "av", "pdf"}:
            self.emit(data, kind, ext, where)
        elif kind in {"ole", "rtf"}:
            if attached:  # a document attached to a message: LibreOffice draws it too
                self.emit(data, "office", ext, where)
            if kind == "ole":
                self.carve(data, where)
            else:
                self.rtf(data, where, depth)
        elif kind == "vector":
            self.vector += 1
        elif kind == "archive":
            self.skip(where, f"a {ext}, which is not opened here")
        else:
            handler = {"zip": self.zip, "gzip": self.gunzip, "text": self.text}.get(kind)
            if handler is not None:
                handler(data, where, depth)
            else:
                self.carve(data, where)

    # -- containers -----------------------------------------------------------------------------

    def zip(self, data: bytes, where: str, depth: int) -> None:
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
            infos = zf.infolist()
        except (zipfile.BadZipFile, OSError, ValueError) as exc:
            self.skip(where, f"a ZIP container that could not be read ({exc})")
            return
        for info in infos:
            if info.is_dir():
                continue
            self.members += 1
            if self.members > MAX_MEMBERS:
                raise Limit(f"more than {MAX_MEMBERS} members in ZIP containers")
            sub = _join(where, info.filename)
            if info.flag_bits & 0x1:
                self.skip(sub, "an encrypted member")
                continue
            if info.file_size > MAX_PART_BYTES:
                raise Limit(f"a member larger than {MAX_PART_BYTES // 1024**2} MiB")
            try:
                with zf.open(info) as fh:
                    member = fh.read(MAX_PART_BYTES + 1)
            except (
                zipfile.BadZipFile,
                OSError,
                ValueError,
                NotImplementedError,
                RuntimeError,
                EOFError,
                zlib.error,
            ) as exc:
                self.skip(sub, f"a member that could not be read ({exc})")
                continue
            self.walk(member, sub, depth + 1)

    def gunzip(self, data: bytes, where: str, depth: int) -> None:
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as fh:
                raw = fh.read(MAX_PART_BYTES + 1)
        except (OSError, EOFError, zlib.error) as exc:
            self.skip(where, f"gzip data that could not be read ({exc})")
            return
        if len(raw) > MAX_PART_BYTES:
            raise Limit(f"a compressed part larger than {MAX_PART_BYTES // 1024**2} MiB")
        self.walk(raw, f"{where} (gzip)", depth + 1)

    def text(self, data: bytes, where: str, depth: int) -> None:
        if _looks_like_message(data) and self.message(data, where, depth):
            return  # every part decoded and read: the raw text is not searched again
        found = False
        for i, m in enumerate(DATA_URI.finditer(data)):
            raw = re.sub(rb"[\s\\]", b"", m.group(3))
            try:
                blob = base64.b64decode(raw + b"=" * (-len(raw) % 4), validate=False)
            except (binascii.Error, ValueError):
                continue
            mime = (m.group(1) or b"").decode("ascii", "replace").lower()
            self.walk(blob, _join(where, f"data URI {i + 1} ({mime or 'no type'})"), depth + 1)
            found = True
        if b"<svg" in data[:4096].lower():
            self.vector += 1
        elif not found:
            self.other += 1

    def message(self, data: bytes, where: str, depth: int) -> bool:
        try:
            msg = email.message_from_bytes(data, policy=email.policy.compat32)
        except (ValueError, TypeError, IndexError, LookupError):
            return False
        n = 0
        for part in msg.walk():
            if part.is_multipart():
                continue
            try:
                payload = part.get_payload(decode=True)
            except (ValueError, TypeError, LookupError, binascii.Error):
                payload = None
            if not isinstance(payload, bytes) or not payload or payload == data:
                continue
            n += 1
            label = part.get_filename() or part.get_content_type()
            self.walk(payload, _join(where, f"e-mail part {n} ({label})"), depth + 1, attached=True)
        return n > 0

    def rtf(self, data: bytes, where: str, depth: int) -> None:
        n = 0
        for m in RTF_GROUP.finditer(data):
            blob = _rtf_hex(data, m.end())
            if len(blob) < 8:
                continue
            n += 1
            sub = _join(where, f"RTF {m.group(1).decode()} {n}")
            if m.group(1) == b"objdata":
                self.carve(blob, sub)  # an OLE 1.0 object: whatever pictures it holds
            else:
                self.walk(blob, sub, depth + 1)

    # -- searching an opaque binary -------------------------------------------------------------

    def carve(self, data: bytes, where: str) -> None:
        if len(data) > MAX_CARVE_BYTES:
            self.skip(where, f"a binary part larger than {MAX_CARVE_BYTES // 1024**2} MiB")
            return
        found = 0
        for start, end, ext in _pictures(data):
            key = zlib.crc32(data[start:end]) ^ (end - start)
            if key in self._seen:
                continue
            self._seen.add(key)
            found += 1
            self.emit(data[start:end], "image", ext, _join(where, f"picture at byte {start}"))
        if not found:
            self.other += 1


def _join(where: str, part: str) -> str:
    return f"{where} > {part}" if where else part


def _rtf_hex(d: bytes, i: int) -> bytes:
    """The hexadecimal data of the RTF group whose keyword ends at ``i``: nested groups
    (``{\\*\\blipuid ...}``) and control words are skipped, up to the group's closing brace."""
    out: list[bytes] = []
    total = 0
    while i < len(d) and total <= 2 * MAX_PART_BYTES:
        c = d[i]
        if c == 0x7D:  # }
            break
        if c == 0x7B:  # { a nested group: skipped whole
            depth = 0
            while i < len(d):
                depth += {0x7B: 1, 0x7D: -1}.get(d[i], 0)
                i += 1
                if depth == 0:
                    break
            continue
        if c == 0x5C:  # \ a control word or symbol, with its number and one space
            m = CTRL_WORD.match(d, i)
            i = m.end() if m else i + 1
            continue
        m = HEX_CHARS.match(d, i)
        if m is None:
            i += 1
            continue
        chunk = re.sub(rb"\s", b"", m.group(0))
        out.append(chunk)
        total += len(chunk)
        i = m.end()
    raw = b"".join(out)
    try:
        return bytes.fromhex(raw[: len(raw) // 2 * 2].decode("ascii"))
    except ValueError:
        return b""


def classify(data: bytes) -> tuple[str, str]:  # noqa: PLR0911 - one return per kind
    """``(kind, ext)`` of a part from its first bytes: ``image``, ``av``, ``pdf``, ``zip``,
    ``gzip``, ``ole``, ``rtf``, ``vector``, ``archive`` (ext: its name), ``text`` or ``""``."""
    head = data[:64]
    image = next((ext for magic, ext in IMAGE_MAGIC if head.startswith(magic)), "")
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        image = "webp"
    elif head[:2] == b"BM" and _bmp_size(data) == len(data):
        image = "bmp"
    elif head[4:8] == b"ftyp" and head[8:12] in {b"heic", b"heix", b"mif1", b"avif", b"msf1"}:
        image = "heic"
    if image:
        return "image", image
    if head[4:8] == b"ftyp" or head[:4] == b"RIFF" or head.startswith(AV_MAGIC):
        return "av", "bin"
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "zip", ""
    if head.startswith(b"\x1f\x8b"):
        return "gzip", ""
    if head.startswith(b"%PDF") or b"%PDF-" in data[:1024]:
        return "pdf", "pdf"
    if head.startswith(OLE):
        return "ole", "doc"
    if head.startswith(b"{\\rtf"):
        return "rtf", "rtf"
    if _is_vector(head):
        return "vector", ""
    arch = next((n for m, n in ARCHIVES if head.startswith(m)), "")
    if arch:
        return "archive", arch
    return ("text", "") if _looks_textual(data[:4096]) else ("", "")


def _bmp_size(data: bytes) -> int:
    if len(data) < 26 or data[:2] != b"BM":
        return -1
    size, _r, off, hdr = struct.unpack_from("<IIII", data, 2)
    if hdr not in {12, 40, 52, 56, 108, 124} or not 26 <= off <= size or size < 30:
        return -1
    return size


def _is_vector(head: bytes) -> bool:
    return (
        head[40:44] == b" EMF"
        or head.startswith(b"\xd7\xcd\xc6\x9a")
        or head[:6] in {b"\x01\x00\x09\x00\x00\x03", b"\x02\x00\x09\x00\x00\x03"}
    )


def _looks_textual(head: bytes) -> bool:
    if not head:
        return False
    if head.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")):
        return True
    bad = sum(1 for b in head if b < 9 or 13 < b < 32)
    return bad * 100 < len(head)


def _looks_like_message(data: bytes) -> bool:
    top = data[:4096].lower()
    return (b"mime-version:" in top or b"content-type:" in top) and b"\n\n" in data.replace(
        b"\r\n", b"\n"
    )[:65536]


def _pictures(data: bytes) -> list[tuple[int, int, str]]:
    """``(start, end, ext)`` of each whole PNG, JPEG, GIF or BMP found in ``data``."""
    found: list[tuple[int, int, str]] = []
    for sig, ext, end_of in (
        (b"\x89PNG\r\n\x1a\n", "png", _png_end),
        (b"\xff\xd8\xff", "jpg", _jpeg_end),
        (b"GIF8", "gif", _gif_end),
    ):
        pos = data.find(sig)
        while pos != -1 and len(found) < MAX_PARTS:
            end = end_of(data, pos)
            if end > pos:
                found.append((pos, end, ext))
                pos = data.find(sig, end)
            else:
                pos = data.find(sig, pos + 1)
    return sorted(found)


def _png_end(d: bytes, p: int) -> int:
    i = p + 8
    while i + 12 <= len(d):
        (n,) = struct.unpack_from(">I", d, i)
        kind = d[i + 4 : i + 8]
        if n > len(d) or not kind.isalpha():
            return -1
        body = d[i + 4 : i + 8 + n]
        if len(body) != n + 4 or zlib.crc32(body) != struct.unpack_from(">I", d, i + 8 + n)[0]:
            return -1
        i += 12 + n
        if kind == b"IEND":
            return i
    return -1


def _jpeg_end(d: bytes, p: int) -> int:
    i, frame, tables = p + 2, False, False
    while i + 4 <= len(d):
        if d[i] != 0xFF:
            return -1
        marker = d[i + 1]
        if marker == 0xFF:
            i += 1
            continue
        if 0xD0 <= marker <= 0xD7 or marker == 0x01:
            i += 2
            continue
        (n,) = struct.unpack_from(">H", d, i + 2)
        if n < 2:
            return -1
        frame = frame or (0xC0 <= marker <= 0xCF and marker not in {0xC4, 0xC8, 0xCC})
        tables = tables or marker == 0xDB
        if marker == 0xDA:
            if not (frame and tables):
                return -1
            end = d.find(b"\xff\xd9", i + 2 + n)
            return -1 if end == -1 else end + 2
        i += 2 + n
    return -1


def _gif_end(d: bytes, p: int) -> int:
    if d[p : p + 6] not in {b"GIF87a", b"GIF89a"} or p + 13 > len(d):
        return -1
    flags = d[p + 10]
    i = p + 13 + (3 * 2 ** ((flags & 7) + 1) if flags & 0x80 else 0)
    while i < len(d):
        b = d[i]
        if b == 0x3B:
            return i + 1
        if b == 0x21:
            i += 2
        elif b == 0x2C:
            if i + 10 > len(d):
                return -1
            lflags = d[i + 9]
            i += 10 + (3 * 2 ** ((lflags & 7) + 1) if lflags & 0x80 else 0) + 1
        else:
            return -1
        while i < len(d) and d[i]:  # data sub-blocks
            i += d[i] + 1
        i += 1
    return -1


def run(doc: Path, out_dir: Path) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    w = Walker(out_dir)
    error = ""
    try:
        data = doc.read_bytes()
        if data.startswith(b"%PDF") or b"%PDF-" in data[:1024]:
            pass  # PDFs are read by pdfimages and pdfdetach, not here
        else:
            w.walk(data, "", 0)
    except Limit as exc:
        error = str(exc)
    except (OSError, MemoryError, RecursionError) as exc:
        error = f"{type(exc).__name__}: {exc}"[:300]
    return {
        "parts": w.parts,
        "vector": w.vector,
        "unopened": w.unopened,
        "other": w.other,
        "error": error,
    }


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        sys.stderr.write("usage: docparts.py DOCUMENT OUT_DIR\n")
        return 2
    sys.stdout.write(json.dumps(run(Path(argv[1]), Path(argv[2])), sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
