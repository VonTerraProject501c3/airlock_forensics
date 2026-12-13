"""Windows thumbnail caches, read-only, standard library only (task 4I.28).

* ``thumbcache_*.db`` (Windows Vista to 11, in each account's
  ``AppData/Local/Microsoft/Windows/Explorer``): a ``CMMM`` file header, then ``CMMM`` entries,
  each with an entry hash (the cache's key for the picture), an identifier string, padding and
  the thumbnail (JPEG, PNG or BMP). Entry header layouts by format version: 20 (Vista) 56 bytes
  with an extension field, 21 (Windows 7) 48 bytes, 30 and later (Windows 8 to 11) 56 bytes
  with width and height. The index file (``thumbcache_idx.db``, ``IMMM``) holds no pictures.
* ``Thumbs.db`` (Windows XP, in each folder of pictures): an OLE compound file whose ``Catalog``
  stream lists each thumbnail's number, the original file's name and its modification time,
  and whose other streams (named by the number, digits reversed) hold the JPEG thumbnails.

Thumbnails are pictures from evidence: these readers only cut them out. Every offset, length
and chain is bounded; a damaged file raises ``ThumbError`` or yields what could be read.

Stand-alone, standard library only, so it runs as a sandboxed parser (it replaces the counter
``airlock_ai/thumbcount.py``):

    python3 -I thumbcache.py CACHE_FILE OUT_DIR

writes each thumbnail to ``OUT_DIR/<n>.<ext>`` and prints one JSON object: ``format``
(``thumbcache``, ``thumbs.db`` or ``unknown``), ``version``, ``thumbs`` (``file``, ``entry``,
``ext``, ``offset``, ``width``, ``height``, ``original_name``, ``original_modified``) and
``error``. The caller screens every file before anything is kept.
"""

from __future__ import annotations

import datetime as dt
import json
import struct
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

MAX_THUMBS = 100_000
MAX_THUMB_BYTES = 16 * 1024 * 1024
MAGIC = ((b"\xff\xd8\xff", "jpg"), (b"\x89PNG\r\n\x1a\n", "png"), (b"BM", "bmp"))
ENTRY_HEADER = {20: 56, 21: 48}  # 30 and later: 56
CFB_SIG = bytes.fromhex("d0cf11e0a1b11ae1")
END_OF_CHAIN = 0xFFFFFFFE
FREE_SECT = 0xFFFFFFFF


_EPOCH = dt.datetime(1601, 1, 1, tzinfo=dt.UTC)


def _filetime(ticks: int) -> str | None:
    if ticks <= 0:
        return None
    try:
        return (_EPOCH + dt.timedelta(microseconds=ticks // 10)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    except OverflowError:
        return None


class ThumbError(ValueError):
    """Not a thumbnail cache, or damaged beyond reading."""


@dataclass
class Thumb:
    data: bytes
    ext: str  # jpg, png, bmp
    entry: str  # thumbcache: entry hash (16 hex digits); Thumbs.db: stream name
    offset: int = 0  # thumbcache: offset of the entry in the file
    width: int | None = None
    height: int | None = None
    original_name: str = ""  # Thumbs.db Catalog
    original_modified: str | None = None


def image_ext(data: bytes) -> str:
    for magic, ext in MAGIC:
        if data.startswith(magic):
            return ext
    return ""


# -- thumbcache_*.db ---------------------------------------------------------------------------


def _first_entry(data: bytes) -> int:
    for field in (12, 16):
        off = struct.unpack_from("<I", data, field)[0]
        if 24 <= off < len(data) - 4 and data[off : off + 4] == b"CMMM":
            return off
    pos = data.find(b"CMMM", 24)
    if pos < 0:
        raise ThumbError("no cache entries")
    return pos


def thumbcache(data: bytes) -> tuple[int, list[Thumb]]:
    """``(format version, thumbnails)`` of a ``thumbcache_*.db`` file."""
    if len(data) < 24 or data[:4] != b"CMMM":
        raise ThumbError("not a thumbcache file (no 'CMMM' signature)")
    version = struct.unpack_from("<I", data, 4)[0]
    head = ENTRY_HEADER.get(version, 56)
    off = _first_entry(data)
    out: list[Thumb] = []
    while off + head <= len(data) and len(out) < MAX_THUMBS:
        if data[off : off + 4] != b"CMMM":
            nxt = data.find(b"CMMM", off + 4)  # resynchronise past a damaged entry
            if nxt < 0:
                break
            off = nxt
            continue
        size = struct.unpack_from("<I", data, off + 4)[0]
        ehash = struct.unpack_from("<Q", data, off + 8)[0]
        base = 24 if version == 20 else 16
        id_size, pad, dsize = struct.unpack_from("<III", data, off + base)
        width = height = None
        if version >= 30:
            width, height = struct.unpack_from("<II", data, off + 28)
        start = off + head + id_size + pad
        if size < head or off + size > len(data):
            off += 4
            continue
        if 0 < dsize <= MAX_THUMB_BYTES and start + dsize <= off + size:
            blob = data[start : start + dsize]
            ext = image_ext(blob)
            if ext:
                out.append(Thumb(blob, ext, f"{ehash:016x}", off, width, height))
        off += size
    return version, out


# -- Thumbs.db (OLE compound file) -------------------------------------------------------------


class _Cfb:
    """The streams of an OLE compound file (MS-CFB), read-only."""

    def __init__(self, data: bytes) -> None:
        if len(data) < 512 or data[:8] != CFB_SIG:
            raise ThumbError("not an OLE compound file")
        self.data = data
        shift = struct.unpack_from("<H", data, 0x1E)[0]
        mini_shift = struct.unpack_from("<H", data, 0x20)[0]
        if shift not in (9, 12) or mini_shift != 6:
            raise ThumbError("unsupported sector size")
        self.ssize = 1 << shift
        self.cutoff = struct.unpack_from("<I", data, 0x38)[0]
        first_dir, _sig, _cut, first_mini, n_mini, first_difat, n_difat = struct.unpack_from(
            "<7I", data, 0x30
        )
        difat = [s for s in struct.unpack_from("<109I", data, 0x4C) if s < END_OF_CHAIN]
        sect, seen = first_difat, set()
        for _ in range(n_difat):
            if sect >= END_OF_CHAIN or sect in seen:
                break
            seen.add(sect)
            vals = struct.unpack_from(f"<{self.ssize // 4}I", self._sector(sect))
            difat += [s for s in vals[:-1] if s < END_OF_CHAIN]
            sect = vals[-1]
        self.fat: list[int] = []
        for s in difat:
            self.fat += struct.unpack_from(f"<{self.ssize // 4}I", self._sector(s))
        dirs = self._chain(first_dir)
        self.entries = []
        for i in range(len(dirs) // 128):
            e = dirs[i * 128 : (i + 1) * 128]
            nlen = struct.unpack_from("<H", e, 64)[0]
            name = e[: max(0, min(nlen, 64) - 2)].decode("utf-16-le", "replace")
            etype = e[66]
            start, size = struct.unpack_from("<IQ", e, 116)
            if self.ssize == 512:
                size &= 0xFFFFFFFF
            self.entries.append((name, etype, start, size))
        root = next((x for x in self.entries if x[1] == 5), None)
        self.mini_stream = self._chain(root[2], root[3]) if root else b""
        self.mini_fat: list[int] = []
        if n_mini:
            raw = self._chain(first_mini)
            self.mini_fat = list(struct.unpack_from(f"<{len(raw) // 4}I", raw))

    def _sector(self, n: int) -> bytes:
        pos = (n + 1) * self.ssize
        if pos + self.ssize > len(self.data):
            raise ThumbError(f"sector {n} is outside the file")
        return self.data[pos : pos + self.ssize]

    def _chain(self, start: int, size: int | None = None) -> bytes:
        parts, sect, seen = [], start, set()
        while sect < END_OF_CHAIN:
            if sect in seen or sect >= len(self.fat) or len(seen) > len(self.data) // self.ssize:
                raise ThumbError("sector chain loops or leaves the file")
            seen.add(sect)
            parts.append(self._sector(sect))
            sect = self.fat[sect]
        out = b"".join(parts)
        return out[:size] if size is not None else out

    def _mini_chain(self, start: int, size: int) -> bytes:
        parts, sect, seen = [], start, set()
        while sect < END_OF_CHAIN and len(parts) * 64 < size:
            if sect in seen or sect >= len(self.mini_fat):
                raise ThumbError("mini sector chain loops or leaves the file")
            seen.add(sect)
            parts.append(self.mini_stream[sect * 64 : sect * 64 + 64])
            sect = self.mini_fat[sect]
        return b"".join(parts)[:size]

    def streams(self) -> dict[str, bytes]:
        out = {}
        for name, etype, start, size in self.entries:
            if etype != 2 or size > MAX_THUMB_BYTES * 4:
                continue
            if size < self.cutoff:
                out[name] = self._mini_chain(start, size)
            else:
                out[name] = self._chain(start, size)
        return out


def _catalog(raw: bytes) -> dict[int, tuple[str, str | None]]:
    """``{number: (original name, modified)}`` from a ``Catalog`` stream."""
    out: dict[int, tuple[str, str | None]] = {}
    if len(raw) < 16:
        return out
    off = struct.unpack_from("<H", raw, 0)[0]
    count = struct.unpack_from("<I", raw, 4)[0]
    for _ in range(min(count, MAX_THUMBS)):
        if off + 16 > len(raw):
            break
        size, num, ft = struct.unpack_from("<IIQ", raw, off)
        if size < 16 or off + size > len(raw):
            break
        name = raw[off + 16 : off + size].decode("utf-16-le", "replace").split("\0", 1)[0]
        out[num] = (name, _filetime(ft))
        off += size
    return out


def thumbs_db(data: bytes) -> list[Thumb]:
    """Thumbnails of a ``Thumbs.db`` file, with the Catalog's original names where listed."""
    streams = _Cfb(data).streams()
    catalog = _catalog(streams.get("Catalog", b""))
    out = []
    for name in sorted(streams):
        if name == "Catalog":
            continue
        raw = streams[name][:MAX_THUMB_BYTES]
        start = next((raw.find(m, 0, 64) for m, _e in MAGIC if raw.find(m, 0, 64) >= 0), -1)
        if start < 0:
            continue
        blob = raw[start:]
        num = int(name[::-1]) if name.isdigit() else None
        orig, modified = catalog.get(num, ("", None)) if num is not None else ("", None)
        out.append(Thumb(blob, image_ext(blob), name, original_name=orig,
                         original_modified=modified))  # fmt: skip
        if len(out) >= MAX_THUMBS:
            break
    return out


def extract(cache: Path, out_dir: Path) -> dict[str, object]:
    """Read ``cache`` and write its thumbnails to ``out_dir``; the JSON the CLI prints."""
    data = cache.read_bytes()
    doc: dict[str, object] = {"format": "unknown", "version": None, "thumbs": [], "error": ""}
    try:
        if data[:4] == b"CMMM":
            doc["format"] = "thumbcache"
            doc["version"], thumbs = thumbcache(data)
        elif data[:8] == CFB_SIG:
            doc["format"] = "thumbs.db"
            thumbs = thumbs_db(data)
        else:
            raise ThumbError("not a thumbnail cache")
    except (ThumbError, struct.error, ValueError) as exc:
        doc["error"] = str(exc)[:300]
        return doc
    out_dir.mkdir(parents=True, exist_ok=True)
    listed = []
    for n, t in enumerate(thumbs, start=1):
        name = f"{n:06d}.{t.ext}"
        (out_dir / name).write_bytes(t.data)
        info = {k: v for k, v in asdict(t).items() if k != "data"}
        listed.append({"file": name, **info})
    doc["thumbs"] = listed
    return doc


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: thumbcache.py CACHE_FILE OUT_DIR", file=sys.stderr)
        return 2
    print(json.dumps(extract(Path(argv[1]), Path(argv[2])), sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
