"""Builds small thumbnail caches for tests (task 4I.28): ``thumbcache_*.db`` in the Vista,
Windows 7 and Windows 8+ layouts, and an XP ``Thumbs.db`` (an OLE compound file with a Catalog).
The pictures put in them are the neutral fixtures (tests/fixtures/ai/neutral); no real cache.
"""

from __future__ import annotations

import struct

FIRST = 24
CFB_SIG = bytes.fromhex("d0cf11e0a1b11ae1")
END, FREE, FATSECT = 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFD


def thumbcache(pictures: list[bytes], version: int = 32, *, junk_entry: bool = False) -> bytes:
    """A cache holding ``pictures`` (an entry with no picture first when ``junk_entry``)."""
    head = 48 if version == 21 else 56
    if version >= 30:
        header = b"CMMM" + struct.pack("<IIIII", version, 1, 0, FIRST, 0)
    else:
        header = b"CMMM" + struct.pack("<IIIII", version, 1, FIRST, 0, len(pictures))
    out = bytearray(header.ljust(FIRST, b"\0"))
    blobs = ([b"not a picture"] if junk_entry else []) + pictures
    for n, data in enumerate(blobs):
        ident = f"{n:016x}".encode("utf-16-le")
        pad = (-(head + len(ident)) % 8) or 8
        size = head + len(ident) + pad + len(data)
        e = bytearray(head)
        e[0:4] = b"CMMM"
        struct.pack_into("<IQ", e, 4, size, 0x1000 + n)
        base = 24 if version == 20 else 16
        if version == 20:
            e[16:24] = "png\0".encode("utf-16-le")
        struct.pack_into("<III", e, base, len(ident), pad, len(data))
        if version >= 30:
            struct.pack_into("<II", e, 28, 96, 64)
        out += e + ident + b"\0" * pad + data
    return bytes(out)


def _dir_entry(name: str, etype: int, start: int, size: int, child: int = FREE,
               right: int = FREE) -> bytes:  # fmt: skip
    raw = (name + "\0").encode("utf-16-le")
    e = bytearray(128)
    e[: len(raw)] = raw
    struct.pack_into("<HBB", e, 64, len(raw), etype, 1)
    struct.pack_into("<III", e, 68, FREE, right, child)
    struct.pack_into("<IQ", e, 116, start, size)
    return bytes(e)


def thumbs_db(streams: dict[str, bytes]) -> bytes:
    """An OLE compound file (512-byte sectors) holding ``streams``; under 4096 bytes they go
    in the mini stream, as Windows writes them."""
    ss = 512
    sectors: list[bytes] = []
    fat: list[int] = []

    def chain(data: bytes) -> int:
        if not data:
            return END
        first = len(sectors)
        parts = [data[i : i + ss].ljust(ss, b"\0") for i in range(0, len(data), ss)]
        for n, part in enumerate(parts):
            sectors.append(part)
            fat.append(first + n + 1 if n + 1 < len(parts) else END)
        return first

    mini = bytearray()
    mini_fat: list[int] = []
    placed: list[tuple[str, int, int]] = []
    for name, data in streams.items():
        if len(data) < 4096:
            first = len(mini) // 64
            count = max(1, -(-len(data) // 64))
            mini += data.ljust(count * 64, b"\0")
            mini_fat += [first + i + 1 for i in range(count - 1)] + [END]
            placed.append((name, first, len(data)))
        else:
            placed.append((name, chain(data), len(data)))
    mini_start = chain(bytes(mini))
    mini_fat_start = chain(struct.pack(f"<{len(mini_fat)}I", *mini_fat)) if mini_fat else END
    entries = [_dir_entry("Root Entry", 5, mini_start, len(mini), child=1 if placed else FREE)]
    for i, (name, start, size) in enumerate(placed):
        right = i + 2 if i + 1 < len(placed) else FREE
        entries.append(_dir_entry(name, 2, start, size, right=right))
    dir_start = chain(b"".join(entries))
    n_fat = 1
    while (len(sectors) + n_fat) > n_fat * (ss // 4):
        n_fat += 1
    fat_sectors = list(range(len(sectors), len(sectors) + n_fat))
    fat += [FATSECT] * n_fat
    fat += [FREE] * (n_fat * (ss // 4) - len(fat))
    for k in range(n_fat):
        sectors.append(struct.pack(f"<{ss // 4}I", *fat[k * (ss // 4) : (k + 1) * (ss // 4)]))
    header = bytearray(512)
    header[:8] = CFB_SIG
    struct.pack_into("<HHHHH", header, 0x18, 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<I", header, 0x2C, n_fat)
    struct.pack_into(
        "<7I", header, 0x30, dir_start, 0, 4096, mini_fat_start,
        -(-len(mini_fat) * 4 // ss) if mini_fat else 0, END, 0,
    )  # fmt: skip
    difat = fat_sectors + [FREE] * (109 - n_fat)
    struct.pack_into("<109I", header, 0x4C, *difat)
    return bytes(header) + b"".join(sectors)


def catalog(names: list[tuple[int, str, int]]) -> bytes:
    """A Thumbs.db ``Catalog`` stream: ``(number, original name, FILETIME)`` per thumbnail."""
    body = b""
    for num, name, ft in names:
        raw = (name + "\0").encode("utf-16-le")
        body += struct.pack("<IIQ", 16 + len(raw), num, ft) + raw
    return struct.pack("<HHIII", 16, 7, len(names), 96, 96) + body


def thumb_stream(picture: bytes) -> bytes:
    """One thumbnail stream: a 12-byte header (header size, number, data size), the picture."""
    return struct.pack("<III", 12, 1, len(picture)) + picture
