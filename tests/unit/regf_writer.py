"""Builds small synthetic registry hives for tests (task 4I.24). No real hive is ever used.

``key(name, values=[...], subkeys=[...], time=FILETIME)`` describes a tree; ``hive(root)`` returns
the bytes of a ``regf`` file with one hive bin, the layout Windows and RegRipper read. Values
over 16,344 bytes are written as big data (``db``), as Windows does.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

REG_SZ, REG_BINARY, REG_DWORD = 1, 3, 4


@dataclass
class K:
    name: str
    values: list[tuple[str, int, bytes]] = field(default_factory=list)
    subkeys: list[K] = field(default_factory=list)
    time: int = 133_000_000_000_000_000  # 2022-06-14


def key(name: str, values=None, subkeys=None, time: int = 133_000_000_000_000_000) -> K:
    return K(name, list(values or []), list(subkeys or []), time)


def sz(text: str) -> bytes:
    return (text + "\0").encode("utf-16-le")


class _Bin:
    def __init__(self) -> None:
        self.buf = bytearray(b"\0" * 32)  # the hbin header, filled in at the end

    def cell(self, data: bytes) -> int:
        size = (len(data) + 4 + 7) // 8 * 8
        off = len(self.buf)
        self.buf += struct.pack("<i", -size) + data + b"\0" * (size - 4 - len(data))
        return off

    def reserve(self, size: int) -> int:
        return self.cell(b"\0" * size)

    def put(self, off: int, data: bytes) -> None:
        self.buf[off + 4 : off + 4 + len(data)] = data


def _write_key(b: _Bin, k: K, parent: int, root: bool = False) -> int:
    name = k.name.encode("latin-1")
    nk_off = b.reserve(76 + len(name))
    sub_offs = [_write_key(b, s, nk_off) for s in k.subkeys]
    sub_list = 0xFFFFFFFF
    if sub_offs:
        entries = b"".join(
            struct.pack("<I4s", o, s.name.encode("latin-1")[:4].ljust(4, b"\0"))
            for o, s in zip(sub_offs, k.subkeys, strict=True)
        )
        sub_list = b.cell(b"lf" + struct.pack("<H", len(sub_offs)) + entries)
    val_offs = []
    for vname, vtype, data in k.values:
        raw = vname.encode("latin-1")
        if len(data) <= 4:
            size, data_off = len(data) | 0x8000_0000, struct.unpack("<I", data.ljust(4, b"\0"))[0]
        elif len(data) > 16344:  # big data: a "db" cell, a list of segments, 16344 bytes each
            segs = [b.cell(data[i : i + 16344]) for i in range(0, len(data), 16344)]
            seg_list = b.cell(struct.pack(f"<{len(segs)}I", *segs))
            size, data_off = len(data), b.cell(b"db" + struct.pack("<HII", len(segs), seg_list, 0))
        else:
            size, data_off = len(data), b.cell(data)
        vk = b"vk" + struct.pack("<HIIIHH", len(raw), size, data_off, vtype, 1, 0) + raw
        val_offs.append(b.cell(vk))
    val_list = b.cell(struct.pack(f"<{len(val_offs)}I", *val_offs)) if val_offs else 0xFFFFFFFF
    flags = 0x20 | (0x04 if root else 0)
    nk = (
        b"nk"
        + struct.pack("<HQII", flags, k.time, 0, parent)
        + struct.pack(
            "<IIIIIIIII",
            len(sub_offs),
            0,
            sub_list,
            0xFFFFFFFF,
            len(val_offs),
            val_list,
            0xFFFFFFFF,
            0xFFFFFFFF,
            0,
        )
        + struct.pack("<IIII", 0, 0, 0, 0)  # largest names and data, work var: @56-71
        + struct.pack("<HH", len(name), 0)
        + name
    )
    b.put(nk_off, nk)
    return nk_off


def hive(root: K) -> bytes:
    b = _Bin()
    root_off = _write_key(b, root, 0xFFFFFFFF, root=True)
    size = (len(b.buf) + 4095) // 4096 * 4096
    if size > len(b.buf):  # the rest of the bin is one free cell
        free = size - len(b.buf)
        b.buf += struct.pack("<i", free) + b"\0" * (free - 4)
    b.buf[0:32] = b"hbin" + struct.pack("<III", 0, size, 0) + b"\0" * 16
    base = bytearray(4096)
    base[0:4] = b"regf"
    struct.pack_into("<IIQIIIII", base, 4, 1, 1, root.time, 1, 5, 0, 1, root_off)
    struct.pack_into("<II", base, 0x28, size, 1)
    checksum = 0
    for i in range(127):
        checksum ^= struct.unpack_from("<I", base, 4 * i)[0]
    struct.pack_into("<I", base, 0x1FC, checksum)
    return bytes(base) + bytes(b.buf)
