"""Read-only Windows registry hive reader (``regf``), standard library only (task 4I.24).

Enough of the format to read keys, their last-write times and their values: the base block,
cells in hive bins, key nodes (``nk``), subkey lists (``lf``, ``lh``, ``li``, ``ri``), value
nodes (``vk``) and big data (``db``). A hive copied from evidence is untrusted input: every
offset is checked against the file, lists and data are bounded, and a cycle of cells ends the
walk instead of looping. Anything malformed raises ``RegfError``; nothing is ever written.

Second parser for the account steps: RegRipper (``regripper``), when installed.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

BASE_BLOCK = 4096
MAX_SUBKEYS = 100_000
MAX_VALUES = 10_000
MAX_DATA = 16 * 1024 * 1024
MAX_DEPTH = 64
KEY_COMP_NAME = 0x0020
VALUE_COMP_NAME = 0x0001

REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD = 1, 2, 3, 4
_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)


class RegfError(ValueError):
    """The hive is not a registry hive, or a structure in it is out of bounds."""


def filetime(value: int) -> str | None:
    """A FILETIME as an ISO 8601 UTC string, or None for 0 and out-of-range values."""
    if value <= 0 or value >= 0x7FFF_FFFF_FFFF_FFFF:
        return None
    try:
        return (_EPOCH + timedelta(microseconds=value // 10)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    except OverflowError:
        return None


@dataclass(frozen=True)
class Value:
    name: str
    type: int
    data: bytes

    def as_str(self) -> str:
        """REG_SZ / REG_EXPAND_SZ (or UTF-16 binary) as text, up to the first NUL."""
        return self.data.decode("utf-16-le", errors="replace").split("\0", 1)[0]

    def as_dword(self) -> int | None:
        return struct.unpack_from("<I", self.data)[0] if len(self.data) >= 4 else None


class Key:
    def __init__(self, hive: Hive, offset: int, depth: int = 0) -> None:
        self.hive = hive
        self.offset = offset
        self.depth = depth
        cell = hive.cell(offset)
        if len(cell) < 76 or cell[:2] != b"nk":
            raise RegfError(f"no key node at cell {offset:#x}")
        self.flags = struct.unpack_from("<H", cell, 2)[0]
        self.last_write = filetime(struct.unpack_from("<Q", cell, 4)[0])
        self._subkey_count = struct.unpack_from("<I", cell, 20)[0]
        self._subkey_list = struct.unpack_from("<I", cell, 28)[0]
        self._value_count = struct.unpack_from("<I", cell, 36)[0]
        self._value_list = struct.unpack_from("<I", cell, 40)[0]
        name_len = struct.unpack_from("<H", cell, 72)[0]
        raw = cell[76 : 76 + name_len]
        if len(raw) != name_len:
            raise RegfError(f"key name runs past its cell at {offset:#x}")
        self.name = (
            raw.decode("latin-1")
            if self.flags & KEY_COMP_NAME
            else raw.decode("utf-16-le", errors="replace")
        )

    def subkeys(self) -> list[Key]:
        if self._subkey_count == 0 or self._subkey_list in (0, 0xFFFFFFFF):
            return []
        if self._subkey_count > MAX_SUBKEYS or self.depth >= MAX_DEPTH:
            raise RegfError(f"key {self.name!r}: too many subkeys or too deep")
        offsets: list[int] = []
        self.hive.list_offsets(self._subkey_list, offsets, set())
        return [Key(self.hive, o, self.depth + 1) for o in offsets[: self._subkey_count]]

    def subkey(self, name: str) -> Key | None:
        want = name.casefold()
        return next((k for k in self.subkeys() if k.name.casefold() == want), None)

    def values(self) -> list[Value]:
        if self._value_count == 0 or self._value_list in (0, 0xFFFFFFFF):
            return []
        if self._value_count > MAX_VALUES:
            raise RegfError(f"key {self.name!r}: too many values")
        cell = self.hive.cell(self._value_list)
        if len(cell) < 4 * self._value_count:
            raise RegfError(f"key {self.name!r}: value list runs past its cell")
        offsets = struct.unpack_from(f"<{self._value_count}I", cell, 0)
        return [self.hive.value(o) for o in offsets]

    def value(self, name: str) -> Value | None:
        want = name.casefold()
        return next((v for v in self.values() if v.name.casefold() == want), None)


class Hive:
    def __init__(self, data: bytes) -> None:
        if len(data) < BASE_BLOCK + 32 or data[:4] != b"regf":
            raise RegfError("not a registry hive (no 'regf' signature)")
        self.data = data
        self.root_offset = struct.unpack_from("<I", data, 0x24)[0]

    def cell(self, offset: int) -> bytes:
        """The data of the cell at ``offset`` (relative to the first hive bin)."""
        pos = BASE_BLOCK + offset
        if offset < 32 or pos + 4 > len(self.data):  # the first 32 bytes are the bin header
            raise RegfError(f"cell offset {offset:#x} is outside the hive")
        size = abs(struct.unpack_from("<i", self.data, pos)[0])
        if size < 8 or pos + size > len(self.data):
            raise RegfError(f"cell at {offset:#x} has a bad size")
        return self.data[pos + 4 : pos + size]

    def root(self) -> Key:
        return Key(self, self.root_offset)

    def open(self, path: str) -> Key | None:
        """The key at ``path`` (backslash-separated, from below the root), case-blind."""
        key: Key | None = self.root()
        for part in [p for p in path.split("\\") if p]:
            key = key.subkey(part) if key is not None else None
        return key

    def list_offsets(self, offset: int, out: list[int], seen: set[int]) -> None:
        if offset in seen:
            raise RegfError(f"subkey lists loop at {offset:#x}")
        seen.add(offset)
        cell = self.cell(offset)
        sig = cell[:2]
        count = struct.unpack_from("<H", cell, 2)[0] if len(cell) >= 4 else 0
        if count > MAX_SUBKEYS:
            raise RegfError(f"subkey list at {offset:#x} is too long")
        if sig in (b"lf", b"lh"):
            if len(cell) < 4 + 8 * count:
                raise RegfError(f"subkey list at {offset:#x} runs past its cell")
            out.extend(struct.unpack_from("<I", cell, 4 + 8 * i)[0] for i in range(count))
        elif sig in (b"li", b"ri"):
            if len(cell) < 4 + 4 * count:
                raise RegfError(f"subkey list at {offset:#x} runs past its cell")
            items = [struct.unpack_from("<I", cell, 4 + 4 * i)[0] for i in range(count)]
            if sig == b"li":
                out.extend(items)
            else:
                for sub in items:
                    self.list_offsets(sub, out, seen)
        else:
            raise RegfError(f"unknown subkey list {sig!r} at {offset:#x}")
        if len(out) > MAX_SUBKEYS:
            raise RegfError("too many subkeys")

    def value(self, offset: int) -> Value:
        cell = self.cell(offset)
        if len(cell) < 20 or cell[:2] != b"vk":
            raise RegfError(f"no value node at cell {offset:#x}")
        name_len, size, data_off, vtype, flags = struct.unpack_from("<HIIIH", cell, 2)
        raw = cell[20 : 20 + name_len]
        name = (
            raw.decode("latin-1") if flags & VALUE_COMP_NAME else raw.decode("utf-16-le", "replace")
        )
        inline = bool(size & 0x8000_0000)
        size &= 0x7FFF_FFFF
        if size > MAX_DATA:
            raise RegfError(f"value {name!r} is too large")
        if inline:
            data = struct.pack("<I", data_off)[: min(size, 4)]
        elif size == 0:
            data = b""
        else:
            data = self._data(data_off, size)
        return Value(name, vtype, data)

    def _data(self, offset: int, size: int) -> bytes:
        cell = self.cell(offset)
        if cell[:2] == b"db" and size > 16344:
            count, seg_list = struct.unpack_from("<HI", cell, 2)
            offsets = self.cell(seg_list)
            if len(offsets) < 4 * count:
                raise RegfError("big data list runs past its cell")
            parts = [
                self.cell(struct.unpack_from("<I", offsets, 4 * i)[0])[:16344] for i in range(count)
            ]
            data = b"".join(parts)
        else:
            data = cell
        if len(data) < size:
            raise RegfError(f"value data at {offset:#x} is shorter than its size")
        return data[:size]
