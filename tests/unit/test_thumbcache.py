"""Thumbnail cache readers (task 4I.28), on caches written by ``thumb_writer`` with the neutral
fixture pictures. Damaged files must give what can be read or a clean error, never a hang."""

from __future__ import annotations

import json
import struct
import subprocess
import sys
from pathlib import Path

import pytest
import thumb_writer as w

from forensic_analyze.parsers import thumbcache as t

NEUTRAL = Path(__file__).resolve().parents[1] / "fixtures" / "ai" / "neutral"
PICS = [(NEUTRAL / n).read_bytes() for n in ("landscape.png", "shapes-circle.png")]


@pytest.mark.parametrize("version", [20, 21, 30, 31, 32])
def test_thumbcache_versions(version: int) -> None:
    got_version, thumbs = t.thumbcache(w.thumbcache(PICS, version, junk_entry=True))
    assert got_version == version
    assert [x.data for x in thumbs] == PICS  # the entry without a picture is skipped
    assert [x.entry for x in thumbs] == ["0000000000001001", "0000000000001002"]
    assert thumbs[0].width == (96 if version >= 30 else None)


def test_thumbcache_damage_is_bounded() -> None:
    data = bytearray(w.thumbcache(PICS, 32))
    struct.pack_into("<I", data, 28, 0xFFFFFFF0)  # the first entry's size runs off the end
    _v, thumbs = t.thumbcache(bytes(data))
    assert [x.data for x in thumbs] == PICS[1:]  # resynchronised on the next entry
    assert t.thumbcache(w.thumbcache(PICS, 21)[:-100])[1] == [
        x for x in t.thumbcache(w.thumbcache(PICS, 21))[1] if x.data == PICS[0]
    ]
    with pytest.raises(t.ThumbError):
        t.thumbcache(b"IMMM" + bytes(60))


def test_thumbs_db_with_catalog_names() -> None:
    big = PICS[0] + bytes(5000)  # over the mini-stream cutoff: read from regular sectors
    db = w.thumbs_db(
        {
            "Catalog": w.catalog([(1, "beach.jpg", 133_000_000_000_000_000), (12, "dog.png", 0)]),
            "1": w.thumb_stream(PICS[0]),
            "21": w.thumb_stream(PICS[1]),  # number 12, digits reversed
            "3": w.thumb_stream(big),
        }
    )
    got = {x.entry: x for x in t.thumbs_db(db)}
    assert got["1"].data == PICS[0] and got["1"].original_name == "beach.jpg"
    assert got["1"].original_modified == "2022-06-18T04:26:40.000000Z"
    assert got["21"].original_name == "dog.png" and got["21"].original_modified is None
    assert got["3"].data == big and got["3"].original_name == ""


def test_thumbs_db_loop_is_refused() -> None:
    db = bytearray(w.thumbs_db({"1": w.thumb_stream(PICS[0] + bytes(5000))}))
    fat_sector = struct.unpack_from("<I", db, 0x4C)[0]
    fat_off = (fat_sector + 1) * 512
    struct.pack_into("<I", db, fat_off, 0)  # sector 0 points at itself
    with pytest.raises(t.ThumbError):
        t.thumbs_db(bytes(db))


def test_cli_writes_pictures_and_lists_them(tmp_path: Path) -> None:
    cache = tmp_path / "thumbcache_96.db"
    cache.write_bytes(w.thumbcache(PICS, 32))
    out = tmp_path / "out"
    script = Path(t.__file__).resolve()
    cp = subprocess.run(  # isolated mode, as the sandbox runs it: no package imports
        [sys.executable, "-I", str(script), str(cache), str(out)],
        capture_output=True,
        text=True,
        check=True,
    )
    doc = json.loads(cp.stdout)
    assert (doc["format"], doc["version"], doc["error"]) == ("thumbcache", 32, "")
    assert [(out / x["file"]).read_bytes() for x in doc["thumbs"]] == PICS
    junk = tmp_path / "junk.db"
    junk.write_bytes(b"nothing here")
    doc = json.loads(
        subprocess.run(
            [sys.executable, "-I", str(script), str(junk), str(out / "j")],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    )
    assert doc["thumbs"] == [] and doc["error"] == "not a thumbnail cache"
