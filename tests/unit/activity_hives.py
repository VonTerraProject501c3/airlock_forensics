"""Synthetic SYSTEM, NTUSER.DAT and UsrClass.dat hives for the activity tests (task 4I.26).

Built with ``regf_writer``: device names, serials, paths and program names are made up. Used by
``test_activity.py`` and by ``tests/functional/test_accounts_regripper.sh`` (which runs RegRipper
on them as the second parser).
"""

from __future__ import annotations

import codecs
import struct
import uuid
from pathlib import Path

from regf_writer import REG_BINARY, REG_DWORD, REG_SZ, hive, key, sz

REG_FILETIME = 16
T_INSTALL = 133_400_000_000_000_000  # 2023-09-23
T_ARRIVE = 133_500_000_000_000_000  # 2024-01-17
T_REMOVE = 133_500_360_000_000_000  # an hour later
T_RUN = 133_600_000_000_000_000  # 2024-05-12
SERIAL = "575836314135333932353036"
CLASS = "Disk&Ven_TestCo&Prod_Portable_Disk&Rev_1.00"
VOLUME = "{4b1d0c3e-1a2b-11ef-9a01-806e6f6e6963}"
USB_PATH = f"_??_USBSTOR#{CLASS}#{SERIAL}&0#{{53f56307-b6bf-11d0-94f2-00a0c91efb8b}}"
TIMES_GUID = "{83da6326-97a6-4088-9453-a1923f573b29}"
UA_GUID = "{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}"
MY_COMPUTER = "20D04FE0-3AEA-1069-A2D8-08002B30309D"


def _ft(t: int) -> bytes:
    return struct.pack("<Q", t)


def system_hive() -> bytes:
    times = key(
        TIMES_GUID,
        subkeys=[
            key("0064", values=[("", REG_FILETIME, _ft(T_INSTALL))]),
            key("0066", values=[("", REG_FILETIME, _ft(T_ARRIVE))]),
            key("0067", values=[("", REG_FILETIME, _ft(T_REMOVE))]),
        ],
    )
    usbstor = key(
        "USBSTOR",
        subkeys=[
            key(
                CLASS,
                subkeys=[
                    key(
                        f"{SERIAL}&0",
                        values=[("FriendlyName", REG_SZ, sz("TestCo Portable Disk USB Device"))],
                        subkeys=[key("Properties", subkeys=[times])],
                    ),
                    key("7&2a6b6f0c&0&_&0"),  # no serial: Windows made the ID up
                ],
            )
        ],
    )
    mbr = struct.pack("<IQ", 0x1A2B3C4D, 1048576)
    gpt = b"DMIO:ID:" + uuid.UUID("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0").bytes_le
    mounted = key(
        "MountedDevices",
        values=[
            ("\\DosDevices\\C:", REG_BINARY, mbr),
            (f"\\??\\Volume{VOLUME}", REG_BINARY, USB_PATH.encode("utf-16-le")),
            ("\\DosDevices\\E:", REG_BINARY, USB_PATH.encode("utf-16-le")),
            ("\\??\\Volume{11111111-2222-3333-4444-555555555555}", REG_BINARY, gpt),
        ],
    )
    root = key(
        "ROOT",
        subkeys=[
            key("Select", values=[("Current", REG_DWORD, struct.pack("<I", 1))]),
            key(
                "ControlSet001",
                subkeys=[
                    key("Enum", subkeys=[usbstor]),
                    key(
                        "Control",
                        subkeys=[
                            key(
                                "ComputerName",
                                subkeys=[
                                    key(
                                        "ComputerName",
                                        values=[("ComputerName", REG_SZ, sz("PC-07"))],
                                    )
                                ],
                            )
                        ],
                    ),
                ],
            ),
            mounted,
        ],
    )
    return hive(root)


def _ua_value(name: str, runs: int, last: int) -> tuple[str, int, bytes]:
    data = bytearray(72)
    struct.pack_into("<IIII", data, 0, 0, runs, runs + 1, 5000)
    struct.pack_into("<Q", data, 60, last)
    return (codecs.encode(name, "rot13"), REG_BINARY, bytes(data))


def _path(parent: object, parts: list[str]) -> object:
    for p in parts:
        parent = key(p, subkeys=[parent])
    return parent


def ntuser_hive() -> bytes:
    explorer = key(
        "Explorer",
        subkeys=[
            key("MountPoints2", subkeys=[key(VOLUME, time=T_ARRIVE), key("E")]),
            key(
                "RecentDocs",
                values=[
                    ("0", REG_BINARY, "report.docx".encode("utf-16-le") + b"\0\0" + b"\x14\x00"),
                    ("1", REG_BINARY, "holiday".encode("utf-16-le") + b"\0\0"),
                    ("MRUListEx", REG_BINARY, struct.pack("<3I", 1, 0, 0xFFFFFFFF)),
                ],
                subkeys=[
                    key(
                        ".docx",
                        values=[
                            ("0", REG_BINARY, "report.docx".encode("utf-16-le") + b"\0\0"),
                            ("MRUListEx", REG_BINARY, struct.pack("<2I", 0, 0xFFFFFFFF)),
                        ],
                    )
                ],
                time=T_RUN,
            ),
            key(
                "TypedPaths",
                values=[("url1", REG_SZ, sz("E:\\photos")), ("url2", REG_SZ, sz("C:\\Temp"))],
                time=T_RUN,
            ),
            key(
                "UserAssist",
                subkeys=[
                    key(
                        UA_GUID,
                        subkeys=[
                            key(
                                "Count",
                                values=[
                                    _ua_value("C:\\Tools\\viewer.exe", 3, T_RUN),
                                    _ua_value("UEME_CTLSESSION", 0, 0),
                                ],
                            )
                        ],
                    )
                ],
            ),
        ],
    )
    soft = _path(explorer, ["CurrentVersion", "Windows", "Microsoft", "Software"])
    return hive(key("ROOT", subkeys=[soft]))


def _root_item(guid: str) -> bytes:
    return struct.pack("<HBB", 20, 0x1F, 0x50) + uuid.UUID(guid).bytes_le


def _volume_item(letter: str) -> bytes:
    body = f"{letter}:\\".encode("ascii").ljust(22, b"\0")
    return struct.pack("<HB", 3 + len(body), 0x2F) + body


def _folder_item(short: str, long: str) -> bytes:
    name = short.encode("ascii") + b"\0"
    if len(name) % 2:
        name += b"\0"
    ext_body = (
        struct.pack("<II", 0, 0)  # created, accessed (DOS)
        + struct.pack("<HH", 0x2E, 0)  # identifier, unknown
        + struct.pack("<Q", 0) + bytes(8)  # MFT reference, unknown
        + struct.pack("<H", 0) + bytes(8)  # long string size, two unknown fields (v9)
        + long.encode("utf-16-le") + b"\0\0"
    )  # fmt: skip
    ext = struct.pack("<HHI", 8 + len(ext_body) + 2, 9, 0xBEEF0004) + ext_body + b"\x14\x00"
    body = struct.pack("<BIIH", 0, 0, 0, 0x10) + name + ext
    return struct.pack("<HB", 3 + len(body), 0x31) + body


def _item_value(n: int, item: bytes) -> tuple[str, int, bytes]:
    return (str(n), REG_BINARY, item + b"\0\0")


def usrclass_hive() -> bytes:
    photos = key(
        "0",
        values=[_item_value(0, _folder_item("HOLIDA~1", "holiday 2024"))],
        subkeys=[key("0")],
        time=T_RUN,
    )
    drive = key("0", values=[_item_value(0, _folder_item("photos", "photos"))], subkeys=[photos])
    computer = key("0", values=[_item_value(0, _volume_item("E"))], subkeys=[drive])
    bagmru = key("BagMRU", values=[_item_value(0, _root_item(MY_COMPUTER))], subkeys=[computer])
    shell = _path(bagmru, ["Shell", "Windows", "Microsoft", "Software", "Local Settings"])
    return hive(key("ROOT", subkeys=[shell]))


def write_all(folder: Path) -> dict[str, Path]:
    out = {}
    for name, data in (
        ("SYSTEM", system_hive()),
        ("NTUSER.DAT", ntuser_hive()),
        ("UsrClass.dat", usrclass_hive()),
    ):
        out[name] = folder / name
        out[name].write_bytes(data)
    return out


if __name__ == "__main__":
    import sys

    for p in write_all(Path(sys.argv[1])).values():
        print(p)
