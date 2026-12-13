"""Device history and per-account activity from Windows registry hives (task 4I.26).

Read with ``parsers.regf`` from hives copied out of a Windows system volume:

* ``SYSTEM``: USB storage devices (``Enum\\USBSTOR``: device class, serial number, friendly
  name, first install, last arrival and last removal) and ``MountedDevices`` (which volume GUID
  and drive letter each device or partition was given);
* each account's ``NTUSER.DAT``: ``MountPoints2`` (the volumes the account's Explorer saw, so a
  device is tied to an account), ``RecentDocs`` (files and folders opened, most recent first),
  ``TypedPaths`` (paths typed into the Explorer address bar) and ``UserAssist`` (programs started
  from the desktop, with run count and last run);
* each account's ``UsrClass.dat``: ``ShellBags`` (folders the account opened in Explorer).

Every entry keeps the hive key it came from. These are records an account's settings hold; they
say what was recorded under the account, not which person did it. Names and paths here are text
from the evidence: data only.

RegRipper's ``usbstor``, ``mp2``, ``recentdocs``, ``typedpaths`` and ``userassist`` plugins are
the second parser; the ``rr_*`` functions read their output for the cross-check.
"""

from __future__ import annotations

import codecs
import re
import struct
import uuid
from dataclasses import dataclass, field

from forensic_analyze.parsers import regf

EXPLORER = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer"
BAG_MRU = "Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU"
DEVICE_TIMES = "{83da6326-97a6-4088-9453-a1923f573b29}"
DEVICE_TIME_KEYS = (
    ("0064", "first_install", "USB device first installed"),
    ("0066", "last_arrival", "USB device last connected"),
    ("0067", "last_removal", "USB device last removed"),
)
MAX_ITEMS = 10_000
MAX_SHELL_DEPTH = 40
_USBSTOR_PATH = re.compile(r"USBSTOR#([^#]+)#([^#]+)#", re.IGNORECASE)
_CLASS = re.compile(r"Ven_([^&]*)&Prod_([^&]*)(?:&Rev_([^&]*))?", re.IGNORECASE)
_GUID = re.compile(r"\{[0-9A-Fa-f-]{36}\}")
KNOWN_FOLDERS = {
    "20D04FE0-3AEA-1069-A2D8-08002B30309D": "This PC",
    "59031A47-3F72-44A7-89C5-5595FE6B30EE": "User files",
    "F02C1A0D-BE21-4350-88B0-7367FC96EF3C": "Network",
    "031E4825-7B94-4DC3-B131-E946B44C8DD5": "Libraries",
    "645FF040-5081-101B-9F08-00AA002F954E": "Recycle Bin",
    "450D8FBA-AD25-11D0-98A8-0800361B1103": "Documents",
    "208D2C60-3AEA-1069-A2D7-08002B30309D": "Network places",
    "26EE0668-A00A-44D7-9371-BEB064C98683": "Control Panel",
    "679F85CB-0220-4080-B29B-5540CC05AAB6": "Quick access",
    "B4BFCC3A-DB2C-424C-B029-7FE99A87C641": "Desktop",
    "F874310E-B6B7-47DC-BC84-B9E6B38F5903": "Home",
}


class ActivityError(ValueError):
    """A record is malformed beyond what its reader can skip."""


# -- SYSTEM: devices ---------------------------------------------------------------------------


@dataclass
class UsbDevice:
    device_class: str  # e.g. Disk&Ven_X&Prod_Y&Rev_1.0
    instance: str  # the instance key name, e.g. 0123456789&0
    serial: str  # the device's own serial number; "" when Windows made the ID up
    vendor: str = ""
    product: str = ""
    revision: str = ""
    friendly_name: str = ""
    key_written: str | None = None
    times: dict[str, str] = field(default_factory=dict)  # first_install, last_arrival, ...
    source: str = ""


def current_control_set(system: regf.Hive) -> str:
    sel = system.open("Select")
    cur = sel.value("Current") if sel is not None else None
    n = cur.as_dword() if cur is not None else None
    return f"ControlSet{n:03d}" if n else "ControlSet001"


def serial_of(instance: str) -> str:
    """The serial number in a USBSTOR instance ID; "" when Windows generated the ID (the
    device reports none: the second character is ``&``)."""
    if len(instance) > 1 and instance[1] == "&":
        return ""
    head, amp, tail = instance.rpartition("&")
    return head if amp and tail.isdigit() else instance


def usb_devices(system: regf.Hive, source: str = "SYSTEM") -> list[UsbDevice]:
    cs = current_control_set(system)
    base = system.open(f"{cs}\\Enum\\USBSTOR")
    out: list[UsbDevice] = []
    for cls in base.subkeys() if base is not None else []:
        m = _CLASS.search(cls.name)
        for inst in cls.subkeys():
            fn = inst.value("FriendlyName")
            dev = UsbDevice(
                device_class=cls.name,
                instance=inst.name,
                serial=serial_of(inst.name),
                vendor=m.group(1) if m else "",
                product=m.group(2) if m else "",
                revision=(m.group(3) or "") if m else "",
                friendly_name=fn.as_str() if fn is not None else "",
                key_written=inst.last_write,
                source=f"{source}#{cs}\\Enum\\USBSTOR\\{cls.name}\\{inst.name}",
            )
            props = inst.subkey("Properties")
            group = props.subkey(DEVICE_TIMES) if props is not None else None
            for key, name, _desc in DEVICE_TIME_KEYS:
                k = group.subkey(key) if group is not None else None
                v = k.value("") if k is not None else None
                if v is not None and len(v.data) >= 8:
                    when = regf.filetime(struct.unpack_from("<Q", v.data)[0])
                    if when:
                        dev.times[name] = when
            out.append(dev)
            if len(out) > MAX_ITEMS:
                raise ActivityError("too many USB devices")
    return out


@dataclass
class Mount:
    name: str  # \DosDevices\E: or \??\Volume{guid}
    kind: str  # usb, mbr, gpt, other
    serial: str = ""  # usb: the device serial
    device_class: str = ""
    disk_signature: str = ""  # mbr: 8 hex digits
    partition_offset: int | None = None
    partition_guid: str = ""  # gpt
    source: str = ""

    @property
    def volume_guid(self) -> str:
        m = _GUID.search(self.name)
        return m.group(0).lower() if m and self.name.startswith("\\??\\Volume") else ""

    @property
    def drive_letter(self) -> str:
        return self.name[-2:] if self.name.upper().startswith("\\DOSDEVICES\\") else ""


def mounted_devices(system: regf.Hive, source: str = "SYSTEM") -> list[Mount]:
    key = system.open("MountedDevices")
    out: list[Mount] = []
    for v in key.values() if key is not None else []:
        m = Mount(v.name, "other", source=f"{source}#MountedDevices\\{v.name}")
        if len(v.data) == 12:
            sig, off = struct.unpack("<IQ", v.data)
            m.kind, m.disk_signature, m.partition_offset = "mbr", f"{sig:08X}", off
        elif v.data.startswith(b"DMIO:ID:") and len(v.data) >= 24:
            m.kind, m.partition_guid = "gpt", str(uuid.UUID(bytes_le=v.data[8:24]))
        else:
            text = v.data.decode("utf-16-le", errors="replace")
            usb = _USBSTOR_PATH.search(text)
            if usb:
                m.kind, m.device_class = "usb", usb.group(1)
                m.serial = serial_of(usb.group(2))
        out.append(m)
    return out


# -- NTUSER.DAT --------------------------------------------------------------------------------


@dataclass
class Entry:
    """One record from an account's hive; ``when`` is a time the record itself holds, else the
    key's last write (``when_desc`` says which)."""

    kind: str  # mountpoint, recent_doc, typed_path, program_run, folder_browsed
    value: str
    order: int | None = None
    when: str | None = None
    when_desc: str = ""
    details: dict[str, object] = field(default_factory=dict)
    source: str = ""


def mountpoints(ntuser: regf.Hive, source: str = "NTUSER.DAT") -> list[Entry]:
    path = f"{EXPLORER}\\MountPoints2"
    key = ntuser.open(path)
    return [
        Entry(
            "mountpoint",
            k.name,
            when=k.last_write,
            when_desc="MountPoints2 key last written",
            source=f"{source}#{path}\\{k.name}",
        )
        for k in (key.subkeys() if key is not None else [])
    ]


def mru_order(data: bytes) -> list[int]:
    """Indexes from an ``MRUListEx`` value, most recent first, up to the 0xFFFFFFFF end."""
    out = []
    for (i,) in struct.iter_unpack("<I", data[: len(data) // 4 * 4]):
        if i == 0xFFFFFFFF:
            break
        out.append(i)
    return out


def _utf16z(data: bytes) -> str:
    end = 0
    while end + 1 < len(data) and data[end : end + 2] != b"\0\0":
        end += 2
    return data[:end].decode("utf-16-le", errors="replace")


def recent_docs(ntuser: regf.Hive, source: str = "NTUSER.DAT") -> list[Entry]:
    path = f"{EXPLORER}\\RecentDocs"
    key = ntuser.open(path)
    if key is None:
        return []
    values = {v.name: v for v in key.values()}
    mru = values.get("MRUListEx")
    order = mru_order(mru.data) if mru is not None else []
    numbered = sorted(int(n) for n in values if n.isdigit())
    ranked = [i for i in order if str(i) in values] + [i for i in numbered if i not in order]
    return [
        Entry(
            "recent_doc",
            _utf16z(values[str(i)].data),
            order=pos,
            when=key.last_write if pos == 0 else None,
            when_desc="RecentDocs key last written (the most recent entry)" if pos == 0 else "",
            source=f"{source}#{path}\\{i}",
        )
        for pos, i in enumerate(ranked[:MAX_ITEMS])
    ]


def typed_paths(ntuser: regf.Hive, source: str = "NTUSER.DAT") -> list[Entry]:
    path = f"{EXPLORER}\\TypedPaths"
    key = ntuser.open(path)
    if key is None:
        return []
    urls = sorted(
        ((int(v.name[3:]), v) for v in key.values() if re.fullmatch(r"url\d+", v.name, re.I)),
        key=lambda t: t[0],
    )
    return [
        Entry(
            "typed_path",
            v.as_str(),
            order=pos,
            when=key.last_write if pos == 0 else None,
            when_desc="TypedPaths key last written (the most recent entry)" if pos == 0 else "",
            source=f"{source}#{path}\\{v.name}",
        )
        for pos, (_n, v) in enumerate(urls[:MAX_ITEMS])
    ]


def _rot13(text: str) -> str:
    return codecs.decode(text, "rot13")


def user_assist(ntuser: regf.Hive, source: str = "NTUSER.DAT") -> list[Entry]:
    base_path = f"{EXPLORER}\\UserAssist"
    base = ntuser.open(base_path)
    out: list[Entry] = []
    for g in base.subkeys() if base is not None else []:
        count_key = g.subkey("Count")
        for v in count_key.values() if count_key is not None else []:
            name = _rot13(v.name)
            if name.startswith("UEME_CTL") or len(v.data) != 72:
                continue  # session counters, and pre-Windows 7 layouts
            runs, focus, focus_ms = struct.unpack_from("<III", v.data, 4)
            last = regf.filetime(struct.unpack_from("<Q", v.data, 60)[0])
            out.append(
                Entry(
                    "program_run",
                    name,
                    when=last,
                    when_desc="UserAssist last run" if last else "",
                    details={"run_count": runs, "focus_count": focus, "focus_ms": focus_ms},
                    source=f"{source}#{base_path}\\{g.name}\\Count\\{v.name}",
                )
            )
            if len(out) > MAX_ITEMS:
                raise ActivityError("too many UserAssist entries")
    return out


# -- UsrClass.dat: ShellBags -------------------------------------------------------------------


def shell_item_name(item: bytes) -> str:
    """A display name for one shell item (root folder, volume, file entry), else its type."""
    if len(item) < 3:
        return "(empty item)"
    kind = item[2]
    if kind == 0x1F and len(item) >= 20:
        guid = str(uuid.UUID(bytes_le=item[4:20])).upper()
        return KNOWN_FOLDERS.get(guid, "{" + guid + "}")
    if kind & 0x70 == 0x20:
        return item[3:].split(b"\0", 1)[0].decode("ascii", "replace").rstrip("\\") or "(volume)"
    if kind & 0x70 == 0x30 and len(item) > 14:
        return _file_entry_name(item, unicode=bool(kind & 0x04))
    return f"(item type 0x{kind:02X})"


def _file_entry_name(item: bytes, *, unicode: bool) -> str:
    if unicode:
        short = _utf16z(item[14:])
        end = 14 + (len(short) + 1) * 2
    else:
        raw = item[14:].split(b"\0", 1)[0]
        short = raw.decode("cp1252", "replace")
        end = 14 + len(raw) + 1
        end += end % 2
    pos = item.find(b"\x04\x00\xef\xbe", end)
    if pos >= 4:
        ext = item[pos - 4 :]
        version = struct.unpack_from("<H", ext, 2)[0] if len(ext) >= 4 else 0
        off = {3: 20, 7: 38, 8: 42}.get(version, 46 if version >= 9 else 0)
        if off and len(ext) > off:
            long = _utf16z(ext[off:])
            if long and long.isprintable():
                return long
    return short or "(no name)"


def shell_bags(usrclass: regf.Hive, source: str = "UsrClass.dat") -> list[Entry]:
    """Every folder in ``BagMRU``, as a path built from its shell items, in key order."""
    root = usrclass.open(BAG_MRU)
    out: list[Entry] = []

    def walk(key: regf.Key, path: list[str], key_path: str, depth: int) -> None:
        if depth > MAX_SHELL_DEPTH or len(out) > MAX_ITEMS:
            return
        items = {v.name: v for v in key.values() if v.name.isdigit()}
        mru = key.value("MRUListEx")
        order = mru_order(mru.data) if mru is not None else []
        first = str(order[0]) if order else (next(iter(items)) if len(items) == 1 else "")
        subs = {k.name: k for k in key.subkeys()}
        for n in sorted(items, key=int):
            here = [*path, shell_item_name(items[n].data)]
            # The key's last write is when its most recent entry was opened; others get no time.
            out.append(
                Entry(
                    "folder_browsed",
                    "\\".join(here),
                    when=key.last_write if n == first else None,
                    when_desc="BagMRU key last written (the most recent entry in it)"
                    if n == first
                    else "",
                    source=f"{source}#{key_path}\\{n}",
                )
            )
            if n in subs:
                walk(subs[n], here, f"{key_path}\\{n}", depth + 1)

    if root is not None:
        walk(root, [], BAG_MRU, 0)
    return out


# -- RegRipper output, for the cross-check -----------------------------------------------------

_RR_SERIAL = re.compile(r"^  S/N: (.*?) \[", re.M)
_RR_DOC = re.compile(r"^  (\d+) = (.*)$", re.M)
_RR_URL = re.compile(r"^url\d+\s+(.*?)\s*$", re.M)
_RR_UA = re.compile(r"^  (.*) \((\d+)\)$", re.M)


def rr_serials(text: str) -> set[str]:
    return {serial_of(s) for s in _RR_SERIAL.findall(text)}


def rr_volumes(text: str) -> set[str]:
    """Volume GUIDs from the ``mp2`` plugin's "Volumes:" section."""
    out: set[str] = set()
    section = ""
    for line in text.splitlines():
        if line.endswith(":") and not line.startswith(" "):
            section = line
        elif section == "Volumes:" and line.startswith("  "):
            out.add(line.strip().lower())
    return out


def rr_recent(text: str) -> list[str]:
    """Names in the root ``RecentDocs`` key, in MRU order (before the first subkey block)."""
    head = text.split("RecentDocs\\", 1)[0]
    return [name for _i, name in _RR_DOC.findall(head)]


def rr_typed(text: str) -> list[str]:
    return _RR_URL.findall(text)


def rr_userassist(text: str) -> dict[str, int]:
    return {name: int(n) for name, n in _RR_UA.findall(text)}


_RR_BAG = re.compile(r"\|([^|]*) \[Desktop\\[0-9\\]*\]\s*$", re.M)


def bag_path_key(path: str) -> str:
    """A folder path without its root folder's name (RegRipper and this reader name root
    folders differently), case-blind, with no trailing backslash."""
    _root, _sep, rest = path.partition("\\")
    return rest.rstrip("\\").casefold()


def rr_shellbags(text: str) -> set[str]:
    """Folder paths from the ``shellbags`` plugin's Resource column, as ``bag_path_key``."""
    return {bag_path_key(p) for p in _RR_BAG.findall(text)} - {""}
