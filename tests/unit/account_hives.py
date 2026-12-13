"""Synthetic SAM, SOFTWARE and SYSTEM hives for the account tests (task 4I.24).

Built with ``regf_writer``, with made-up accounts. Used by ``test_accounts.py``,
``test_activity.py`` and ``tests/functional/test_accounts_regripper.sh``, which runs on the image
(no pytest there), so this module imports only the standard library and ``regf_writer``.
"""

from __future__ import annotations

import struct

import regf_writer as w

MSID = (1111111111, 2222222222, 3333333333)
MACHINE = "S-1-5-21-1111111111-2222222222-3333333333"
T_CREATED = 133_200_000_000_000_000  # 2023-02-04 16:00 UTC
CREATED = "2023-02-04T16:00:00.000000Z"
T_LOGIN = 133_400_000_000_000_000  # 2023-09-21


def _user_v(name: str, full: str) -> bytes:
    data = name.encode("utf-16-le") + full.encode("utf-16-le")
    head = bytearray(0xCC)
    struct.pack_into("<II", head, 0x0C, 0, len(name) * 2)
    struct.pack_into("<II", head, 0x18, len(name) * 2, len(full) * 2)
    return bytes(head) + data


def _user_f(rid: int, logins: int, disabled: bool = False) -> bytes:
    f = bytearray(0x50)
    struct.pack_into("<Q", f, 0x08, T_LOGIN if logins else 0)
    struct.pack_into("<Q", f, 0x18, T_CREATED)
    struct.pack_into("<I", f, 0x30, rid)
    struct.pack_into("<H", f, 0x38, 0x0011 if disabled else 0x0010)
    struct.pack_into("<HH", f, 0x40, 2, logins)
    return bytes(f)


def sam_hive() -> bytes:
    sid_tail = b"\x01\x04\x00\x00\x00\x00\x00\x05\x15\x00\x00\x00" + struct.pack("<III", *MSID)
    users_key = w.key(
        "Users",
        subkeys=[
            w.key(
                "000001F4",
                [
                    ("F", w.REG_BINARY, _user_f(500, 0, True)),
                    ("V", w.REG_BINARY, _user_v("Administrator", "")),
                ],
            ),
            w.key(
                "000003E9",
                [
                    ("F", w.REG_BINARY, _user_f(1001, 17)),
                    ("V", w.REG_BINARY, _user_v("tester", "Test Account")),
                    ("InternetUserName", w.REG_BINARY, w.sz("tester@example.invalid")),
                ],
            ),
            w.key(
                "Names",
                subkeys=[
                    w.key("Administrator", [("", 0x1F4, b"")], time=T_CREATED - 10**9),
                    w.key("tester", [("", 0x3E9, b"")], time=T_CREATED),
                ],
            ),
        ],
    )
    account = w.key("Account", [("V", w.REG_BINARY, b"\0" * 40 + sid_tail)], [users_key])
    return w.hive(
        w.key("ROOT", subkeys=[w.key("SAM", subkeys=[w.key("Domains", subkeys=[account])])])
    )


def software_hive() -> bytes:
    def prof(sid: str, path: str) -> w.K:
        return w.key(sid, [("ProfileImagePath", 2, w.sz(path))])

    plist = w.key(
        "ProfileList",
        subkeys=[
            prof("S-1-5-18", r"%systemroot%\system32\config\systemprofile"),
            prof(f"{MACHINE}-1001", r"C:\Users\tester"),
            prof("S-1-5-21-4444444444-5555555555-6666666666-1105", r"C:\Users\domain.acct"),
        ],
    )
    cv = w.key("CurrentVersion", subkeys=[plist])
    return w.hive(
        w.key("ROOT", subkeys=[w.key("Microsoft", subkeys=[w.key("Windows NT", subkeys=[cv])])])
    )


def system_hive(current: int = 2) -> bytes:
    def cs(n: int, name: str) -> w.K:
        cn = w.key("ComputerName", [("ComputerName", w.REG_SZ, w.sz(name))])
        return w.key(
            f"ControlSet{n:03d}",
            subkeys=[w.key("Control", subkeys=[w.key("ComputerName", subkeys=[cn])])],
        )

    sel = w.key("Select", [("Current", w.REG_DWORD, struct.pack("<I", current))])
    return w.hive(w.key("ROOT", subkeys=[cs(1, "OLD-NAME"), cs(2, "TEST-PC"), sel]))
