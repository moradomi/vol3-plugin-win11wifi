from datetime import datetime, timezone

from fixtures.registry import USER_SID, USER_SID_TEXT, systemtime, text
from volatility3.plugins.windows.wifi.registry import values

STAMP = datetime(2026, 11, 28, 10, 37, 31, 748000)


def test_text():
    assert values.text(text("TestNet")) == "TestNet"
    assert values.text(5) is None


def test_dword():
    assert values.dword(0x47) == 0x47
    assert values.dword(b"\x47\x00\x00\x00") == 0x47
    assert values.dword(b"\x47") is None


def test_systemtime_local_and_utc():
    assert values.systemtime(systemtime(STAMP)) == STAMP
    assert values.systemtime(b"\x00" * 4 + systemtime(STAMP), 4, utc=True) == STAMP.replace(
        tzinfo=timezone.utc
    )


def test_systemtime_rejects_invalid():
    assert values.systemtime(bytes(16)) is None
    assert values.systemtime(b"\x01") is None


def test_mac():
    assert values.mac(bytes.fromhex("920ab79526db")) == "92:0a:b7:95:26:db"
    assert values.mac(bytes(6)) is None


def test_sid():
    assert values.sid(USER_SID) == USER_SID_TEXT
    assert values.sid(USER_SID[:10]) is None
