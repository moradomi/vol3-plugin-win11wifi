import struct
from datetime import datetime
from typing import Optional

from volatility3.plugins.windows.wifi.registry.tree import RegKey

USER_SID = struct.pack("<BB6s5I", 1, 5, (5).to_bytes(6, "big"), 21, 111, 222, 333, 1001)
USER_SID_TEXT = "S-1-5-21-111-222-333-1001"


def text(value: str) -> bytes:
    return (value + "\x00").encode("utf-16-le")


def systemtime(stamp: datetime) -> bytes:
    return struct.pack(
        "<8H",
        stamp.year,
        stamp.month,
        stamp.isoweekday() % 7,
        stamp.day,
        stamp.hour,
        stamp.minute,
        stamp.second,
        stamp.microsecond // 1000,
    )


def network_list_profile(
    guid: str, name: str, local: datetime, last_write: datetime, name_type: int = 0x47
) -> RegKey:
    return RegKey(
        name=guid,
        last_write=last_write,
        values={
            "ProfileName": text(name),
            "NameType": name_type,
            "DateCreated": systemtime(local),
            "DateLastConnected": systemtime(local),
        },
    )


def signature(guid: str, gateway: bytes) -> RegKey:
    return RegKey(
        name="010103000F0000F0080000000F0000F0" + "AB" * 32,
        values={"ProfileGuid": text(guid), "DefaultGatewayMac": gateway},
    )


def band_channel_hints(ssid: bytes, utc: datetime) -> bytes:
    hints = bytearray(0x48)
    struct.pack_into("<I", hints, 0x00, len(ssid))
    hints[0x04 : 0x04 + len(ssid)] = ssid
    hints[0x24:0x34] = systemtime(utc)
    return bytes(hints)


def wlansvc_profile(guid: str, hints: Optional[bytes], creator: bytes = USER_SID) -> RegKey:
    metadata = {"CreatorSid": creator}
    if hints is not None:
        metadata["Band Channel Hints"] = hints
    return RegKey(name=guid, subkeys=(RegKey(name="MetaData", values=metadata),))
