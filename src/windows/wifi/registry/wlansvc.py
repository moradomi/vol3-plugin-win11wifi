from dataclasses import dataclass
from datetime import datetime
from typing import Iterator, List, Optional

from ..binary import u32
from . import values
from .tree import RegKey

INTERFACES = "Microsoft\\WlanSvc\\Interfaces"
HINT_SSID_LENGTH = 0x00
HINT_SSID = 0x04
HINT_TIME = 0x24
SSID_RANGE = range(1, 33)


@dataclass(frozen=True)
class WlanSvcProfile:
    interface_guid: str
    profile_guid: str
    ssid: bytes
    last_hint: Optional[datetime]
    creator_sid: Optional[str]


def parse(interfaces: Optional[RegKey]) -> List[WlanSvcProfile]:
    if interfaces is None:
        return []
    return [p for interface in interfaces.subkeys for p in _profiles(interface)]


def _profiles(interface: RegKey) -> Iterator[WlanSvcProfile]:
    profiles = interface.subkey("Profiles")
    for key in profiles.subkeys if profiles else ():
        metadata = key.subkey("MetaData")
        hints = metadata.value("Band Channel Hints") if metadata else None
        ssid = _ssid(hints)
        if ssid is None:
            continue
        yield WlanSvcProfile(
            interface_guid=interface.name.upper(),
            profile_guid=key.name.upper(),
            ssid=ssid,
            last_hint=values.systemtime(hints, HINT_TIME, utc=True),
            creator_sid=values.sid(metadata.value("CreatorSid")),
        )


def _ssid(hints: Optional[values.Value]) -> Optional[bytes]:
    if not isinstance(hints, bytes) or len(hints) < HINT_TIME:
        return None
    length = u32(hints, HINT_SSID_LENGTH)
    if length not in SSID_RANGE:
        return None
    return hints[HINT_SSID : HINT_SSID + length]
