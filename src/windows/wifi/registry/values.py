import struct
from datetime import datetime, timezone
from typing import Optional

from .. import binary
from .tree import Value

SYSTEMTIME = struct.Struct("<8H")
MAC_SIZE = 6


def text(value: Optional[Value]) -> Optional[str]:
    if not isinstance(value, bytes):
        return None
    return value.decode("utf-16-le", "replace").split("\x00", 1)[0]


def dword(value: Optional[Value]) -> Optional[int]:
    if isinstance(value, int):
        return value
    if isinstance(value, bytes) and len(value) >= 4:
        return struct.unpack_from("<I", value)[0]
    return None


def systemtime(
    value: Optional[Value], offset: int = 0, utc: bool = False
) -> Optional[datetime]:
    if not isinstance(value, bytes) or len(value) < offset + SYSTEMTIME.size:
        return None
    year, month, _, day, hour, minute, second, millis = SYSTEMTIME.unpack_from(value, offset)
    try:
        stamp = datetime(year, month, day, hour, minute, second, millis * 1000)
    except ValueError:
        return None
    return stamp.replace(tzinfo=timezone.utc) if utc else stamp


def mac(value: Optional[Value]) -> Optional[str]:
    if not isinstance(value, bytes) or len(value) < MAC_SIZE or not any(value[:MAC_SIZE]):
        return None
    return binary.mac(value[:MAC_SIZE])


def sid(value: Optional[Value]) -> Optional[str]:
    if not isinstance(value, bytes) or len(value) < 8:
        return None
    revision, count = value[0], value[1]
    if len(value) < 8 + 4 * count:
        return None
    authority = int.from_bytes(value[2:8], "big")
    subs = struct.unpack_from(f"<{count}I", value, 8)
    return "-".join(["S", str(revision), str(authority), *map(str, subs)])
