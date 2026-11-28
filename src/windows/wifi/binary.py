import struct
from typing import Optional


def u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def nonzero(data: bytes) -> Optional[bytes]:
    return data if any(data) else None


def cstring(data: bytes) -> bytes:
    return data.split(b"\x00", 1)[0]


def mac(data: bytes) -> str:
    return ":".join(f"{b:02x}" for b in data)
