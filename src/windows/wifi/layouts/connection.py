from dataclasses import dataclass
from typing import Optional

from ..binary import nonzero, u32
from ..pool.block import PoolBlock

SUBTAG = b"wsiz"
KIND = 0x10
SSID_LENGTH = 0x1C
SSID = 0x20
AKM_SUITE = slice(0x40, 0x44)
CIPHER_SUITE = slice(0x44, 0x48)
AUTH = 0x48
BSSID = slice(0x72, 0x78)

CONNECTION_KIND = 0xAC
RSN_OUI = b"\x00\x0f\xac"
SSID_RANGE = range(1, 33)


@dataclass(frozen=True)
class ConnectionBlock:
    address: int
    ssid: bytes
    auth: int
    cipher: int
    bssid: bytes


def parse(block: PoolBlock) -> Optional[ConnectionBlock]:
    body = block.body
    if block.subtag != SUBTAG or u32(body, KIND) != CONNECTION_KIND:
        return None
    length = u32(body, SSID_LENGTH)
    if length not in SSID_RANGE:
        return None
    akm, cipher = body[AKM_SUITE], body[CIPHER_SUITE]
    if akm[:3] != RSN_OUI or cipher[:3] != RSN_OUI:
        return None
    bssid = nonzero(body[BSSID])
    if bssid is None:
        return None
    return ConnectionBlock(
        block.address, body[SSID : SSID + length], u32(body, AUTH), cipher[3], bssid
    )
