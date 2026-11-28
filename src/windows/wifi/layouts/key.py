from dataclasses import dataclass
from typing import Optional

from ..binary import cstring, nonzero, u32
from ..dot11 import WPA2_PSK, WPA3_SAE
from ..pool.block import PoolBlock

SUBTAG = b"wsiz"
AUTH = 0x10
PMKID = slice(0x28, 0x38)
PMKID_LENGTH = 0x3C
PMK_LENGTH = 0x40
PASSPHRASE = slice(0x64, 0xA4)
PMK = 0xA5

KEY_AUTHS = frozenset({WPA2_PSK, WPA3_SAE})
PMK_SIZE = 32
PMKID_SIZE = 16
PASSPHRASE_RANGE = range(8, 64)


@dataclass(frozen=True)
class KeyBlock:
    address: int
    auth: int
    passphrase: Optional[str]
    pmk: Optional[bytes]
    pmkid: Optional[bytes]


def parse(block: PoolBlock) -> Optional[KeyBlock]:
    body = block.body
    if block.subtag != SUBTAG:
        return None
    auth = u32(body, AUTH)
    if auth not in KEY_AUTHS or u32(body, PMK_LENGTH) != PMK_SIZE:
        return None
    passphrase = _passphrase(body[PASSPHRASE])
    pmk = nonzero(body[PMK : PMK + PMK_SIZE])
    if passphrase is None and pmk is None:
        return None
    pmkid = nonzero(body[PMKID]) if u32(body, PMKID_LENGTH) == PMKID_SIZE else None
    return KeyBlock(block.address, auth, passphrase, pmk, pmkid)


def _passphrase(field: bytes) -> Optional[str]:
    raw = cstring(field)
    if len(raw) not in PASSPHRASE_RANGE or not all(0x20 <= c < 0x7F for c in raw):
        return None
    return raw.decode("ascii")
