import struct

from volatility3.plugins.windows.wifi.pool.block import PoolBlock

BODY_SIZE = 0x100
ALLOCATOR = struct.pack("<Q", 0xFFFFF8000EF74200)
RSN_OUI = b"\x00\x0f\xac"
BSSID = bytes.fromhex("0a1b2c3d4e5f")


def _body(subtag: bytes) -> bytearray:
    body = bytearray(BODY_SIZE)
    body[0x00:0x08] = ALLOCATOR
    body[0x08:0x0C] = subtag
    return body


def key_block(
    auth: int,
    passphrase: bytes = b"",
    pmk: bytes = b"",
    pmkid: bytes = b"",
    address: int = 0x1000,
    subtag: bytes = b"wsiz",
    pmk_length: int = 32,
) -> PoolBlock:
    body = _body(subtag)
    struct.pack_into("<I", body, 0x10, auth)
    struct.pack_into("<I", body, 0x40, pmk_length)
    if pmkid:
        body[0x28 : 0x28 + len(pmkid)] = pmkid
        struct.pack_into("<I", body, 0x3C, len(pmkid))
    body[0x64 : 0x64 + len(passphrase)] = passphrase
    body[0xA5 : 0xA5 + len(pmk)] = pmk
    return PoolBlock(address, bytes(body))


def connection_block(
    ssid: bytes,
    auth: int = 7,
    akm: int = 2,
    cipher: int = 4,
    bssid: bytes = BSSID,
    address: int = 0x2000,
    kind: int = 0xAC,
    oui: bytes = RSN_OUI,
) -> PoolBlock:
    body = _body(b"wsiz")
    struct.pack_into("<I", body, 0x10, kind)
    struct.pack_into("<I", body, 0x1C, len(ssid))
    body[0x20 : 0x20 + len(ssid)] = ssid[:32]
    body[0x40:0x44] = oui + bytes([akm])
    body[0x44:0x48] = oui + bytes([cipher])
    struct.pack_into("<I", body, 0x48, auth)
    body[0x72:0x78] = bssid
    return PoolBlock(address, bytes(body))
