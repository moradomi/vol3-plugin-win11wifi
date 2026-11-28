import re
from dataclasses import dataclass
from typing import Optional

from ..dot11 import profile_auth_name

SSID_BLOCK = re.compile(r"<SSID>(.*?)</SSID>", re.S)
HEX = re.compile(r"<hex>([0-9A-Fa-f]{2,64})</hex>")
NAME = re.compile(r"<name>([^<]{1,32})</name>")
AUTH = re.compile(r"<authentication>([^<]+)</authentication>")
ENCRYPTION = re.compile(r"<encryption>([^<]+)</encryption>")


@dataclass(frozen=True)
class ProfileXml:
    ssid: bytes
    auth: Optional[str]
    encryption: Optional[str]


def parse(text: str) -> Optional[ProfileXml]:
    block = SSID_BLOCK.search(text)
    ssid = _ssid(block.group(1)) if block else None
    if ssid is None:
        return None
    auth = _first(AUTH, text)
    return ProfileXml(
        ssid=ssid,
        auth=profile_auth_name(auth) if auth else None,
        encryption=_first(ENCRYPTION, text),
    )


def _ssid(block: str) -> Optional[bytes]:
    hexed = HEX.search(block)
    if hexed and len(hexed.group(1)) % 2 == 0:
        return bytes.fromhex(hexed.group(1))
    name = NAME.search(block)
    return name.group(1).encode("utf-8") if name else None


def _first(pattern: re.Pattern, text: str) -> Optional[str]:
    match = pattern.search(text)
    return match.group(1).strip() if match else None
