from dataclasses import dataclass
from datetime import datetime
from typing import Dict, List, Optional

from . import clock, values
from .tree import RegKey

PROFILES = "Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles"
SIGNATURES = "Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Signatures"
WIRELESS = 0x47


@dataclass(frozen=True)
class NetworkListProfile:
    guid: str
    name: str
    created: Optional[datetime]
    last_connected: Optional[datetime]
    gateway_mac: Optional[str]


def parse(profiles: Optional[RegKey], signatures: Optional[RegKey]) -> List[NetworkListProfile]:
    if profiles is None:
        return []
    gateways = _gateways(signatures)
    return [
        entry
        for key in profiles.subkeys
        if (entry := _profile(key, gateways)) is not None
    ]


def _profile(key: RegKey, gateways: Dict[str, str]) -> Optional[NetworkListProfile]:
    name = values.text(key.value("ProfileName"))
    if name is None or values.dword(key.value("NameType")) != WIRELESS:
        return None
    created = values.systemtime(key.value("DateCreated"))
    last = values.systemtime(key.value("DateLastConnected"))
    offset = clock.utc_offset(last, key.last_write)
    return NetworkListProfile(
        guid=key.name.upper(),
        name=name,
        created=clock.to_utc(created, offset),
        last_connected=clock.to_utc(last, offset),
        gateway_mac=gateways.get(key.name.upper()),
    )


def _gateways(signatures: Optional[RegKey]) -> Dict[str, str]:
    if signatures is None:
        return {}
    found = {}
    for group in signatures.subkeys:
        for signature in group.subkeys:
            guid = values.text(signature.value("ProfileGuid"))
            gateway = values.mac(signature.value("DefaultGatewayMac"))
            if guid and gateway:
                found[guid.upper()] = gateway
    return found
