import datetime
from typing import Any, Optional, Tuple

from volatility3.framework import renderers
from volatility3.framework.renderers import format_hints

from . import binary, dot11
from .layouts.connection import ConnectionBlock
from .layouts.key import KeyBlock
from .model.network import Network
from .profiles.parse import ProfileXml
from .registry.network_list import NetworkListProfile
from .registry.wlansvc import WlanSvcProfile

# This file turns results into output rows.
# Each *_COLUMNS list is the column headers for one plugin, and the matching *_row function
# returns the values for one row in that same order. Anything missing (None) gets shown
# as "N/A" by _cell at the bottom.

# windows.wifi.Keys (the combined plugin)
COLUMNS = [
    ("SSID", str),
    ("BSSID", str),
    ("Auth", str),
    ("Cipher", str),
    ("Passphrase", str),
    ("PMK", str),
    ("PMKID", str),
    ("Verified", bool),
    ("Created", datetime.datetime),
    ("LastConnected", datetime.datetime),
    ("GatewayMAC", str),
    ("Creator", str),
    ("WlanProfile", str),
    ("NetworkListProfile", str),
    ("KeyAddress", format_hints.Hex),
    ("Sources", str),
]


def row(network: Network) -> Tuple[Any, ...]:
    return tuple(
        _cell(value)
        for value in (
            _ssid(network.ssid),
            network.bssid,
            network.auth,
            network.cipher,
            network.passphrase,
            network.pmk.hex() if network.pmk else None,
            network.pmkid.hex() if network.pmkid else None,
            network.verified,
            network.created,
            network.last_connected,
            network.gateway_mac,
            network.creator,
            network.wlan_profile,
            network.network_list_profile,
            format_hints.Hex(network.key_address) if network.key_address is not None else None,
            ",".join(sorted(network.sources)),
        )
    )


# windows.wifi.Pool
# Key blocks and connection blocks go in the same table. The Type column says which one
# each row is. Key rows leave SSID/BSSID blank and connection rows leave the key columns blank.
POOL_COLUMNS = [
    ("Type", str),
    ("Address", format_hints.Hex),
    ("SSID", str),
    ("BSSID", str),
    ("Auth", str),
    ("Cipher", str),
    ("Passphrase", str),
    ("PMK", str),
    ("PMKID", str),
]


def connection_row(block: ConnectionBlock) -> Tuple[Any, ...]:
    return _cells(
        "connection",
        format_hints.Hex(block.address),
        _ssid(block.ssid),
        binary.mac(block.bssid),
        dot11.auth_name(block.auth),
        dot11.cipher_name(block.cipher),
        None,
        None,
        None,
    )


def key_row(block: KeyBlock) -> Tuple[Any, ...]:
    return _cells(
        "key",
        format_hints.Hex(block.address),
        None,
        None,
        dot11.auth_name(block.auth),
        None,
        block.passphrase,
        block.pmk.hex() if block.pmk else None,
        block.pmkid.hex() if block.pmkid else None,
    )


# windows.wifi.NetworkList
NETWORK_LIST_COLUMNS = [
    ("ProfileName", str),
    ("Created", datetime.datetime),
    ("LastConnected", datetime.datetime),
    ("GatewayMAC", str),
    ("NetworkListProfile", str),
]


def network_list_row(profile: NetworkListProfile) -> Tuple[Any, ...]:
    return _cells(
        profile.name,
        profile.created,
        profile.last_connected,
        profile.gateway_mac,
        profile.guid,
    )


# windows.wifi.WlanSvc
WLANSVC_COLUMNS = [
    ("SSID", str),
    ("LastHint", datetime.datetime),
    ("Creator", str),
    ("WlanProfile", str),
    ("Interface", str),
]


def wlansvc_row(profile: WlanSvcProfile) -> Tuple[Any, ...]:
    return _cells(
        _ssid(profile.ssid),
        profile.last_hint,
        profile.creator_sid,
        profile.profile_guid,
        profile.interface_guid,
    )


# windows.wifi.Profiles
PROFILE_COLUMNS = [
    ("SSID", str),
    ("Auth", str),
    ("Encryption", str),
    ("Copies", int),
]


def profile_row(profile: ProfileXml, copies: int) -> Tuple[Any, ...]:
    return _cells(_ssid(profile.ssid), profile.auth, profile.encryption, copies)


def _ssid(ssid: Optional[bytes]) -> Optional[str]:
    # SSIDs are stored as raw bytes. Turn them into text, and if a byte isn't valid text,
    # show it like \xff instead of crashing.
    return ssid.decode("utf-8", "backslashreplace") if ssid else None


def _cells(*values: Any) -> Tuple[Any, ...]:
    # Runs _cell on every value so we don't have to write it out for each column.
    return tuple(_cell(value) for value in values)


def _cell(value: Any) -> Any:
    # Volatility wants a special "not available" value instead of None.
    return renderers.NotAvailableValue() if value is None else value
