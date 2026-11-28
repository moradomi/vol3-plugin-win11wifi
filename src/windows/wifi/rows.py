import datetime
from typing import Any, Tuple

from volatility3.framework import renderers
from volatility3.framework.renderers import format_hints

from .model.network import Network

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
            network.ssid.decode("utf-8", "backslashreplace") if network.ssid else None,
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


def _cell(value: Any) -> Any:
    return renderers.NotAvailableValue() if value is None else value
