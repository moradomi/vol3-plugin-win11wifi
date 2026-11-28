from typing import Dict, Iterable, List, Optional, Sequence

from . import binary, dot11
from .crypto import pmk
from .layouts.connection import ConnectionBlock
from .layouts.key import KeyBlock
from .model.network import Network
from .profiles.parse import ProfileXml
from .registry.network_list import NetworkListProfile
from .registry.wlansvc import WlanSvcProfile


def correlate(
    keys: Iterable[KeyBlock],
    connections: Sequence[ConnectionBlock],
    network_list: Iterable[NetworkListProfile],
    wlansvc: Iterable[WlanSvcProfile],
    profiles: Iterable[ProfileXml],
) -> List[Network]:
    networks: Dict[bytes, Network] = {}

    def network(ssid: bytes) -> Network:
        return networks.setdefault(ssid, Network(ssid))

    for connection in connections:
        _fill(
            network(connection.ssid),
            "pool",
            bssid=binary.mac(connection.bssid),
            auth=dot11.auth_name(connection.auth),
            cipher=dot11.cipher_name(connection.cipher),
        )
    for profile in profiles:
        _fill(network(profile.ssid), "xml", auth=profile.auth, cipher=profile.encryption)
    for entry in network_list:
        _fill(
            network(entry.name.encode("utf-8")),
            "networklist",
            created=entry.created,
            last_connected=entry.last_connected,
            gateway_mac=entry.gateway_mac,
            network_list_profile=entry.guid,
        )
    for entry in wlansvc:
        _fill(
            network(entry.ssid),
            "wlansvc",
            creator=entry.creator_sid,
            wlan_profile=entry.profile_guid,
        )

    orphans = []
    for key in _unique(keys):
        ssid = _pair(key, connections)
        target = network(ssid) if ssid is not None else Network(None)
        if ssid is None:
            orphans.append(target)
        _apply_key(target, key)
    return [*networks.values(), *orphans]


def _apply_key(target: Network, key: KeyBlock) -> None:
    _fill(
        target,
        "key",
        auth=dot11.auth_name(key.auth),
        passphrase=key.passphrase,
        pmk=key.pmk,
        pmkid=key.pmkid,
        key_address=key.address,
    )
    if key.auth == dot11.WPA2_PSK and target.ssid and target.passphrase and target.pmk:
        target.verified = pmk.verify(target.passphrase, target.ssid, target.pmk)


def _pair(key: KeyBlock, connections: Sequence[ConnectionBlock]) -> Optional[bytes]:
    candidates = {c.ssid for c in connections if c.auth == key.auth}
    return candidates.pop() if len(candidates) == 1 else None


def _unique(keys: Iterable[KeyBlock]) -> List[KeyBlock]:
    seen = {}
    for key in keys:
        seen.setdefault((key.auth, key.passphrase, key.pmk, key.pmkid), key)
    return list(seen.values())


def _fill(target: Network, source: str, **values) -> None:
    for name, value in values.items():
        if value is not None and getattr(target, name) is None:
            setattr(target, name, value)
    target.sources.add(source)
