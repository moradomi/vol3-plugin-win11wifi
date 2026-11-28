from datetime import datetime, timezone

from volatility3.plugins.windows.wifi.correlate import correlate
from volatility3.plugins.windows.wifi.crypto import pmk
from volatility3.plugins.windows.wifi.dot11 import WPA2_PSK, WPA3_SAE
from volatility3.plugins.windows.wifi.layouts.connection import ConnectionBlock
from volatility3.plugins.windows.wifi.layouts.key import KeyBlock
from volatility3.plugins.windows.wifi.profiles.parse import ProfileXml
from volatility3.plugins.windows.wifi.registry.network_list import NetworkListProfile
from volatility3.plugins.windows.wifi.registry.wlansvc import WlanSvcProfile

BSSID = bytes.fromhex("0a1b2c3d4e5f")
UTC = datetime(2026, 11, 28, 18, 37, 31, tzinfo=timezone.utc)
PMK = pmk.derive("correct horse", b"HomeNet")


def _connection(ssid: bytes, auth: int) -> ConnectionBlock:
    return ConnectionBlock(0x2000, ssid, auth, 4, BSSID)


def _run(keys=(), connections=(), network_list=(), wlansvc=(), profiles=()):
    return correlate(list(keys), list(connections), list(network_list), list(wlansvc), list(profiles))


def test_pairs_key_with_connection_of_same_auth():
    [network] = _run(
        keys=[KeyBlock(0x1000, WPA3_SAE, "correct horse", None, None)],
        connections=[_connection(b"HomeNet", WPA3_SAE)],
    )
    assert (network.ssid, network.passphrase, network.bssid) == (b"HomeNet", "correct horse", "0a:1b:2c:3d:4e:5f")
    assert (network.auth, network.cipher, network.key_address) == ("WPA3-SAE", "CCMP", 0x1000)
    assert network.sources == {"pool", "key"}
    assert network.verified is None


def test_ambiguous_key_stays_unpaired():
    networks = _run(
        keys=[KeyBlock(0x1000, WPA2_PSK, None, PMK, None)],
        connections=[_connection(b"HomeNet", WPA2_PSK), _connection(b"Office", WPA2_PSK)],
    )
    orphan = networks[-1]
    assert (orphan.ssid, orphan.pmk) == (None, PMK)
    assert all(n.pmk is None for n in networks[:-1])


def test_verifies_wpa2_pmk_against_passphrase():
    [good] = _run(
        keys=[KeyBlock(0x1000, WPA2_PSK, "correct horse", PMK, None)],
        connections=[_connection(b"HomeNet", WPA2_PSK)],
    )
    [bad] = _run(
        keys=[KeyBlock(0x1000, WPA2_PSK, "wrong horse!", PMK, None)],
        connections=[_connection(b"HomeNet", WPA2_PSK)],
    )
    assert (good.verified, bad.verified) == (True, False)


def test_duplicate_keys_collapse():
    key = KeyBlock(0x1000, WPA2_PSK, None, PMK, None)
    copy = KeyBlock(0x3000, WPA2_PSK, None, PMK, None)
    [network] = _run(keys=[key, copy], connections=[_connection(b"HomeNet", WPA2_PSK)])
    assert network.key_address == 0x1000


def test_merges_registry_and_profile_sources_by_ssid():
    [network] = _run(
        connections=[_connection(b"HomeNet", WPA2_PSK)],
        profiles=[ProfileXml(b"HomeNet", "WPA3-SAE", "AES")],
        network_list=[NetworkListProfile("{NL}", "HomeNet", UTC, UTC, "0a:1b:2c:3d:4e:5f")],
        wlansvc=[WlanSvcProfile("{IF}", "{WP}", b"HomeNet", UTC, "S-1-5-18")],
    )
    assert network.auth == "WPA2-PSK"
    assert network.cipher == "CCMP"
    assert (network.created, network.gateway_mac, network.network_list_profile) == (UTC, "0a:1b:2c:3d:4e:5f", "{NL}")
    assert (network.creator, network.wlan_profile) == ("S-1-5-18", "{WP}")
    assert network.sources == {"pool", "xml", "networklist", "wlansvc"}


def test_profile_only_network():
    [network] = _run(profiles=[ProfileXml(b"Cafe", "WPA2-PSK", "AES")])
    assert (network.ssid, network.auth, network.cipher) == (b"Cafe", "WPA2-PSK", "AES")
