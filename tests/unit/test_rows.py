from datetime import datetime, timezone

from volatility3.framework import renderers
from volatility3.framework.renderers import format_hints

from volatility3.plugins.windows.wifi import rows
from volatility3.plugins.windows.wifi.dot11 import WPA2_PSK, WPA3_SAE
from volatility3.plugins.windows.wifi.layouts.connection import ConnectionBlock
from volatility3.plugins.windows.wifi.layouts.key import KeyBlock
from volatility3.plugins.windows.wifi.model.network import Network
from volatility3.plugins.windows.wifi.profiles.parse import ProfileXml
from volatility3.plugins.windows.wifi.registry.network_list import NetworkListProfile
from volatility3.plugins.windows.wifi.registry.wlansvc import WlanSvcProfile

UTC = datetime(2026, 11, 28, 18, 37, 31, tzinfo=timezone.utc)


def test_row_matches_columns():
    network = Network(b"HomeNet", pmk=b"\xab" * 32, key_address=0x10, sources={"xml", "key"})
    cells = dict(zip((name for name, _ in rows.COLUMNS), rows.row(network)))
    assert len(cells) == len(rows.COLUMNS)
    assert cells["SSID"] == "HomeNet"
    assert cells["PMK"] == "ab" * 32
    assert isinstance(cells["KeyAddress"], format_hints.Hex)
    assert cells["Sources"] == "key,xml"
    assert isinstance(cells["Passphrase"], renderers.NotAvailableValue)


def test_unpaired_network_has_no_ssid():
    assert isinstance(rows.row(Network(None))[0], renderers.NotAvailableValue)


def test_non_utf8_ssid_is_escaped():
    assert rows.row(Network(b"\xffNet"))[0] == "\\xffNet"


def _named(columns, cells):
    assert len(cells) == len(columns)
    return dict(zip((name for name, _ in columns), cells))


def test_connection_row():
    block = ConnectionBlock(0x2000, b"HomeNet", WPA2_PSK, 4, bytes.fromhex("0a1b2c3d4e5f"))
    cells = _named(rows.POOL_COLUMNS, rows.connection_row(block))
    assert (cells["Type"], cells["SSID"], cells["BSSID"]) == ("connection", "HomeNet", "0a:1b:2c:3d:4e:5f")
    assert (cells["Auth"], cells["Cipher"]) == ("WPA2-PSK", "CCMP")
    assert isinstance(cells["PMK"], renderers.NotAvailableValue)


def test_key_row():
    block = KeyBlock(0x1000, WPA3_SAE, "correct horse", None, b"\x01" * 16)
    cells = _named(rows.POOL_COLUMNS, rows.key_row(block))
    assert (cells["Type"], cells["Auth"], cells["Passphrase"]) == ("key", "WPA3-SAE", "correct horse")
    assert cells["PMKID"] == "01" * 16
    assert isinstance(cells["Address"], format_hints.Hex)
    assert isinstance(cells["SSID"], renderers.NotAvailableValue)


def test_network_list_row():
    profile = NetworkListProfile("{NL}", "HomeNet", UTC, None, "0a:1b:2c:3d:4e:5f")
    cells = _named(rows.NETWORK_LIST_COLUMNS, rows.network_list_row(profile))
    assert (cells["ProfileName"], cells["Created"], cells["NetworkListProfile"]) == ("HomeNet", UTC, "{NL}")
    assert isinstance(cells["LastConnected"], renderers.NotAvailableValue)


def test_wlansvc_row():
    profile = WlanSvcProfile("{IF}", "{WP}", b"HomeNet", UTC, "S-1-5-18")
    cells = _named(rows.WLANSVC_COLUMNS, rows.wlansvc_row(profile))
    assert (cells["SSID"], cells["Creator"], cells["WlanProfile"]) == ("HomeNet", "S-1-5-18", "{WP}")


def test_profile_row_counts_copies():
    cells = _named(rows.PROFILE_COLUMNS, rows.profile_row(ProfileXml(b"Cafe", "WPA2-PSK", None), 3))
    assert (cells["SSID"], cells["Auth"], cells["Copies"]) == ("Cafe", "WPA2-PSK", 3)
    assert isinstance(cells["Encryption"], renderers.NotAvailableValue)
