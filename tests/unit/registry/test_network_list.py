from datetime import datetime, timezone

from fixtures.registry import network_list_profile, signature
from volatility3.plugins.windows.wifi.registry import network_list
from volatility3.plugins.windows.wifi.registry.tree import RegKey

GUID = "{8d44f9f6-61dd-4f64-ba7f-1c90666afd72}"
LOCAL = datetime(2026, 11, 28, 10, 37, 31)
UTC = datetime(2026, 11, 28, 18, 37, 31, tzinfo=timezone.utc)


def _profiles(*keys: RegKey) -> RegKey:
    return RegKey(name="Profiles", subkeys=keys)


def _signatures(*keys: RegKey) -> RegKey:
    return RegKey(name="Signatures", subkeys=(RegKey(name="Unmanaged", subkeys=keys),))


def test_parses_wireless_profile_in_utc_with_gateway():
    entries = network_list.parse(
        _profiles(network_list_profile(GUID, "TestNet", LOCAL, UTC)),
        _signatures(signature(GUID.upper(), bytes.fromhex("0a1b2c3d4e5f"))),
    )
    assert entries == [
        network_list.NetworkListProfile(GUID.upper(), "TestNet", UTC, UTC, "0a:1b:2c:3d:4e:5f")
    ]


def test_skips_wired_profiles():
    wired = network_list_profile(GUID, "Network", LOCAL, UTC, name_type=6)
    assert network_list.parse(_profiles(wired), None) == []


def test_keeps_local_time_when_offset_is_unknown():
    entry = network_list.parse(_profiles(network_list_profile(GUID, "TestNet", LOCAL, None)), None)[0]
    assert entry.last_connected == LOCAL
    assert entry.gateway_mac is None


def test_missing_key():
    assert network_list.parse(None, None) == []
