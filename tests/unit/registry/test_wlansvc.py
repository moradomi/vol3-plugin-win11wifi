from datetime import datetime, timezone

from fixtures.registry import USER_SID_TEXT, band_channel_hints, wlansvc_profile
from volatility3.plugins.windows.wifi.registry import wlansvc
from volatility3.plugins.windows.wifi.registry.tree import RegKey

INTERFACE = "{c7aac48d-18a1-453e-a994-5aedad7e3bac}"
PROFILE = "{085075b6-321c-498c-9a00-250177295e49}"
UTC = datetime(2026, 11, 28, 18, 37, 31, tzinfo=timezone.utc)


def _interfaces(*profiles: RegKey) -> RegKey:
    interface = RegKey(name=INTERFACE, subkeys=(RegKey(name="Profiles", subkeys=profiles),))
    return RegKey(name="Interfaces", subkeys=(interface,))


def test_parses_profile_metadata():
    entries = wlansvc.parse(_interfaces(wlansvc_profile(PROFILE, band_channel_hints(b"TestNet", UTC))))
    assert entries == [
        wlansvc.WlanSvcProfile(INTERFACE.upper(), PROFILE.upper(), b"TestNet", UTC, USER_SID_TEXT)
    ]


def test_skips_profiles_without_hints():
    assert wlansvc.parse(_interfaces(wlansvc_profile(PROFILE, None))) == []


def test_skips_bad_ssid_length():
    assert wlansvc.parse(_interfaces(wlansvc_profile(PROFILE, band_channel_hints(b"", UTC)))) == []


def test_missing_key():
    assert wlansvc.parse(None) == []
