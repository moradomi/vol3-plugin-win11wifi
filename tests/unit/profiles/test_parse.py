from fixtures.profiles import wlan_profile
from volatility3.plugins.windows.wifi.profiles import parse

SSID_HEX = b"Test Net".hex().upper()


def test_parses_ssid_auth_and_encryption():
    assert parse.parse(wlan_profile("Test Net", SSID_HEX, auth="WPA3SAE")) == parse.ProfileXml(
        b"Test Net", "WPA3-SAE", "AES"
    )


def test_falls_back_to_ssid_name_without_hex():
    text = wlan_profile("Test Net", "").replace("<hex></hex>", "")
    assert parse.parse(text).ssid == b"Test Net"


def test_keeps_truncated_profiles():
    text = wlan_profile("Test Net", SSID_HEX)
    truncated = text[: text.index("<MSM>")]
    assert parse.parse(truncated) == parse.ProfileXml(b"Test Net", None, None)


def test_rejects_text_without_ssid():
    assert parse.parse("<WLANProfile><name>x</name>") is None
