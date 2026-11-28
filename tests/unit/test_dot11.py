from volatility3.plugins.windows.wifi import dot11


def test_auth_names():
    assert dot11.auth_name(dot11.WPA2_PSK) == "WPA2-PSK"
    assert dot11.auth_name(dot11.WPA3_SAE) == "WPA3-SAE"
    assert dot11.auth_name(99) == "Unknown (99)"


def test_cipher_names():
    assert dot11.cipher_name(4) == "CCMP"
    assert dot11.cipher_name(77) == "Unknown (77)"


def test_profile_auth_names_match_pool_names():
    assert dot11.profile_auth_name("WPA3SAE") == dot11.auth_name(dot11.WPA3_SAE)
    assert dot11.profile_auth_name("WPA2PSK") == dot11.auth_name(dot11.WPA2_PSK)
    assert dot11.profile_auth_name("Custom") == "Custom"
