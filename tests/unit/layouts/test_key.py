from fixtures.blocks import key_block
from volatility3.plugins.windows.wifi.dot11 import WPA2_PSK, WPA3_SAE
from volatility3.plugins.windows.wifi.layouts import key

PMK = bytes(range(1, 33))
PMKID = bytes(range(0x40, 0x50))


def test_wpa3_block_yields_passphrase_pmk_and_pmkid():
    parsed = key.parse(key_block(WPA3_SAE, b"correct horse", PMK, PMKID, address=0xABC))
    assert parsed == key.KeyBlock(0xABC, WPA3_SAE, "correct horse", PMK, PMKID)


def test_wpa2_block_yields_pmk_only():
    parsed = key.parse(key_block(WPA2_PSK, pmk=PMK))
    assert (parsed.passphrase, parsed.pmk, parsed.pmkid) == (None, PMK, None)


def test_rejects_other_subtags():
    assert key.parse(key_block(WPA2_PSK, pmk=PMK, subtag=b"wsiw")) is None


def test_rejects_unknown_auth():
    assert key.parse(key_block(3, pmk=PMK)) is None


def test_rejects_wrong_key_length():
    assert key.parse(key_block(WPA2_PSK, pmk=PMK, pmk_length=16)) is None


def test_rejects_block_without_key_material():
    assert key.parse(key_block(WPA3_SAE)) is None


def test_ignores_invalid_passphrases():
    assert key.parse(key_block(WPA3_SAE, b"short", PMK)).passphrase is None
    assert key.parse(key_block(WPA3_SAE, b"bad\x01bytes!", PMK)).passphrase is None
