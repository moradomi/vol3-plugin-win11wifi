from fixtures.blocks import BSSID, connection_block
from volatility3.plugins.windows.wifi.layouts import connection


def test_parses_connection():
    parsed = connection.parse(connection_block(b"TestNet", auth=9, akm=8, address=0x10))
    assert parsed == connection.ConnectionBlock(0x10, b"TestNet", 9, 4, BSSID)


def test_rejects_other_kinds():
    assert connection.parse(connection_block(b"TestNet", kind=0x03)) is None


def test_rejects_bad_ssid_length():
    assert connection.parse(connection_block(b"")) is None


def test_rejects_non_rsn_suites():
    assert connection.parse(connection_block(b"TestNet", oui=b"\x00\x00\x00")) is None


def test_rejects_missing_bssid():
    assert connection.parse(connection_block(b"TestNet", bssid=bytes(6))) is None
