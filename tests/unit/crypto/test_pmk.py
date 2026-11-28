from volatility3.plugins.windows.wifi.crypto import pmk

IEEE_VECTOR = bytes.fromhex("f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e")


def test_derive_matches_ieee_802_11i_vector():
    assert pmk.derive("password", b"IEEE") == IEEE_VECTOR


def test_verify():
    assert pmk.verify("password", b"IEEE", IEEE_VECTOR)
    assert not pmk.verify("password", b"OTHER", IEEE_VECTOR)
