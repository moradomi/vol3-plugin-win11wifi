from volatility3.plugins.windows.wifi import binary


def test_u32_reads_little_endian():
    assert binary.u32(b"\x00\x2b\x00\x00\x00", 1) == 0x2B


def test_nonzero():
    assert binary.nonzero(b"\x00\x00") is None
    assert binary.nonzero(b"\x00\x01") == b"\x00\x01"


def test_cstring_stops_at_nul():
    assert binary.cstring(b"abc\x00def") == b"abc"
    assert binary.cstring(b"abc") == b"abc"


def test_mac():
    assert binary.mac(bytes.fromhex("0a1b2c3d4e5f")) == "0a:1b:2c:3d:4e:5f"
