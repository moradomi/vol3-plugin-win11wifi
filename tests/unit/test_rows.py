from volatility3.framework import renderers
from volatility3.framework.renderers import format_hints

from volatility3.plugins.windows.wifi import rows
from volatility3.plugins.windows.wifi.model.network import Network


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
