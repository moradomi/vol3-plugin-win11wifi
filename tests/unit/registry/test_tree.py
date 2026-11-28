from volatility3.plugins.windows.wifi.registry.tree import RegKey

ROOT = RegKey(name="Root", values={"Name": 1}, subkeys=(RegKey(name="Child"),))


def test_lookups_ignore_case():
    assert ROOT.subkey("child").name == "Child"
    assert ROOT.value("NAME") == 1


def test_missing_lookups_return_none():
    assert ROOT.subkey("missing") is None
    assert ROOT.value("missing") is None
