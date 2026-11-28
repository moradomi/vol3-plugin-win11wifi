from fixtures.blocks import key_block


def test_subtag():
    assert key_block(7, subtag=b"wsiw").subtag == b"wsiw"
