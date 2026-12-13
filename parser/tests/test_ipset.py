from itable_parser.rules.ipset import parse_ipset


def test_ipset_blocks(ipset_lines):
    sets = parse_ipset(ipset_lines)
    assert sets[0] == {"name": "cali40all-ipam-pools", "type": "hash:net", "family": "inet", "members": ["192.168.0.0/16"]}
    assert sets[1]["members"] == ["10.1.1.1", "10.1.1.2"]


def test_ipset_empty():
    assert parse_ipset([]) == []
