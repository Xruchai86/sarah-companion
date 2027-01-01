# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""Ways between sites, what a firewall reports about them. Both real halves together: test/t_centralways.py of os-scdeck."""
import pytest
from app.ways import Ways
from tests.test_rollout import new, ro  # noqa: F401


@pytest.mark.parametrize('at,good', [('192.168.1.1:6520', True), ('10.4.0.1:6521', True), ('203.0.113.9:6520', False), ('8.8.8.8:6520', False), ('169.254.169.254:6520', False),
                                     ('127.0.0.1:6520', False), ('192.168.1.1:22', False), ('192.168.1.1', False), ('evil.example:6520', False)])
def test_the_entry_of_a_way_is_an_address_of_a_home_network(ro, at, good):      # noqa: F811
    """the model of the owner's choice is asked at this address: a firewall must not be able to send the questions elsewhere"""
    w, i = Ways(ro), new(ro, 'Zuhause')
    w.exchange(i, {'ways': {'sha': 'a' * 64, 'hops': [{'id': 'b' * 12, 'at': at}]}}, {})
    h = w.d['fw'][i]['hops']['b' * 12]
    assert bool(h['at']) is good and (h['l'] is not None) is good
