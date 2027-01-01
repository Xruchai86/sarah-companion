# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""A device for a WireGuard tunnel (static/zentrale-wg.js): its key against RFC 7748 and another library, the QR code read back by another program,
free addresses and what is refused. The page is in e2e_bereiche.py."""
import base64
import json
import os
import shutil
import subprocess

import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

JS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'app', 'static', 'zentrale-wg.js')
pytestmark = pytest.mark.skipif(not shutil.which('node'), reason='node')
SRV = {'name': 'wg0', 'pubkey': 'U' * 43 + '=', 'port': '51820', 'tunneladdress': '10.10.10.1/24,fd00:5::1/64', 'mtu': '', 'endpoint': '', 'peer_dns': '', 'allowed_ips': ''}
GUEST = {'a': {'name': 'Handy', 'tunneladdress': '10.10.10.2/32, fd00:5::2/128'}}


def js(code, *args):
    r = subprocess.run(['node', '-e', 'global.window = {}; require(process.argv[1]); const T = window.ZentraleWg, a = JSON.parse(process.argv[2]); console.log(JSON.stringify((() => { %s })()))' % code, JS, json.dumps(args)],
                       capture_output=True, text=True, check=False)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def test_the_points_of_the_standard():
    one = js("return [...T.mult(Uint8Array.from(Buffer.from(a[0], 'hex')), Uint8Array.from(Buffer.from(a[1], 'hex')))]",
             'a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4', 'e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c')
    assert bytes(one).hex() == 'c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552'


def test_its_keys_are_the_ones_others_get():
    K = js('return Array.from({length: 12}, () => T.make())')
    assert len({k['priv'] for k in K}) == 12
    for k in K:
        raw = base64.b64decode(k['priv'])
        assert len(raw) == 32 and raw[0] & 7 == 0 and raw[31] & 192 == 64
        assert base64.b64encode(X25519PrivateKey.from_private_bytes(raw).public_key().public_bytes_raw()).decode() == k['pub']


def test_the_picture_can_be_read():
    zx = pytest.importorskip('zxingcpp', reason='pip install zxing-cpp')
    np = pytest.importorskip('numpy')
    for n in (1, 17, 90, 180, 290, 420, 700, 858):
        text = ''.join(chr(33 + (i * 7 + n) % 90) for i in range(n))
        M = np.array(js('return T.qr(a[0])', text), dtype=np.uint8)
        pic = np.kron(np.pad(1 - M, 4, constant_values=1), np.ones((8, 8), np.uint8)) * 255
        assert [x.text for x in zx.read_barcodes(np.ascontiguousarray(pic))] == [text], n
    assert js("return T.qr('x'.repeat(5000))") is None and js("return T.svg(null)") == ''


def test_the_next_free_address():
    assert js('return T.free(a[0], "s", a[1], [])', SRV, GUEST) == '10.10.10.3/32,fd00:5::3/128'
    assert js('return T.free(a[0], "s", a[1], a[2])', SRV, GUEST, ['10.10.10.3/32']) == '10.10.10.4/32,fd00:5::3/128'
    assert js('return T.free(a[0], "s", {}, [])', dict(SRV, tunneladdress='10.9.9.1/30')) == '10.9.9.2/32'
    assert js('return T.free(a[0], "s", a[1], [])', dict(SRV, tunneladdress='10.9.9.1/30'), {'a': {'tunneladdress': '10.9.9.2/32'}}) == '', 'full'


def test_what_is_refused():
    o = {'name': 'Tablet', 'at': 'vpn.example.de', 'addr': '10.10.10.3/32', 'dns': '', 'nets': 'all', 'own': ''}

    def bad(**x):
        return sorted(js('return T.check(a[0], a[1], a[2])', dict(o, **x), SRV, GUEST))
    assert bad() == [] and bad(at='203.0.113.5') == [] and bad(at='[2001:db8::1]') == [] and bad(addr='10.10.10.3/32, fd00:5::9/128') == [] and bad(nets='some', own='192.168.1.0/24') == []
    assert bad(name='') == bad(name='mein Handy') == bad(name='Handy') == bad(name='x\nPostUp = reboot') == ['name']
    assert bad(at='') == bad(at='vpn.example.de:51820') == bad(at='a b') == bad(at='1.2.3') == bad(at='x\nPostUp=y') == ['at']
    assert bad(addr='') == bad(addr='10.10.10.2/32') == bad(addr='10.10.10.1/32') == bad(addr='10.10.11.3/32') == bad(addr='10.10.10.3/24') == bad(addr='fd00:5::2/128') == ['addr']
    assert bad(dns='dns.example.de') == ['dns'] and bad(nets='some') == bad(nets='some', own='x') == ['own']


def test_what_the_device_gets():
    t = js('return T.config(a[0], a[1], {priv: "P", pub: "Q"})', {'name': 'T', 'at': '2001:db8::1', 'addr': '10.10.10.3/32,fd00:5::3/128', 'dns': '10.10.10.1', 'nets': 'some', 'own': '192.168.1.0/24,10.0.0.0/8'}, dict(SRV, mtu='1380'))
    assert t.split('\n') == ['[Interface]', 'PrivateKey = P', 'Address = 10.10.10.3/32, fd00:5::3/128', 'DNS = 10.10.10.1', 'MTU = 1380', '', '[Peer]', 'PublicKey = ' + SRV['pubkey'], 'AllowedIPs = 192.168.1.0/24, 10.0.0.0/8',
                             'Endpoint = [2001:db8::1]:51820', 'PersistentKeepalive = 25', '']
    assert 'AllowedIPs = 0.0.0.0/0, ::/0' in js('return T.config(a[0], a[1], {priv: "P"})', {'at': 'x.de', 'addr': '10.10.10.3/32', 'dns': '', 'nets': 'all', 'own': ''}, SRV)
