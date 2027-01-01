# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""The Main profile fitted to another firewall: interfaces, networks, aliases, rules; what stays behind and why; no block vanishes, no allow gets wider."""
import copy
from app.mainprofile import alias_sha, categories, fit, gaps, oid, suggest


def iface(key, name, kind='lan', *nets):
    return {'key': key, 'name': name, 'kind': kind, 'nets': list(nets)}


def alias(name, typ, *lines, **kw):
    return dict({'name': name, 'enabled': '1', 'type': typ, 'proto': '', 'counters': '', 'updatefreq': '', 'content': '\n'.join(lines), 'expire': '', 'description': '', 'path_expression': ''}, **kw)


def rule(i, src='lan', dst='inet', action='allow', **kw):
    return dict({'id': i, 'name': i, 'src_zones': [src], 'dst_zones': [dst], 'action': action}, **kw)


T = {'v': 1, 'ifs': [iface('lan', 'LAN', 'lan', '192.168.1.0/24', '2a02:1:1:1::/64'), iface('opt1', 'IoT', 'lan', '192.168.20.0/24'), iface('opt2', 'WG', 'vpn'), iface('wan', 'WAN', 'wan')],
     'zones': {'lan': {'name': 'LAN', 'kind': 'internal', 'members': ['lan'], 'managed': True}, 'iot': {'name': 'IoT', 'members': ['opt1'], 'managed': True, 'intrazone': 'deny'},
               'vpn': {'name': 'VPN', 'members': ['opt2'], 'managed': True}, 'inet': {'name': 'Internet', 'kind': 'external', 'members': ['wan']}},
     'addresses': {}, 'services': {'web': {'name': 'Web', 'items': ['tcp:80,443']}}, 'policies': [], 'sections': [], 'profiles': {'url': {}, 'av': {}, 'ips': {}, 'groups': {}}, 'aliases': [], 'devs': {}}
H = {'v': 1, 'ifs': [iface('lan', 'Zuhause', 'lan', '10.5.0.0/23'), iface('opt3', 'iot', 'lan', '10.6.0.0/24'), iface('opt4', 'Gast', 'lan', '10.7.0.0/24'), iface('wan', 'WAN', 'wan')],
     'zones': {}, 'aliases': {}, 'profiles': {'url': {}, 'av': {}, 'ips': {}, 'groups': {}}, 'ids': [], 'sections': [], 'policies': 0}
ALL = {'ifs': {'lan': ['lan'], 'opt1': ['opt3'], 'wan': ['wan']}}


def go(pols=(), aliases=(), c=ALL, h=H, **t):
    t = dict(copy.deepcopy(T), policies=list(pols), aliases=list(aliases), **t)
    r = fit(t, copy.deepcopy(h), c)
    r['p'] = {i['id']: next((p for p in r['out']['policies'] if p['id'] == oid('p' + i['id'])), None) for i in r['items'] if i['kind'] == 'rule'}
    r['why'] = {i['id']: i['why'] for i in r['items'] if not i['ok']}
    return r


def test_same_names_are_proposed_and_vpn_never():
    assert suggest(T, H) == {'opt1': ['opt3'], 'wan': ['wan']}


def test_zones_come_with_their_settings_and_existing_ones_stay():
    r = go([rule('a'), rule('b', 'iot')])
    z = r['out']['zones']
    assert z['iot'] == {'name': 'IoT', 'managed': True, 'intrazone': 'deny', 'members': ['opt3'], 'networks': []} and r['ready'] and r['spare'] == ['opt4']
    h = dict(H, zones={'heim': {'name': 'Heim', 'kind': 'internal', 'members': ['lan'], 'managed': True}, 'iot': {'name': 'Kameras', 'kind': 'internal', 'members': ['opt4'], 'managed': True}})
    r = go([rule('a'), rule('b', 'iot')], h=h)
    assert 'heim' not in r['out']['zones'] and r['p']['a']['src_zones'] == ['heim'], 'the zone that is there is used and not touched'
    assert r['p']['b']['src_zones'] == [oid('ziot')] and r['out']['zones'][oid('ziot')]['members'] == ['opt3'], 'the same id means another zone there'


def test_one_to_many_many_to_one_and_none():
    r = go([rule('a')], c={'ifs': {'lan': ['lan', 'opt4'], 'wan': ['wan']}})
    assert r['out']['zones']['lan']['members'] == ['lan', 'opt4']
    r = go([rule('a'), rule('b', 'iot')], c={'ifs': {'lan': ['lan'], 'opt1': ['lan'], 'wan': ['wan']}})
    assert r['p']['a']['src_zones'] == r['p']['b']['src_zones'] == ['lan'] and ['merged', 'lan', 'lan', 'opt1'] in r['notes']
    r = go([rule('b', 'iot'), rule('c', action='deny', src_zones=['lan', 'iot']), rule('d', 'iot', action='deny')], c={'ifs': {'lan': ['lan'], 'wan': ['wan']}})
    assert r['why'] == {'b': 'noif', 'd': 'noif'} and r['p']['c']['src_zones'] == ['lan'] and not r['must'], 'where the interface is missing nothing can be blocked either'
    assert [i['gone'] for i in r['items'] if i['id'] == 'c'] == [[['noif', 'IoT']]], 'and the rule that lost a part says so'


def test_the_partner_of_a_cluster_has_the_same_alias_already():
    """OPNsense copied it over; an address answered with itself must not count as another content (test firewalls 31.12.2026)"""
    a = alias('Ausser', 'network', '172.20.0.0/24', '!172.20.0.7/32')
    vals = {'172.20.0.0/24': '172.20.0.0/24', '172.20.0.7/32': '172.20.0.7'}
    r = go([dict(rule('a'), dst=['alias:Ausser'])], [a], dict(ALL, vals=vals), dict(H, aliases={'Ausser': alias_sha(a)}))
    assert r['why'] == {} and r['ready'] and r['out']['aliases'] == [] and r['p']['a']['dst'] == ['alias:Ausser']


def test_wrong_assignments_are_refused():
    assert go([rule('a')], c={'ifs': {'lan': ['wan'], 'wan': ['wan']}})['bad'] == [['wan', 'lan', 'wan']]
    assert go([rule('a')], c={'ifs': {'opt2': ['lan']}})['bad'] == [['ifs', 'opt2', 'lan']]
    h = dict(H, ifs=H['ifs'] + [iface('opt9', 'Doppelt', 'lan', '10.5.1.0/24')])
    r = go([rule('a')], c={'ifs': {'lan': ['lan'], 'opt1': ['opt9'], 'wan': ['wan']}}, h=h)
    assert r['bad'] == [['overlap', 'lan', 'opt9']] and not r['ready']


def test_a_network_becomes_the_interfaces_own():
    r = go([dict(rule('a'), src=['192.168.1.0/24', '2a02:1:1:1::/64'], dst=['1.1.1.1', '10.0.0.0/8'])])
    assert r['p']['a']['src'] == ['ifnet:lan'] and r['p']['a']['dst'] == ['1.1.1.1', '10.0.0.0/8']
    assert next(i for i in r['items'] if i['id'] == 'a')['was']['src'][0] == '192.168.1.0/24'


def test_an_allow_never_gets_wider_a_block_never_narrower():
    h = dict(H, ifs=[iface('lan', 'LAN', 'lan', '10.5.0.0/23', '2a02:9::/64')] + H['ifs'][1:])
    v4 = {'src': ['192.168.1.0/24']}
    r = go([dict(rule('a'), **v4), dict(rule('b', action='deny'), **v4), dict(rule('c'), src_not=True, **v4), dict(rule('d', action='deny'), src_not=True, **v4)], h=h)
    assert r['p']['a']['src'] == ['10.5.0.0/23'], 'Main meant IPv4 only: IPv6 is not opened'
    assert r['p']['b']['src'] == ['ifnet:lan'] and r['p']['c']['src'] == ['ifnet:lan'] and r['p']['d']['src'] == ['10.5.0.0/23']


def test_unclear_networks_are_asked_never_guessed():
    P = [dict(rule('a'), dst=['192.168.1.64/26']), dict(rule('b', action='deny'), dst=['172.20.0.0/24']), dict(rule('c'), dst=['192.168.1.77'])]
    r = go(P)
    assert r['why'] == {'a': 'ask', 'b': 'ask', 'c': 'device'} and r['must'] == ['b'] and not r['ready']
    assert r['ask'] == [{'v': '172.20.0.0/24', 'where': ['b']}, {'v': '192.168.1.64/26', 'where': ['a']}]
    r = go(P, c=dict(ALL, vals={'172.20.0.0/24': '10.9.0.0/24', '192.168.1.64/26': '-', '192.168.1.77': '10.5.0.7'}))
    assert r['p']['b']['dst'] == ['10.9.0.0/24'] and r['p']['c']['dst'] == ['10.5.0.7'] and r['why'] == {'a': 'drop'} and r['ready'] and not r['ask']


def test_devices_vpn_and_own_addresses_stay_behind():
    m = 'dev:aa:bb:cc:dd:ee:ff'
    r = go([dict(rule('a'), src=[m]), dict(rule('b', action='deny'), src=[m]), rule('c', 'vpn'), dict(rule('d'), dst=['vpn:']), dict(rule('e'), until=99), dict(rule('f', action='deny'), src=[m, '192.168.1.0/24']),
            dict(rule('g', dst='any'), dst=['ifaddr:lan']), dict(rule('h', dst='any'), dst=['self']), dict(rule('i', dst='any', action='deny'), dst=['own:'])], devs={m[4:]: 'Konsole'})
    assert r['why'] == {'a': 'device', 'b': 'device', 'c': 'vpn', 'd': 'vpn', 'e': 'until', 'f': 'mixed', 'i': 'vip'}
    assert r['must'] == ['f', 'i'], 'a block that also meant the LAN has to be decided, one for a single device not'
    assert next(i for i in r['items'] if i['id'] == 'a')['what'] == 'Konsole' and r['p']['g']['dst'] == ['ifaddr:lan'] and r['p']['h']['dst'] == ['self']
    r = go([dict(rule('a'), src=[m])], c=dict(ALL, vals={m: 'AA:00:00:00:00:01'}))
    assert r['p']['a']['src'] == ['dev:aa:00:00:00:00:01'], 'named by hand: the device of the other firewall'


def test_everything_except_needs_every_part():
    r = go([dict(rule('a'), dst=['1.2.3.4', 'alias:geraete'], dst_not=True), dict(rule('b'), dst=['8.8.8.8', '192.168.20.0/24'], dst_not=True)], [alias('geraete', 'host', '192.168.1.5')], c={'ifs': {'lan': ['lan'], 'wan': ['wan']}})
    assert r['why']['a'] == 'mixed' and r['why']['b'] == 'mixed' and not r['out']['policies']


def test_aliases():
    A = [alias('laender', 'geoip', 'DE', 'AT'), alias('ports', 'port', '80', '443'), alias('netz', 'network', '192.168.1.0/24', '2a02:1:1:1::/64'), alias('konsole', 'host', '192.168.1.9'),
         alias('misch', 'host', '192.168.1.9', '9.9.9.9'), alias('gruppe', 'networkgroup', 'laender', 'netz'), alias('kaputt', 'networkgroup', 'laender', 'konsole'), alias('hosts', 'host', 'example.org', 'nas.local'),
         alias('seite', 'host', 'example.org', 'laender'), alias('zugang', 'urltable', left='secret'), alias('bereich', 'host', '192.168.1.10-192.168.1.20'), alias('wan', 'host', 'own:wan'),
         alias('intern', 'network', '__opt1_network', '!192.168.20.0/24')]
    r = go([], A)
    got = {a['name']: a['content'] for a in r['out']['aliases']}
    assert got == {'laender': 'DE\nAT', 'ports': '80\n443', 'netz': '__lan_network', 'gruppe': 'laender\nnetz', 'seite': 'example.org\nlaender', 'intern': '__opt3_network\n!10.6.0.0/24'}
    assert r['why'] == {'konsole': 'device', 'misch': 'mixed', 'kaputt': 'mixed', 'hosts': 'mixed', 'zugang': 'secret', 'bereich': 'ask', 'wan': 'own'}
    names = [a['name'] for a in r['out']['aliases']]
    assert names.index('gruppe') > names.index('laender') and names.index('gruppe') > names.index('netz')
    r = go([dict(rule('a', action='deny'), src=['alias:misch']), dict(rule('b', action='deny'), src=['alias:konsole']), dict(rule('c'), src=['alias:misch']), dict(rule('d'), dst=['alias:laender'])], A)
    assert r['must'] == ['a'] and r['why']['c'] == 'mixed' and r['p']['d']['dst'] == ['alias:laender'], 'a block that loses real addresses is never dropped silently'
    r = go([dict(rule('a', action='deny'), src=['alias:misch'])], A, c=dict(ALL, drop=['a']))
    assert not r['must'] and r['why']['a'] == 'drop'
    r = go([], [alias('x', 'networkgroup', 'y'), alias('y', 'networkgroup', 'x')])
    assert not r['out']['aliases'], 'a circle ends'


def test_an_alias_that_is_there_is_never_overwritten():
    a = alias('laender', 'geoip', 'DE')
    h = dict(H, aliases={'laender': alias_sha(alias('laender', 'geoip', 'DE'))})
    r = go([dict(rule('a'), dst=['alias:laender'])], [a], h=h)
    assert r['out']['aliases'] == [] and r['p']['a']['dst'] == ['alias:laender'], 'the same: the one that is there is used'
    h = dict(H, aliases={'laender': alias_sha(alias('laender', 'geoip', 'FR'))})
    P = [dict(rule('a', action='deny'), dst=['alias:laender'])]
    r = go(P, [a], h=h)
    assert r['why'] == {'a': 'exists', 'laender': 'exists'} and r['must'] == ['a']
    r = go(P, [a], h=h, c=dict(ALL, alias={'laender': 'new'}))
    assert r['out']['aliases'][0]['name'] == 'laender_Main' and r['p']['a']['dst'] == ['alias:laender_Main'] and r['ready']
    r = go(P, [a], h=h, c=dict(ALL, alias={'laender': 'own'}))
    assert not r['out']['aliases'] and r['p']['a']['dst'] == ['alias:laender']


def test_objects_services_and_profiles():
    t = {'addresses': {'dns': {'name': 'DNS', 'type': 'net', 'value': ['9.9.9.9', '192.168.1.0/24']}, 'nas': {'type': 'net', 'value': ['192.168.1.4']}, 'beide': {'type': 'group', 'members': ['dns', 'nas']}, 'g': {'type': 'group', 'members': ['dns']}},
         'profiles': {'url': {'kinder': {'categories': {'games': 'override'}, 'override': True}, 'std': {'categories': {}}}, 'av': {'standard': {'isolate': False}}, 'ips': {}, 'groups': {'alle': {'url': 'std', 'av': 'standard'}}}}
    h = dict(H, profiles={'url': {'std': 'x' * 64}, 'av': {}, 'ips': {}, 'groups': {}})
    r = go([dict(rule('a'), dst=['g'], services=['web'], prof={'group': 'alle'}), dict(rule('b', action='deny'), dst=['beide']), dict(rule('c'), dst=['nas'])], h=h, **t)
    o = r['out']
    assert r['p']['a']['dst'] == [oid('ag')] and o['addresses'][oid('ag')]['members'] == [oid('adns')] and o['addresses'][oid('adns')]['value'] == ['9.9.9.9', '10.5.0.0/23'] and oid('anas') not in o['addresses']
    assert r['p']['a']['services'] == [oid('sweb')] and o['services'][oid('sweb')]['items'] == ['tcp:80,443']
    assert o['profiles']['url']['std-main'] == {'categories': {}} and o['profiles']['groups']['alle'] == {'url': 'std-main', 'av': 'standard'}, 'a profile there with the same name stays'
    assert o['profiles']['url']['kinder'] == {'categories': {'games': 'block'}} and ['override', 'kinder'] in r['notes'], 'the password stays on Main: blocked until one is set'
    assert r['why']['b'] == 'mixed' and r['must'] == ['b'] and r['why']['c'] == 'device'


def test_order_sections_and_ids():
    r = go([dict(rule('a'), section='Basis'), dict(rule('b'), section='Basis'), rule('c')], h=dict(H, sections=['Basis']))
    assert [p['section'] for p in r['out']['policies']] == ['Basis (Main)', 'Basis (Main)', 'Main-Profil'] and r['out']['sections'] == ['Basis (Main)', 'Main-Profil']
    assert [p['name'] for p in r['out']['policies']] == ['a', 'b', 'c'] and r['out']['pos'] == 'after'
    assert go([rule('a')])['p']['a']['id'] == oid('pa') == go([rule('a')])['p']['a']['id'], 'the same id every time: a later comparison finds it again'


def test_a_public_ipv6_address_at_home_is_a_device():
    r = go([dict(rule('a'), src=['2a02:1:1:1::50']), dict(rule('b'), src=['2a02:1:1:1:8000::/65']), dict(rule('c'), dst=['2a02:7::/48'])], [alias('v6', 'host', '2a02:1:1:1::50')])
    assert r['why'] == {'a': 'device', 'b': 'ask', 'v6': 'device'} and r['p']['c']['dst'] == ['2a02:7::/48']


def test_a_second_round_replaces_what_came_from_main():
    a, sha = alias('laender', 'geoip', 'DE'), alias_sha(alias('laender', 'geoip', 'FR'))
    P = [dict(rule('a'), dst=['alias:laender'], prof={'url': 'std'})]
    t = {'profiles': {'url': {'std': {'categories': {}}}, 'av': {}, 'ips': {}, 'groups': {}}}
    h = dict(H, aliases={'laender': sha}, geoip=False, mine={'aliases': {'laender': sha}, 'profiles': {'url': {'std': 'x'}}}, profiles={'url': {'std': 'x'}, 'av': {}, 'ips': {}, 'groups': {}},
             own=[{'id': 'z', 'name': 'Alles', 'action': 'deny', 'on': True, 'wide': True}])
    r = go(P, [a], h=h, **t)
    assert r['out']['aliases'][0]['content'] == 'DE' and r['out']['aliases'][0]['name'] == 'laender' and r['out']['profiles']['url'] == {'std': {'categories': {}}}
    assert ['geoip'] in r['notes'] and ['wide', 'Alles'] in r['notes']
    assert ['wide', 'Alles'] not in go(P, [a], h=h, c=dict(ALL, pos='before'), **t)['notes']
    h['aliases'] = {'laender': 'f' * 64}
    assert go(P, [a], h=h, **t)['why']['laender'] == 'exists', 'changed there meanwhile: asked'
    assert go(P, [a], h=h, c=dict(ALL, alias={'laender': 'over'}), **t)['out']['aliases'][0]['name'] == 'laender'
    h['mine'] = {}
    assert go(P, [a], h=h, c=dict(ALL, alias={'laender': 'over'}), **t)['why']['laender'] == 'exists', 'an owner alias of its own alias cannot be replaced at all'


def test_single_categories_bring_what_their_rules_need_and_nothing_else():
    pols = [dict(rule('ads', action='deny', section='Werbung'), dst=['alias:Werbung']), dict(rule('kid', 'iot', section='Kinder', prof={'group': 'kinder'}, services=['web']), dst=['alias:Schule']),
            dict(rule('lab', section='Labor'), dst=['172.30.0.0/24', 'g1']), rule('solo', section='')]
    al = [alias('Werbung', 'urltable', 'https://x.example/ads.txt'), alias('Schule', 'networkgroup', 'Server'), alias('Server', 'network', '9.9.9.9'), alias('Niemand', 'network', '172.31.0.0/24')]
    kw = {'addresses': {'g1': {'type': 'group', 'members': ['n1']}, 'n1': {'type': 'net', 'value': ['8.8.8.8']}}, 'sections': ['Leer', 'Kinder', 'Werbung'],
          'profiles': {'url': {'a': {'categories': {}}, 'b': {'categories': {}}}, 'av': {}, 'ips': {}, 'groups': {'kinder': {'url': 'a'}, 'andere': {'url': 'b'}}}}
    r = go(pols, al, **kw)
    assert [(x['name'], x['n'], x['on']) for x in r['cats']] == [('Kinder', 1, True), ('Werbung', 1, True), ('Labor', 1, True), ('', 1, True)] and r['ask'] and r['gaps'] == []
    r = go(pols, al, c=dict(ALL, secs=['Kinder']), **kw)
    o = r['out']
    assert [p['name'] for p in o['policies']] == ['kid'] and [a['name'] for a in o['aliases']] == ['Server', 'Schule'], 'an alias inside an alias comes along'
    assert o['profiles'] == {'url': {'a': {'categories': {}}}, 'groups': {'kinder': {'url': 'a'}}} and list(o['zones']) == ['iot', 'inet'] and not o['addresses']
    assert r['ask'] == [] and r['ready'], 'nothing is asked about networks nobody needs'
    r = go(pols, al, c=dict(ALL, secs=['Labor']), **kw)
    assert [a['v'] for a in r['ask']] == ['172.30.0.0/24'] and not r['must']
    r = go(pols, al, c=dict(ALL, secs=['']), **kw)
    assert [p['name'] for p in r['out']['policies']] == ['solo']
    assert not go(pols, al, c=dict(ALL, secs=['gibt es nicht mehr']), **kw)['ready'] and not go(pols, al, c=dict(ALL, secs=[]), **kw)['ready']


def test_a_block_that_is_not_chosen_is_named_when_an_allow_stands_behind_it():
    pols = [rule('b1', 'iot', 'lan', action='deny', section='Sperren'), rule('b2', 'any', 'inet', action='reject', section='Sperren'), rule('b3', 'lan', 'inet', action='deny', section='Sperren', enabled=False),
            rule('a1', section='Netz'), rule('b4', action='deny', section='Sperren')]
    assert gaps(dict(T, policies=pols), ['Netz']) == [['Sperren', 'b2', 'a1']], 'other zones, switched off or behind it: nothing is missing'
    assert go(pols, c=dict(ALL, secs=['Netz']))['gaps'] == [['Sperren', 'b2', 'a1']] and gaps(dict(T, policies=pols), ['Netz', 'Sperren']) == []
    assert categories(dict(T, policies=pols)) == [{'name': 'Sperren', 'n': 4}, {'name': 'Netz', 'n': 1}]


def test_what_came_from_main_before_and_goes_now_is_named():
    h = dict(H, mine={'aliases': {}, 'profiles': {}, 'policies': [[oid('pa'), 'a'], [oid('pb'), 'b'], [oid('pc'), 'c']]})
    pols = [rule('a', section='X'), rule('b', section='Y')]
    assert go(pols, h=h, c=ALL)['away'] == ['c']
    assert go(pols, h=h, c=dict(ALL, secs=['X'], keep=[oid('pc')]))['away'] == ['b']
