"""
Tests for forward-confirmed reverse DNS on mail server addresses.

All DNS traffic is replaced by a fake resolver; no network access is needed.
"""

import ipaddress
import sys
from pathlib import Path

import dns.name
import dns.resolver
import dns.reversename
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import check_dns  # noqa: E402
from test_dns_errors import _servfail, fake_dns  # noqa: E402,F401  (fixture)

V4, V6 = '8.8.4.4', '2001:4860:4860::8844'       # any global addresses will do


def install(fake_dns, spf=None, mx='mail.example.com', ptr=None, hosts=None):
    """ptr maps address -> name; hosts maps name -> list of addresses."""
    table = {}
    if spf:
        table[('example.com', 'TXT')] = [spf]
    if mx:
        table[('example.com', 'MX')] = [f'10 {mx}.']
    for address, name in (ptr or {}).items():
        reverse = dns.reversename.from_address(address).to_text(omit_final_dot=True)
        table[(reverse, 'PTR')] = name if isinstance(name, Exception) else [
            f'{n}.' for n in ([name] if isinstance(name, str) else name)]
    for name, found in (hosts or {}).items():
        for address in found:
            rdtype = 'AAAA' if ':' in address else 'A'
            table.setdefault((name, rdtype), []).append(address)
    fake_dns(table)


HOSTS = {'mail.example.com': [V4, V6]}


def test_confirmed_ipv4_and_ipv6_pass(fake_dns):
    install(fake_dns, 'v=spf1 mx -all', hosts=HOSTS,
            ptr={V4: 'mail.example.com', V6: 'mail.example.com'})
    records, status, _, _ = check_dns.check_fcrdns('example.com')
    assert status == 'ok'
    assert len(records) == 2


@pytest.mark.parametrize('spf, expected', [
    ('v=spf1 mx -all', 'missing'),
    (f'v=spf1 ip4:{V4} ip6:{V6} -all', 'missing'),
    (f'v=spf1 ip6:{V6}/128 -all', 'missing'),
    ('v=spf1 a:mail.example.com -all', 'missing'),
    ('v=spf1 include:relay.test -all', 'warn'),      # inbound only
    (None, 'warn'),
])
def test_forgotten_ipv6_ptr(fake_dns, spf, expected):
    install(fake_dns, spf, hosts=HOSTS, ptr={V4: 'mail.example.com'})
    records, status, _, _ = check_dns.check_fcrdns('example.com')
    assert status == expected
    assert any(V6 in r and 'no PTR' in r for r in records)


def test_ptr_that_does_not_resolve_back_fails(fake_dns):
    install(fake_dns, f'v=spf1 ip4:{V4} -all', mx=None,
            ptr={V4: 'mail.example.com'}, hosts={'mail.example.com': ['1.1.1.1']})
    records, status, _, _ = check_dns.check_fcrdns('example.com')
    assert status == 'missing'
    assert 'does not resolve back' in records[0]


def test_one_confirmed_name_among_several_is_enough(fake_dns):
    install(fake_dns, f'v=spf1 ip4:{V4} -all', mx=None,
            ptr={V4: ['old.example.com', 'mail.example.com']},
            hosts={'mail.example.com': [V4]})
    assert check_dns.check_fcrdns('example.com')[1] == 'ok'


def test_provider_default_name_warns(fake_dns):
    name = 'static.4.4.8.8.clients.provider.test'
    install(fake_dns, f'v=spf1 ip4:{V4} -all', mx=None, ptr={V4: name}, hosts={name: [V4]})
    assert check_dns.check_fcrdns('example.com')[1] == 'warn'


@pytest.mark.parametrize('name, address, expected', [
    ('static.4.3.2.1.clients.provider.test', '1.2.3.4', True),
    ('ec2-1-2-3-4.compute.test', '1.2.3.4', True),
    ('ip001002003004.isp.test', '1.2.3.4', False),       # not split into octets
    ('host-001-002-003-004.isp.test', '1.2.3.4', True),
    ('mail1.example.com', '1.2.3.4', False),
    ('mx-1-2.example.com', '1.2.3.4', False),
    ('2001-0db8-0000-0000-0000-0000-0000-0001.isp.test', '2001:db8::1', True),
    ('mail.example.com', '2001:db8::1', False),
])
def test_generic_name_detection(name, address, expected):
    assert check_dns._ptr_looks_generic(name, ipaddress.ip_address(address)) is expected


@pytest.mark.parametrize('spf, mx', [
    ('v=spf1 include:_spf.provider.test ~all', 'mx.provider.test'),
    ('v=spf1 ip4:8.8.4.0/24 a -all', None),
    ('v=spf1 -ip4:8.8.4.4 ?ip4:8.8.8.8 -all', None),
])
def test_nothing_to_check_passes(fake_dns, spf, mx):
    install(fake_dns, spf, mx=mx, hosts={'mx.provider.test': [V4], 'example.com': [V4]})
    records, status, _, _ = check_dns.check_fcrdns('example.com')
    assert status == 'ok'
    assert records == ['No mail server addresses to check']


def test_mx_in_another_domain_checked_when_told_it_is_ours(fake_dns):
    install(fake_dns, 'v=spf1 mx -all', mx='mail.other.test', hosts={'mail.other.test': [V4]})
    assert check_dns.check_fcrdns('example.com')[1] == 'ok'
    assert check_dns.check_fcrdns('example.com', assume_self_hosted=True)[1] == 'missing'


def test_private_address_warns(fake_dns):
    install(fake_dns, 'v=spf1 ip4:10.0.0.1 -all', mx=None)
    records, status, _, _ = check_dns.check_fcrdns('example.com')
    assert status == 'warn'
    assert 'not a public address' in records[0]


def test_lookup_failure_is_unverified_unless_something_else_is_wrong(fake_dns):
    install(fake_dns, f'v=spf1 ip4:{V4} -all', mx=None, ptr={V4: _servfail()})
    assert check_dns.check_fcrdns('example.com')[1] == 'unknown'
    install(fake_dns, f'v=spf1 ip4:{V4} ip6:{V6} -all', mx=None, ptr={V4: _servfail()})
    assert check_dns.check_fcrdns('example.com')[1] == 'missing'


@pytest.mark.parametrize('name', ['bad..name', 'x' * 64 + '.test', ''])
def test_invalid_host_name_has_no_addresses(monkeypatch, name):
    def resolve(name, _rdtype, **_kw):
        dns.name.from_text(name)            # real name parsing, no network
        raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr(check_dns._resolver, 'resolve', resolve)
    assert check_dns._addresses_of(name) == []
