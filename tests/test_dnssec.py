"""
Tests for the DNSSEC check: a signed zone passes only if the parent's DS
record matches one of its keys.

Lookups go to a fake resolver, and signature tests also query small DNS
servers on localhost. No other network access is needed.
"""

import datetime
import socket
import sys
import threading
from pathlib import Path

import dns.dnssec
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rdatatype
import dns.rrset
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import check_dns  # noqa: E402
from test_dns_errors import _servfail, fake_dns  # noqa: E402,F401  (fixture)

# Published example from RFC 4509 §2.3 (key tag 60485).
RFC_NAME = 'dskey.example.com'
RFC_KEY = (
    '256 3 5 AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMz'
    'NXxeYCmZDRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2'
    'wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw==')
RFC_DS_SHA1   = '60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118'
RFC_DS_SHA256 = ('60485 5 2 D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B83'
                 '83F6A1E4469DA50A')
WRONG_DS      = '60485 5 2 ' + '00' * 32
OTHER_TAG_DS  = '12345 5 2 D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A'


def run(fake_dns, keys=None, ds=None):
    """Check the chain only: signature lifetimes are tested further down."""
    table = {}
    if keys:
        table[(RFC_NAME, 'DNSKEY')] = keys
    if ds:
        table[(RFC_NAME, 'DS')] = ds
    fake_dns(table)
    return check_dns._check_dnssec_chain(RFC_NAME)


@pytest.mark.parametrize('ds', [
    [RFC_DS_SHA256], [RFC_DS_SHA1],
    [WRONG_DS, RFC_DS_SHA256],              # one match is enough mid-rollover
])
def test_matching_ds_passes(fake_dns, ds):
    assert run(fake_dns, [RFC_KEY], ds)[1] == 'ok'


def test_owner_name_case_does_not_matter():
    assert check_dns._ds_matches_dnskey(RFC_NAME.upper(), RFC_DS_SHA256, RFC_KEY)


@pytest.mark.parametrize('keys, ds, text', [
    (None, None, 'not configured'),
    ([RFC_KEY], None, 'no DS record'),
    (None, [RFC_DS_SHA256], 'no DNSKEY'),
    ([RFC_KEY], [WRONG_DS], 'does not match'),
    ([RFC_KEY], [OTHER_TAG_DS], 'does not match'),
])
def test_broken_chain_fails(fake_dns, keys, ds, text):
    _, status, summary, suggestions = run(fake_dns, keys, ds)
    assert status == 'missing'
    assert text in summary
    assert suggestions


def test_unsupported_digest_type_is_not_called_a_mismatch(fake_dns):
    assert run(fake_dns, [RFC_KEY], ['60485 5 3 ' + '00' * 32])[1] == 'warn'


def test_ds_lookup_failure_is_unverified(fake_dns):
    fake_dns({(RFC_NAME, 'DNSKEY'): [RFC_KEY], (RFC_NAME, 'DS'): _servfail()})
    with pytest.raises(check_dns.DnsVerificationError):
        check_dns.check_dnssec(RFC_NAME)


# ---------------------------------------------------------------------------
# Signature lifetimes, against a real signed zone on local DNS servers
# ---------------------------------------------------------------------------

ZONE = 'signed.test'
KEY = ec.generate_private_key(ec.SECP256R1())
DNSKEY = dns.dnssec.make_dnskey(KEY.public_key(), 'ECDSAP256SHA256', flags=257)
DS = dns.dnssec.make_ds(ZONE + '.', DNSKEY, 'SHA256').to_text()
QUERY = check_dns._query_signatures       # the real one; fake_dns replaces it


def sign(age_hours, left_hours, unsigned=()):
    """Return {(name, type): [rrset, rrsig]} signed with the given lifetime."""
    now = datetime.datetime.now(datetime.timezone.utc)
    data = {
        (ZONE, 'DNSKEY'): DNSKEY.to_text(),
        (ZONE, 'SOA'): 'ns1.signed.test. h.signed.test. 1 7200 3600 1209600 300',
        (ZONE, 'MX'): '10 mail.signed.test.',
        (f'_25._tcp.mail.{ZONE}', 'TLSA'): '3 1 1 ' + 'ab' * 32,
    }
    zone = {}
    for (name, rdtype), text in data.items():
        rrset = dns.rrset.from_text(name + '.', 300, 'IN', rdtype, text)
        zone[(name, rdtype)] = [rrset]
        if rdtype not in unsigned:
            sig = dns.dnssec.sign(
                rrset, KEY, dns.name.from_text(ZONE), DNSKEY,
                inception=now - datetime.timedelta(hours=age_hours),
                expiration=now + datetime.timedelta(hours=left_hours))
            zone[(name, rdtype)].append(dns.rrset.from_rdata(name + '.', 300, sig))
    return zone


@pytest.fixture
def servers(monkeypatch, fake_dns):
    """servers(zone, ...) runs one local UDP server per zone, as ns1, ns2, ..."""
    sockets = []

    def serve(sock, zone):
        while True:
            try:
                wire, peer = sock.recvfrom(4096)
            except OSError:
                return
            query = dns.message.from_wire(wire)
            q = query.question[0]
            reply = dns.message.make_response(query)
            reply.flags |= dns.flags.AA
            reply.answer = zone.get(
                (q.name.to_text().rstrip('.'), dns.rdatatype.to_text(q.rdtype)), [])
            sock.sendto(reply.to_wire(), peer)

    def install(*zones):
        ports, table = {}, {
            (ZONE, 'DNSKEY'): [DNSKEY.to_text()], (ZONE, 'DS'): [DS],
            (ZONE, 'MX'): ['10 mail.signed.test.'],
            (ZONE, 'NS'): [f'ns{i}.signed.test.' for i in range(1, len(zones) + 1)],
        }
        for i, zone in enumerate(zones, start=1):
            table[(f'ns{i}.signed.test', 'A')] = [f'192.0.2.{i}']
            if zone is None:                 # an unreachable server
                continue
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind(('127.0.0.1', 0))
            sockets.append(sock)
            ports[f'192.0.2.{i}'] = sock.getsockname()[1]
            threading.Thread(target=serve, args=(sock, zone), daemon=True).start()
        fake_dns(table)
        real = dns.query.udp_with_fallback

        def redirect(query, where, timeout):
            if where not in ports:
                raise dns.exception.Timeout()
            return real(query, '127.0.0.1', port=ports[where], timeout=timeout)

        monkeypatch.setattr(dns.query, 'udp_with_fallback', redirect)
        monkeypatch.setattr(check_dns, '_query_signatures', QUERY)
        return check_dns.check_dnssec(ZONE)

    yield install
    for sock in sockets:
        sock.close()


@pytest.mark.parametrize('age, left, expected', [
    (216, 120, 'ok'),           # BIND's default renewal point: 5 of 14 days
    (24, 24, 'ok'),             # short-lived signatures from an online signer
    (300, 36, 'warn'),
    (330, 6, 'missing'),
    (400, -1, 'missing'),       # expired
    (-2, 300, 'missing'),       # not valid yet
])
def test_signature_lifetime(servers, age, left, expected):
    assert servers(sign(age, left))[1] == expected


def test_one_stale_secondary_is_found(servers):
    records, status, _, _ = servers(sign(24, 300), sign(400, -48))
    assert status == 'missing'
    assert any(r.startswith('✓ ns1') for r in records)
    assert any(r.startswith('✗ ns2') and 'EXPIRED' in r for r in records)


@pytest.mark.parametrize('rdtype', ['MX', 'TLSA'])
def test_unsigned_record_fails(servers, rdtype):
    records, status, _, _ = servers(sign(24, 300, unsigned=(rdtype,)))
    assert status == 'missing'
    assert f'{rdtype} at' in records[-1] and 'not signed' in records[-1]


def test_new_signature_beside_an_expired_one_passes(servers):
    zone, old = sign(24, 300), sign(400, -48)
    for key, (_, signature) in old.items():
        zone[key][1].add(signature[0])
    assert servers(zone)[1] == 'ok'


def test_unreachable_server_is_noted_but_does_not_decide(servers):
    records, status, _, _ = servers(None, sign(24, 300))
    assert status == 'ok'
    assert any(r.startswith('? ns1') for r in records)


def test_no_reachable_server_is_unverified(servers):
    assert servers(None)[1] == 'unknown'


def test_falls_back_to_resolver(servers, monkeypatch):
    servers(None)                            # install the fakes
    zone = sign(400, -1)

    class Answer:
        def __init__(self, name, rdtype):
            self.response = dns.message.make_response(dns.message.make_query(name, rdtype))
            self.response.answer = zone.get((name, rdtype), [])

    monkeypatch.setattr(check_dns._cd_resolver, 'resolve',
                        lambda name, rdtype, **_kw: Answer(name, rdtype))
    records, status, _, _ = check_dns.check_dnssec(ZONE)
    assert status == 'missing'
    assert records[-1].startswith('Resolver (')


def test_failure_only_with_validation_on_is_a_dnssec_fault(fake_dns, monkeypatch):
    fake_dns({(ZONE, 'DNSKEY'): _servfail()})
    monkeypatch.setattr(check_dns._cd_resolver, 'resolve', lambda *_a, **_kw: object())
    _, status, summary, _ = check_dns.check_dnssec(ZONE)
    assert status == 'missing'
    assert 'validation is failing' in summary


def test_transient_failure_is_not_blamed_on_dnssec(fake_dns, monkeypatch):
    # The first lookup fails, and works again when repeated.
    fake_dns({})
    failures = [check_dns.dns.resolver.NoNameservers()]

    def resolve(*_a, **_kw):
        if failures:
            raise failures.pop()
        raise check_dns.dns.resolver.NXDOMAIN()

    monkeypatch.setattr(check_dns._resolver, 'resolve', resolve)
    monkeypatch.setattr(check_dns._cd_resolver, 'resolve', lambda *_a, **_kw: object())
    with pytest.raises(check_dns.DnsVerificationError):
        check_dns.check_dnssec(ZONE)
