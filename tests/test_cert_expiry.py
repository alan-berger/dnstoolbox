"""
Tests for the TLS certificate expiry check.

Certificates are generated on the fly with a chosen expiry, so grading is
tested against real DER data. Network fetches are replaced by fakes, except
for the implicit-TLS fetcher, which is exercised against a local TLS server.
"""

import datetime as dt
import socket
import ssl
import sys
import threading
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import check_dns  # noqa: E402
from test_dns_errors import _servfail, fake_dns  # noqa: E402,F401  (fixture)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_cert(days_left, cn='host.example.com'):
    """Return (der, key) for a self-signed cert expiring in days_left days (+1h)."""
    key  = ec.generate_private_key(ec.SECP256R1())
    now  = dt.datetime.now(dt.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=400))
            .not_valid_after(now + dt.timedelta(days=days_left, hours=1))
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER), key, cert


def der(days_left):
    return make_cert(days_left)[0]


@pytest.fixture(autouse=True)
def clear_cache():
    check_dns._SMTP_CERT_CACHE.clear()
    yield
    check_dns._SMTP_CERT_CACHE.clear()


@pytest.fixture
def endpoints(monkeypatch):
    """
    endpoints({(host, port): der_bytes | 'unreachable' | 'error'}) replaces
    both fetchers. Returns the list of (host, port, protocol) calls made.
    """
    calls = []

    def install(table):
        def lookup(host, port):
            value = table.get((host, port), 'unreachable')
            if value == 'unreachable':
                return None, check_dns._Unreachable(f"connection to {host}:{port} timed out")
            if value == 'error':
                return None, f"{host}:{port} does not advertise STARTTLS"
            return value, None

        def smtp(host, port=25, timeout=10):
            calls.append((host, port, 'smtp'))
            cert, err = lookup(host, port)
            return cert, [], None, err

        def tls(host, port=443, timeout=10):
            calls.append((host, port, 'tls'))
            return lookup(host, port)

        monkeypatch.setattr(check_dns, '_fetch_smtp_certificate', smtp)
        monkeypatch.setattr(check_dns, '_fetch_tls_certificate', tls)
        return calls
    return install


def addr(*hosts):
    """DNS table entries giving each host an A record."""
    return {(h, 'A'): ['192.0.2.10'] for h in hosts}


DOMAIN_DNS = {
    ('example.com', 'MX'): ['10 mx1.example.com.', '20 mx2.example.com.'],
    ('_mta-sts.example.com', 'TXT'): ['v=STSv1; id=20260101000000'],
    **addr('mx1.example.com', 'mx2.example.com', 'mta-sts.example.com'),
}


# ---------------------------------------------------------------------------
# Target parsing
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('entry, expected', [
    ('mail.example.com',            ('mail.example.com', 443, 'tls')),
    ('Mail.Example.com.',           ('mail.example.com', 443, 'tls')),
    ('mail.example.com:25',         ('mail.example.com', 25, 'smtp')),
    ('mail.example.com:587',        ('mail.example.com', 587, 'smtp')),
    ('mail.example.com:465',        ('mail.example.com', 465, 'tls')),
    ('imap.example.com:993',        ('imap.example.com', 993, 'tls')),
    ('mx.example.com:2525/smtp',    ('mx.example.com', 2525, 'smtp')),
    ('web.example.com:8443/TLS',    ('web.example.com', 8443, 'tls')),
    ('mail.example.com/smtp',       ('mail.example.com', 443, 'smtp')),
    ('  mail.example.com:25  ',     ('mail.example.com', 25, 'smtp')),
])
def test_parse_cert_target(entry, expected):
    assert check_dns._parse_cert_target(entry) == expected


@pytest.mark.parametrize('entry, message', [
    ('', 'empty'),
    ('mail.example.com:abc', "invalid port 'abc'"),
    ('mail.example.com:0', 'out of range'),
    ('mail.example.com:70000', 'out of range'),
    ('mail.example.com:25/imap', "unknown protocol 'imap'"),
    ('not a host', 'invalid host'),
    ('192.0.2.1:443', 'invalid host'),
])
def test_parse_cert_target_rejects(entry, message):
    with pytest.raises(ValueError, match=message):
        check_dns._parse_cert_target(entry)


def test_hosts_file(tmp_path):
    f = tmp_path / 'hosts.txt'
    f.write_text(
        "# certificate endpoints\n"
        "\n"
        "mail.example.com:587\n"
        "imap.example.com:993   # IMAPS\n"
        "   web.example.com\n"
    )
    assert check_dns._load_cert_hosts_file(f) == [
        ('mail.example.com', 587, 'smtp'),
        ('imap.example.com', 993, 'tls'),
        ('web.example.com', 443, 'tls'),
    ]


def test_hosts_file_reports_line_number(tmp_path):
    f = tmp_path / 'hosts.txt'
    f.write_text("mail.example.com\n# ok\nbad host:25\n")
    with pytest.raises(ValueError, match=r'line 3: invalid host'):
        check_dns._load_cert_hosts_file(f)


# ---------------------------------------------------------------------------
# Expiry arithmetic
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('days', [90, 21, 1, 0])
def test_certificate_expiry_days(days):
    got, not_after, err = check_dns._certificate_expiry(der(days))
    assert err is None and got == days
    assert not_after.endswith('+00:00')


def test_certificate_expiry_expired_is_negative():
    got, _, _ = check_dns._certificate_expiry(der(-3))
    assert got == -3


def test_certificate_expiry_garbage():
    got, _, err = check_dns._certificate_expiry(b'not a certificate')
    assert got is None and 'could not parse' in err


# ---------------------------------------------------------------------------
# Discovery
# ---------------------------------------------------------------------------

def test_discovers_mx_and_mta_sts_hosts(fake_dns, endpoints):
    fake_dns(DOMAIN_DNS)
    calls = endpoints({
        ('mx1.example.com', 25): der(60),
        ('mx2.example.com', 25): der(60),
        ('mta-sts.example.com', 443): der(60),
    })
    records, status, summary, _ = check_dns.check_cert_expiry('example.com')
    assert status == 'ok'
    assert calls == [('mx1.example.com', 25, 'smtp'), ('mx2.example.com', 25, 'smtp'),
                     ('mta-sts.example.com', 443, 'tls')]
    assert records[0].startswith('✓ mx1.example.com:25/smtp [MX] — expires in 60 day(s)')
    assert records[2].startswith('✓ mta-sts.example.com:443/tls [MTA-STS policy host]')
    assert summary == 'All 3 certificate(s) are valid for more than 21 days.'


def test_no_mta_sts_record_means_no_policy_host(fake_dns, endpoints):
    fake_dns({('example.com', 'MX'): ['10 mx1.example.com.'], **addr('mx1.example.com')})
    calls = endpoints({('mx1.example.com', 25): der(60)})
    check_dns.check_cert_expiry('example.com')
    assert calls == [('mx1.example.com', 25, 'smtp')]


def test_null_mx_discovers_nothing(fake_dns, endpoints):
    fake_dns({('example.com', 'MX'): ['0 .']})
    calls = endpoints({})
    records, status, summary, suggestions = check_dns.check_cert_expiry('example.com')
    assert calls == []
    assert status == 'ok'
    assert summary.startswith('No TLS endpoints to check')
    assert '--cert-host' in suggestions[0]


def test_discovery_lookup_failure_is_unverified(fake_dns, endpoints):
    fake_dns({('example.com', 'MX'): _servfail()})
    endpoints({})
    records, status, _, _ = check_dns.check_cert_expiry('example.com')
    assert status == 'unknown'
    assert records[0].startswith('? MX hosts could not be discovered')


# ---------------------------------------------------------------------------
# Configured targets
# ---------------------------------------------------------------------------

def test_configured_targets_added_to_discovered(fake_dns, endpoints):
    fake_dns({**DOMAIN_DNS, **addr('imap.example.com')})
    calls = endpoints({
        ('mx1.example.com', 25): der(60), ('mx2.example.com', 25): der(60),
        ('mta-sts.example.com', 443): der(60), ('imap.example.com', 993): der(60),
    })
    records, status, _, _ = check_dns.check_cert_expiry(
        'example.com', extra_targets=[('imap.example.com', 993, 'tls')])
    assert status == 'ok'
    assert calls[-1] == ('imap.example.com', 993, 'tls')
    assert records[-1].startswith('✓ imap.example.com:993/tls [configured]')


def test_duplicate_of_discovered_target_checked_once(fake_dns, endpoints):
    fake_dns(DOMAIN_DNS)
    calls = endpoints({
        ('mx1.example.com', 25): der(60), ('mx2.example.com', 25): der(60),
        ('mta-sts.example.com', 443): der(60),
    })
    check_dns.check_cert_expiry('example.com',
                                extra_targets=[('mx1.example.com', 25, 'smtp')])
    assert calls.count(('mx1.example.com', 25, 'smtp')) == 1


def test_no_discovery_checks_only_configured(fake_dns, endpoints):
    fake_dns({**DOMAIN_DNS, **addr('web.example.com')})
    calls = endpoints({('web.example.com', 443): der(60)})
    records, status, _, _ = check_dns.check_cert_expiry(
        'example.com', extra_targets=[('web.example.com', 443, 'tls')], discover=False)
    assert calls == [('web.example.com', 443, 'tls')]
    assert len(records) == 1 and status == 'ok'


def test_no_discovery_and_nothing_configured(endpoints):
    calls = endpoints({})
    records, status, summary, _ = check_dns.check_cert_expiry('example.com', discover=False)
    assert calls == [] and status == 'ok'
    assert records == ['No certificate hosts to check']


# ---------------------------------------------------------------------------
# Grading
# ---------------------------------------------------------------------------

def one_target(fake_dns, endpoints, value, **kwargs):
    fake_dns(addr('web.example.com'))
    endpoints({('web.example.com', 443): value})
    return check_dns.check_cert_expiry(
        'example.com', extra_targets=[('web.example.com', 443, 'tls')],
        discover=False, **kwargs)


@pytest.mark.parametrize('days, status, mark', [
    (60, 'ok', '✓'),
    (22, 'ok', '✓'),
    (21, 'warn', '⚠'),       # warn threshold is inclusive
    (11, 'warn', '⚠'),
    (10, 'missing', '✗'),    # critical threshold is inclusive
    (0, 'missing', '✗'),
])
def test_thresholds(fake_dns, endpoints, days, status, mark):
    records, got, _, _ = one_target(fake_dns, endpoints, der(days))
    assert got == status
    assert records[0].startswith(f'{mark} web.example.com:443/tls [configured] — expires in {days} day(s)')


def test_expired(fake_dns, endpoints):
    records, status, _, suggestions = one_target(fake_dns, endpoints, der(-5))
    assert status == 'missing'
    assert 'EXPIRED 5 day(s) ago' in records[0]
    assert 'reloaded' in suggestions[0]


def test_custom_thresholds(fake_dns, endpoints):
    _, status, _, _ = one_target(fake_dns, endpoints, der(25), warn_days=30, critical_days=7)
    assert status == 'warn'
    _, status, _, _ = one_target(fake_dns, endpoints, der(25), warn_days=14, critical_days=7)
    assert status == 'ok'


def test_unreachable_is_unverified_not_failure(fake_dns, endpoints):
    records, status, summary, suggestions = one_target(fake_dns, endpoints, 'unreachable')
    assert status == 'unknown'
    assert records[0].startswith('? web.example.com:443/tls [configured] — not reachable')
    assert 'does not count as a change of status' in summary
    assert suggestions == []


def test_server_answered_without_tls_is_a_warning(fake_dns, endpoints):
    records, status, _, suggestions = one_target(fake_dns, endpoints, 'error')
    assert status == 'warn'
    assert '/smtp' in suggestions[0] and '/tls' in suggestions[0]


def test_host_without_address_is_a_warning(endpoints):
    calls = endpoints({})
    records, status, _, _ = check_dns.check_cert_expiry(
        'example.com', extra_targets=[('gone.example.com', 443, 'tls')], discover=False)
    assert status == 'warn'
    assert 'no A or AAAA record' in records[0]
    assert calls == []                                   # no connection attempted


def test_worst_status_wins_and_unreachable_is_mentioned(fake_dns, endpoints):
    # Port 25 blocked (common on cloud hosts) must not hide an expiring policy host.
    fake_dns(DOMAIN_DNS)
    endpoints({('mta-sts.example.com', 443): der(15)})   # MX hosts unreachable
    records, status, summary, _ = check_dns.check_cert_expiry('example.com')
    assert status == 'warn'
    assert summary.endswith('2 endpoint(s) could not be checked from this host.')


def test_ok_plus_unreachable_is_unverified(fake_dns, endpoints):
    fake_dns(DOMAIN_DNS)
    endpoints({('mta-sts.example.com', 443): der(60)})
    _, status, _, _ = check_dns.check_cert_expiry('example.com')
    assert status == 'unknown'


# ---------------------------------------------------------------------------
# SMTP certificate cache (shared with the DANE check)
# ---------------------------------------------------------------------------

def test_smtp_fetch_is_cached_per_run(monkeypatch):
    calls = []
    monkeypatch.setattr(check_dns, '_fetch_smtp_certificate_uncached',
                        lambda h, p, t: calls.append((h, p)) or (b'x', [], None, None))
    check_dns._fetch_smtp_certificate('MX1.example.com', 25)
    check_dns._fetch_smtp_certificate('mx1.example.com', 25)
    check_dns._fetch_smtp_certificate('mx1.example.com', 587)
    assert calls == [('MX1.example.com', 25), ('mx1.example.com', 587)]


# ---------------------------------------------------------------------------
# Implicit-TLS fetcher against a real local server
# ---------------------------------------------------------------------------

@pytest.fixture
def tls_server(tmp_path):
    der_bytes, key, cert = make_cert(42, cn='localhost')
    (tmp_path / 'c.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / 'k.pem').write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / 'c.pem', tmp_path / 'k.pem')

    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen(1)

    def serve():
        try:
            conn, _ = listener.accept()
            with ctx.wrap_socket(conn, server_side=True):
                pass
        except OSError:
            pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield listener.getsockname()[1], der_bytes
    listener.close()
    thread.join(timeout=5)


def test_fetch_tls_certificate_reads_served_cert(tls_server):
    port, expected = tls_server
    cert, err = check_dns._fetch_tls_certificate('127.0.0.1', port, timeout=5)
    assert err is None and cert == expected
    assert check_dns._certificate_expiry(cert)[0] == 42


def test_fetch_tls_certificate_connection_refused_is_unreachable():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()                                            # nothing listening now
    cert, err = check_dns._fetch_tls_certificate('127.0.0.1', port, timeout=5)
    assert cert is None
    assert isinstance(err, check_dns._Unreachable)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def run_main(monkeypatch, tmp_path, *args):
    monkeypatch.setattr(sys, 'argv', ['check_dns.py', 'example.com',
                                      '--state-file', str(tmp_path / 's.json'), *args])
    check_dns.main()


def test_cli_rejects_critical_not_below_warn(monkeypatch, tmp_path, capsys):
    with pytest.raises(SystemExit) as exc:
        run_main(monkeypatch, tmp_path, '--cert-warn-days', '10', '--cert-critical-days', '10')
    assert exc.value.code == 1
    assert '--cert-critical-days' in capsys.readouterr().err


def test_cli_rejects_bad_hosts_file(monkeypatch, tmp_path, capsys):
    f = tmp_path / 'hosts.txt'
    f.write_text('mail.example.com:nope\n')
    with pytest.raises(SystemExit) as exc:
        run_main(monkeypatch, tmp_path, '--cert-hosts-file', str(f))
    assert exc.value.code == 1
    assert 'line 1' in capsys.readouterr().err


def test_cli_rejects_bad_cert_host(monkeypatch, tmp_path, capsys):
    with pytest.raises(SystemExit) as exc:
        run_main(monkeypatch, tmp_path, '--cert-host', 'mail.example.com:25/imap')
    assert exc.value.code == 2                           # argparse usage error
    assert "unknown protocol 'imap'" in capsys.readouterr().err


def test_cert_expiry_is_alert_tracked():
    assert 'cert_expiry' in check_dns.DELIVERY_CRITICAL_KEYS


def test_warning_advice_matches_days_left(fake_dns, endpoints):
    # Below 30 days a renewal should already have happened; above it, it may not have yet.
    _, _, _, soon = one_target(fake_dns, endpoints, der(15))
    assert 'probably already failed' in soon[0]
    _, status, _, later = one_target(fake_dns, endpoints, der(40), warn_days=45, critical_days=10)
    assert status == 'warn'
    assert 'probably already failed' not in later[0]
    assert 'within the warning threshold of 45 days' in later[0]
