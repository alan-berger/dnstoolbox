"""
Tests for the SMTP TLS version check (--tls-probe).

The probe is run against a small STARTTLS server on localhost. No other
network access is needed.
"""

import datetime
import socket
import ssl
import sys
import threading
import warnings
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import check_dns  # noqa: E402
from test_dns_errors import fake_dns  # noqa: E402,F401  (fixture)

V = ssl.TLSVersion
needs_legacy = pytest.mark.skipif(
    not check_dns._can_offer_legacy_tls(), reason='local OpenSSL has no TLS 1.0/1.1')


@pytest.fixture(scope='module')
def cert(tmp_path_factory):
    key  = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'mail.example.com')])
    now  = datetime.datetime.now(datetime.timezone.utc)
    signed = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
              .public_key(key.public_key()).serial_number(1)
              .not_valid_before(now - datetime.timedelta(days=1))
              .not_valid_after(now + datetime.timedelta(days=1))
              .sign(key, hashes.SHA256()))
    path = tmp_path_factory.mktemp('tls') / 'server.pem'
    path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption())
        + signed.public_bytes(serialization.Encoding.PEM))
    return path


@pytest.fixture
def smtp_server(cert, monkeypatch, fake_dns):
    """smtp_server(min, max) serves STARTTLS; returns check_smtp_tls's result."""
    listeners = []

    def serve(listener, context):
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            try:
                conn.settimeout(5)
                conn.sendall(b'220 mail.example.com ESMTP\r\n')
                conn.recv(1024)
                if context is None:
                    conn.sendall(b'250 mail.example.com\r\n')
                    conn.recv(1024)
                    continue
                conn.sendall(b'250-mail.example.com\r\n250 STARTTLS\r\n')
                conn.recv(1024)
                conn.sendall(b'220 go ahead\r\n')
                context.wrap_socket(conn, server_side=True).close()
            except OSError:
                pass
            finally:
                conn.close()

    def install(low=None, high=None):
        context = None
        if low:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert)
            with warnings.catch_warnings():
                warnings.simplefilter('ignore', DeprecationWarning)
                context.set_ciphers('ALL:@SECLEVEL=0')
                context.minimum_version, context.maximum_version = low, high
        listener = socket.create_server(('127.0.0.1', 0))
        listeners.append(listener)
        threading.Thread(target=serve, args=(listener, context), daemon=True).start()

        fake_dns({('example.com', 'MX'): ['10 mail.example.com.']})
        real, port = check_dns.smtplib.SMTP, listener.getsockname()[1]
        monkeypatch.setattr(check_dns.smtplib, 'SMTP',
                            lambda _host, _port, timeout: real('127.0.0.1', port, timeout=timeout))
        return check_dns.check_smtp_tls('example.com')

    yield install
    for listener in listeners:
        listener.close()


@needs_legacy
@pytest.mark.parametrize('low, high, expected, text', [
    (V.TLSv1_2, V.TLSv1_3, 'ok', 'negotiates TLSv1.3, refuses'),
    (V.TLSv1_2, V.TLSv1_2, 'ok', 'negotiates TLSv1.2, refuses'),
    (V.TLSv1_1, V.TLSv1_3, 'warn', 'also accepts TLSv1.1'),
    (V.TLSv1, V.TLSv1_2, 'warn', 'also accepts TLSv1'),
    (V.TLSv1, V.TLSv1, 'missing', 'nothing newer than TLSv1'),
])
def test_versions(smtp_server, low, high, expected, text):
    records, status, _, _ = smtp_server(low, high)
    assert status == expected
    assert text in records[0]


def test_no_starttls_fails(smtp_server):
    records, status, _, _ = smtp_server()
    assert status == 'missing'
    assert 'STARTTLS is not offered' in records[0]


def test_local_openssl_without_old_versions_is_unverified(smtp_server, monkeypatch):
    monkeypatch.setattr(check_dns, '_can_offer_legacy_tls', lambda: False)
    records, status, _, _ = smtp_server(V.TLSv1_2, V.TLSv1_3)
    assert status == 'unknown'
    assert 'could not be tested' in records[0]


def test_unreachable_host_is_unverified(fake_dns, monkeypatch):
    fake_dns({('example.com', 'MX'): ['10 mail.example.com.']})

    def refuse(*_a, **_kw):
        raise ConnectionRefusedError('refused')

    monkeypatch.setattr(check_dns.smtplib, 'SMTP', refuse)
    assert check_dns.check_smtp_tls('example.com')[1] == 'unknown'


def test_rejected_ehlo_is_unverified(fake_dns, monkeypatch):
    fake_dns({('example.com', 'MX'): ['10 mail.example.com.']})

    class Busy:
        def __init__(self, *_a, **_kw): pass
        def ehlo(self): return 421, b'try later'
        def close(self): pass

    monkeypatch.setattr(check_dns.smtplib, 'SMTP', Busy)
    records, status, _, _ = check_dns.check_smtp_tls('example.com')
    assert status == 'unknown'
    assert 'EHLO answered 421' in records[0]


def test_provider_mx_is_not_probed(fake_dns, monkeypatch):
    fake_dns({('example.com', 'MX'): ['10 mx.provider.test.']})
    monkeypatch.setattr(check_dns.smtplib, 'SMTP', None)       # would raise if used
    assert check_dns.check_smtp_tls('example.com')[1] == 'ok'


@pytest.mark.parametrize('flag, expected', [([], False), (['--tls-probe'], True)])
def test_probe_is_opt_in(fake_dns, monkeypatch, tmp_path, capsys, flag, expected):
    fake_dns({})
    monkeypatch.setattr(sys, 'argv', [
        'check_dns.py', 'example.com', '--state-file', str(tmp_path / 's.json'), *flag])
    check_dns.main()
    assert ('SMTP TLS Versions' in capsys.readouterr().out) is expected
