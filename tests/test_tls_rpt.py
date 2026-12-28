"""
Tests for the TLS-RPT check (RFC 8460).

All DNS traffic is replaced by a fake resolver; no network access is needed.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import check_dns  # noqa: E402
from test_dns_errors import _servfail, fake_dns  # noqa: E402,F401  (fixture)

NAME = ('_smtp._tls.example.com', 'TXT')
MX   = {('example.com', 'MX'): ['10 mail.example.com.']}


def run(fake_dns, *records, **_):
    fake_dns({NAME: list(records), **MX})
    return check_dns.check_tls_rpt('example.com')


@pytest.mark.parametrize('record', [
    'v=TLSRPTv1;rua=mailto:reports@example.com',
    'v=TLSRPTv1; rua=https://reporting.example.com/v1/tlsrpt',
    'v=TLSRPTv1 ; rua=mailto:a@example.com , https://r.example.com/x;',
    'v=TLSRPTv1; future=x; rua=mailto:a@example.com',      # unknown fields ignored
    'v=TLSRPTv1; rua=mailto:x@other.test',                 # needs no authorisation
])
def test_valid_records_pass(fake_dns, record):
    assert run(fake_dns, record)[1] == 'ok'


@pytest.mark.parametrize('records', [
    ['v=TLSRPTv1; rua=mailto:a@example.com', 'v=TLSRPTv1; rua=mailto:b@example.com'],
    ['v=tlsrptv1; rua=mailto:a@example.com'],              # version is case-sensitive
    ['v=TLSRPTv10; rua=mailto:a@example.com'],
    ['rua=mailto:a@example.com; v=TLSRPTv1'],
    ['v=TLSRPTv1;'],
    ['v=TLSRPTv1; rua='],
    ['v=TLSRPTv1; rua=reports@example.com'],
    ['v=TLSRPTv1; rua=http://example.com/'],
])
def test_unusable_records_fail(fake_dns, records):
    assert run(fake_dns, *records)[1] == 'missing'


def test_unrelated_txt_is_discarded(fake_dns):
    assert run(fake_dns, 'other', 'v=TLSRPTv1; rua=mailto:a@example.com')[1] == 'ok'


def test_one_bad_destination_warns(fake_dns):
    records, status, _, _ = run(fake_dns, 'v=TLSRPTv1; rua=mailto:a@example.com,ftp://x.test')
    assert status == 'warn'
    assert records[-1].startswith('rua: ftp://x.test')


@pytest.mark.parametrize('extra, text', [
    ({}, 'cannot tell you'),
    ({('_mta-sts.example.com', 'TXT'): ['v=STSv1; id=1']}, 'MTA-STS can make'),
    ({('_25._tcp.mail.example.com', 'TLSA'): ['3 1 1 ' + 'ab' * 32]}, 'DANE can make'),
    ({('_mta-sts.example.com', 'TXT'): _servfail()}, 'cannot tell you'),
])
def test_absent_record_warns(fake_dns, extra, text):
    fake_dns({**MX, **extra})
    _, status, summary, _ = check_dns.check_tls_rpt('example.com')
    assert status == 'warn'
    assert text in summary


def test_null_mx_needs_no_tls_rpt(fake_dns):
    fake_dns({('example.com', 'MX'): ['0 .']})
    assert check_dns.check_tls_rpt('example.com')[1] == 'ok'


def test_lookup_failure_is_unverified(fake_dns):
    fake_dns({NAME: _servfail(), **MX})
    with pytest.raises(check_dns.DnsVerificationError):
        check_dns.check_tls_rpt('example.com')
