"""
Tests for domains that publish a null MX (RFC 7505): the MX check must say
what it means, and SPF and DMARC are held to a parked domain's settings.

All DNS traffic is replaced by a fake resolver; no network access is needed.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import check_dns  # noqa: E402
from test_dns_errors import _servfail, fake_dns  # noqa: E402,F401  (fixture)

NULL_MX = ['0 .']
REAL_MX = ['10 mail.example.com.']


def install(fake_dns, mx, spf=None, dmarc=None):
    table = {('example.com', 'MX'): mx}
    if spf:
        table[('example.com', 'TXT')] = [spf]
    if dmarc:
        table[('_dmarc.example.com', 'TXT')] = [f'v=DMARC1; {dmarc}']
    fake_dns(table)


# ---------------------------------------------------------------------------
# MX
# ---------------------------------------------------------------------------

def test_null_mx_is_not_described_as_receiving_mail(fake_dns):
    install(fake_dns, NULL_MX)
    _, status, summary, _ = check_dns.check_mx('example.com')
    assert status == 'ok'
    assert 'accepts no email' in summary


def test_real_mx_unchanged(fake_dns):
    install(fake_dns, REAL_MX)
    _, status, summary, _ = check_dns.check_mx('example.com')
    assert status == 'ok'
    assert 'can receive email' in summary


def test_null_mx_alongside_real_mx_warns(fake_dns):
    install(fake_dns, NULL_MX + REAL_MX)
    assert check_dns.check_mx('example.com')[1] == 'warn'


# ---------------------------------------------------------------------------
# SPF
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('spf, null_status, real_status', [
    ('v=spf1 -all', 'ok', 'ok'),
    ('v=spf1 ~all', 'warn', 'ok'),
    ('v=spf1 ?all', 'warn', 'warn'),
    ('v=spf1 +all', 'missing', 'missing'),
    (None, 'missing', 'missing'),
])
def test_spf(fake_dns, spf, null_status, real_status):
    install(fake_dns, NULL_MX, spf=spf)
    assert check_dns.check_spf('example.com')[1] == null_status
    install(fake_dns, REAL_MX, spf=spf)
    assert check_dns.check_spf('example.com')[1] == real_status


def test_missing_spf_advice_fits_a_parked_domain(fake_dns):
    install(fake_dns, NULL_MX)
    assert 'v=spf1 -all' in check_dns.check_spf('example.com')[3][0]


# ---------------------------------------------------------------------------
# DMARC
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('dmarc, null_status, real_status', [
    ('p=reject;', 'ok', 'warn'),                        # relaxed alignment
    ('p=reject; sp=reject; np=reject', 'ok', 'warn'),
    ('p=reject; sp=none', 'warn', 'warn'),              # subdomains spoofable
    ('p=reject; np=none', 'warn', 'warn'),
    ('p=reject; t=y', 'warn', 'warn'),
    ('p=quarantine; aspf=s; adkim=s', 'warn', 'ok'),
    ('p=none', 'missing', 'missing'),
    (None, 'missing', 'missing'),
])
def test_dmarc(fake_dns, dmarc, null_status, real_status):
    install(fake_dns, NULL_MX, dmarc=dmarc)
    assert check_dns.check_dmarc('example.com')[1] == null_status
    install(fake_dns, REAL_MX, dmarc=dmarc)
    assert check_dns.check_dmarc('example.com')[1] == real_status


@pytest.mark.parametrize('dmarc', [None, 'p=none'])
def test_dmarc_advice_skips_monitoring_for_a_parked_domain(fake_dns, dmarc):
    install(fake_dns, NULL_MX, dmarc=dmarc)
    assert 'p=reject' in check_dns.check_dmarc('example.com')[3][0]


# ---------------------------------------------------------------------------
# MX lookup failures
# ---------------------------------------------------------------------------

def test_mx_failure_is_unverified_when_the_grade_depends_on_it(fake_dns):
    install(fake_dns, _servfail(), spf='v=spf1 ~all', dmarc='p=reject')
    with pytest.raises(check_dns.DnsVerificationError):
        check_dns.check_spf('example.com')
    with pytest.raises(check_dns.DnsVerificationError):
        check_dns.check_dmarc('example.com')


def test_mx_failure_does_not_affect_strict_reject(fake_dns):
    install(fake_dns, _servfail(), dmarc='p=reject; aspf=s; adkim=s')
    assert check_dns.check_dmarc('example.com')[1] == 'ok'


def test_mx_failure_does_not_hide_a_known_failure(fake_dns):
    install(fake_dns, _servfail())
    assert check_dns.check_spf('example.com')[1] == 'missing'
    assert check_dns.check_dmarc('example.com')[1] == 'missing'
