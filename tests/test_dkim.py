"""
Tests for DKIM key-record classification (issue #5): an empty p= tag is a
revoked key (RFC 6376 §3.6.1) and must not be reported as a usable key.

All DNS traffic is replaced by a fake resolver; no network access is needed.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import check_dns  # noqa: E402
from test_dns_errors import _servfail, fake_dns  # noqa: E402,F401  (fixture)

LIVE_KEY = 'v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA'
REVOKED  = 'v=DKIM1; p='
NULL_MX  = ['0 .']
REAL_MX  = ['10 mail.example.com.']


def dkim(selector):
    return (f'{selector}._domainkey.example.com', 'TXT')


# ---------------------------------------------------------------------------
# _dkim_key_state
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('record, expected', [
    (LIVE_KEY, 'live'),
    ('p=ABC', 'live'),                                  # v= is optional
    ('v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=', 'live'),
    ('v=DKIM1; p= AB CD\tEF ', 'live'),                 # folded base64
    ('v=DKIM1; k=rsa; " "p=MIIBIjANBgkq', 'live'),      # multi-string TXT
    (REVOKED, 'revoked'),
    ('v=DKIM1; k=rsa; p=', 'revoked'),
    ('v=DKIM1; p=   ', 'revoked'),                      # whitespace only
    ('v=DKIM1; k=rsa; " "p=', 'revoked'),
    ('v=DKIM1; k=rsa', 'invalid'),                      # no p= tag
    ('v=spf1 include:_spf.example.net -all', 'invalid'),
    ('v=DKIM2; p=ABC', 'invalid'),
    ('v=DKIM1; n=see p=ABC in docs', 'invalid'),        # p= inside another tag
    ('google-site-verification=abc123', 'invalid'),
])
def test_key_state(record, expected):
    assert check_dns._dkim_key_state(record) == expected


# ---------------------------------------------------------------------------
# check_dkim grading
# ---------------------------------------------------------------------------

def test_only_revoked_with_null_mx_passes(fake_dns):
    """The example.com case: deliberate revocation on a no-mail domain."""
    fake_dns({
        ('example.com', 'MX'): NULL_MX,
        dkim('default'): [REVOKED],
        dkim('google'):  [REVOKED],
    })
    records, status, summary, _ = check_dns.check_dkim(
        'example.com', selectors=['default', 'google'])
    assert status == 'ok'
    assert summary.startswith('DKIM keys are deliberately revoked')
    assert 'can be cryptographically signed' not in summary
    assert all(r.endswith('[revoked: empty p=]') for r in records)


def test_only_revoked_on_mail_domain_fails(fake_dns):
    fake_dns({
        ('example.com', 'MX'): REAL_MX,
        dkim('default'): [REVOKED],
    })
    _, status, summary, suggestions = check_dns.check_dkim(
        'example.com', selectors=['default', 'google'])
    assert status == 'missing'
    assert summary.startswith('No usable DKIM key: the published key is revoked')
    assert suggestions


def test_live_and_revoked_passes_and_lists_revoked(fake_dns):
    fake_dns({
        dkim('default'): [REVOKED],
        dkim('google'):  [LIVE_KEY],
    })
    records, status, summary, _ = check_dns.check_dkim(
        'example.com', selectors=['default', 'google'])
    assert status == 'ok'
    assert summary.endswith('Revoked keys are also published for: default.')
    assert records[0].endswith('[revoked: empty p=]')
    assert records[1] == f'google: {LIVE_KEY}'


def test_all_live_unchanged(fake_dns):
    fake_dns({dkim('google'): [LIVE_KEY]})
    records, status, summary, _ = check_dns.check_dkim(
        'example.com', selectors=['default', 'google'])
    assert status == 'ok'
    assert records == [f'google: {LIVE_KEY}']
    assert 'Revoked' not in summary


def test_wildcard_non_dkim_txt_is_not_a_key(fake_dns):
    spf = 'v=spf1 -all'
    fake_dns({dkim('default'): [spf], dkim('google'): [spf]})
    records, status, summary, _ = check_dns.check_dkim(
        'example.com', selectors=['default', 'google'])
    assert status == 'missing'
    assert 'wildcard TXT record' in summary
    assert all(r.endswith('[not a DKIM key record: no valid p= tag]') for r in records)


def test_revoked_plus_failed_selector_is_unverified(fake_dns):
    # A live key could sit behind the selector that failed to resolve.
    fake_dns({
        ('example.com', 'MX'): REAL_MX,
        dkim('default'): [REVOKED],
        dkim('google'):  _servfail(),
    })
    with pytest.raises(check_dns.DnsVerificationError):
        check_dns.check_dkim('example.com', selectors=['default', 'google'])


def test_mx_lookup_failure_for_revoked_is_unverified(fake_dns):
    fake_dns({
        ('example.com', 'MX'): _servfail(),
        dkim('default'): [REVOKED],
    })
    with pytest.raises(check_dns.DnsVerificationError):
        check_dns.check_dkim('example.com', selectors=['default'])


def test_nothing_found_unchanged(fake_dns):
    fake_dns({})
    _, status, summary, _ = check_dns.check_dkim(
        'example.com', selectors=['default', 'google'])
    assert status == 'missing'
    assert summary.startswith('No DKIM record found')
