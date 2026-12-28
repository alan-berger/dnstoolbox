"""
Tests for the DNSSEC check: a signed zone passes only if the parent's DS
record matches one of its keys.

All DNS traffic is replaced by a fake resolver; no network access is needed.
"""

import sys
from pathlib import Path

import pytest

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
    table = {}
    if keys:
        table[(RFC_NAME, 'DNSKEY')] = keys
    if ds:
        table[(RFC_NAME, 'DS')] = ds
    fake_dns(table)
    return check_dns.check_dnssec(RFC_NAME)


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
