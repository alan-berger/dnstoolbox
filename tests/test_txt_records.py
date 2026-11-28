"""
Tests for record value extraction in get_dns_records() (issue #9).

TXT records split across several character-strings must be joined with no
separator (RFC 7208 §3.3, RFC 6376 §3.6.2.2); other record types must keep
their presentation format, including CAA's quoted value.

The fake resolver builds real dnspython rdata, and a TXT value written as
'part1" "part2' is a genuine two-string record.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import check_dns  # noqa: E402
from test_dns_errors import fake_dns  # noqa: E402,F401  (fixture)


# ---------------------------------------------------------------------------
# get_dns_records
# ---------------------------------------------------------------------------

def test_multi_string_txt_is_joined_without_separator(fake_dns):
    fake_dns({('example.com', 'TXT'): ['v=spf1 ip4:192.0.2.1 " "include:_spf.example.net -all']})
    assert check_dns.get_dns_records('example.com', 'TXT') == [
        'v=spf1 ip4:192.0.2.1 include:_spf.example.net -all']


def test_split_mid_token_is_joined_exactly(fake_dns):
    # Splits can fall anywhere, including inside a token: no space is added.
    fake_dns({('example.com', 'TXT'): ['v=DKIM1; p=MIIBIjAN" "BgkqhkiG9w0']})
    assert check_dns.get_dns_records('example.com', 'TXT') == [
        'v=DKIM1; p=MIIBIjANBgkqhkiG9w0']


def test_txt_escaped_quote_is_unescaped(fake_dns):
    fake_dns({('example.com', 'TXT'): ['say \\"hi\\"']})
    assert check_dns.get_dns_records('example.com', 'TXT') == ['say "hi"']


def test_txt_invalid_utf8_does_not_crash(fake_dns):
    fake_dns({('example.com', 'TXT'): ['abc\\255def']})
    [value] = check_dns.get_dns_records('example.com', 'TXT')
    assert value.startswith('abc') and value.endswith('def')


def test_caa_keeps_both_quotes(fake_dns):
    fake_dns({('example.com', 'CAA'): ['0 issue "letsencrypt.org"']})
    assert check_dns.get_dns_records('example.com', 'CAA') == [
        '0 issue "letsencrypt.org"']


def test_mx_unchanged(fake_dns):
    fake_dns({('example.com', 'MX'): ['10 mx1.example.com.', '0 .']})
    assert check_dns.get_dns_records('example.com', 'MX') == [
        '10 mx1.example.com.', '0 .']


# ---------------------------------------------------------------------------
# Effect on the checks
# ---------------------------------------------------------------------------

def _spf_lookups(records):
    return next(r for r in records if r.startswith('DNS Lookups:'))


def test_split_spf_counts_same_lookups_as_unsplit(fake_dns):
    """The reported bug: a split before an include: hid that include."""
    includes = {
        ('_spf.a.example', 'TXT'): ['v=spf1 -all'],
        ('_spf.b.example', 'TXT'): ['v=spf1 -all'],
    }
    fake_dns({('example.com', 'TXT'):
              ['v=spf1 include:_spf.a.example include:_spf.b.example -all'], **includes})
    unsplit = check_dns.check_spf('example.com')

    fake_dns({('example.com', 'TXT'):
              ['v=spf1 include:_spf.a.example " "include:_spf.b.example -all'], **includes})
    split = check_dns.check_spf('example.com')

    assert _spf_lookups(unsplit[0]) == _spf_lookups(split[0]) == 'DNS Lookups: 2/10'
    assert unsplit[1] == split[1]


def test_split_dkim_key_displayed_without_boundary(fake_dns):
    fake_dns({('s1._domainkey.example.com', 'TXT'):
              ['v=DKIM1; k=rsa; p=MIIBIjANBgkq" "hkiG9w0BAQEFAAOC']})
    records, status, _, _ = check_dns.check_dkim('example.com', selectors=['s1'])
    assert status == 'ok'
    assert records == ['s1: v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOC']


def test_split_dmarc_displayed_without_boundary(fake_dns):
    fake_dns({('_dmarc.example.com', 'TXT'):
              ['v=DMARC1;p=reject;adkim=s;aspf=s;ruf=mailto:a@example.com,mailto:" "b@example.com']})
    records, status, _, _ = check_dns.check_dmarc('example.com')
    assert status == 'ok'
    assert records[0].endswith('ruf=mailto:a@example.com,mailto:b@example.com')
    assert '" "' not in records[0]


def test_caa_check_still_parses_authorised_ca(fake_dns):
    fake_dns({('example.com', 'CAA'): [
        '0 issue "letsencrypt.org"',
        '0 iodef "mailto:security@example.com"',
    ]})
    records, status, _, _ = check_dns.check_caa('example.com')
    assert '0 issue "letsencrypt.org"' in records
    assert any(r.endswith('Authorised CA(s) found: letsencrypt.org') for r in records)
    assert status in ('ok', 'warn')
