"""
Tests for DMARC report destinations: reports to another organisation need a
<domain>._report._dmarc.<host> record (RFC 9990 §4).

All DNS traffic is replaced by a fake resolver; no network access is needed.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import check_dns  # noqa: E402
from test_dns_errors import _servfail, fake_dns  # noqa: E402,F401  (fixture)

STRICT = 'v=DMARC1; p=reject; aspf=s; adkim=s; '


def run(fake_dns, tags, others=None, domain='example.com', policy=STRICT):
    table = {(f'_dmarc.{domain}', 'TXT'): [policy + tags]}
    for name, value in (others or {}).items():
        table[(name, 'TXT')] = [value] if isinstance(value, str) else value
    fake_dns(table)
    return check_dns.check_dmarc(domain)


GRANT = 'example.com._report._dmarc.reports.test'


@pytest.mark.parametrize('tag', ['rua', 'ruf'])
def test_authorised_external_destination_passes(fake_dns, tag):
    records, status, _, _ = run(
        fake_dns, f'{tag}=mailto:x@reports.test', {GRANT: 'v=DMARC1;'})
    assert status == 'ok'
    assert records[-1] == f'{tag}: reports.test has authorised reports for this domain'


@pytest.mark.parametrize('grant', [None, 'v=spf1 -all', 'p=none; v=DMARC1'])
def test_unauthorised_external_destination_warns(fake_dns, grant):
    records, status, summary, _ = run(
        fake_dns, 'rua=mailto:x@reports.test', {GRANT: grant} if grant else None)
    assert status == 'warn'
    assert GRANT in records[-1]
    assert '1 report destination(s)' in summary


@pytest.mark.parametrize('uri', [
    'mailto:x@example.com', 'mailto:X@Example.COM', 'mailto:x@mail.example.com',
    'mailto:x%2Btag@example.com', 'mailto:x@example.com!10m',
    'mailto:x@example.com?subject=a@other.test',
])
def test_own_domain_needs_no_authorisation(fake_dns, uri):
    records, status, _, _ = run(fake_dns, f'rua={uri}')
    assert status == 'ok'
    assert not any(r.startswith('rua:') for r in records)


def test_only_the_unauthorised_destination_is_reported(fake_dns):
    records, status, _, _ = run(
        fake_dns, 'rua=mailto:a@example.com, mailto:b@reports.test,mailto:c@gone.test',
        {GRANT: 'v=DMARC1'})
    assert status == 'warn'
    assert sum('has not authorised' in r for r in records) == 1
    assert 'gone.test' in records[-1]


@pytest.mark.parametrize('uri', ['https://reports.test/x', 'x@example.com', 'mailto:nobody',
                                 'mailto:@example.com', 'mailto:x@bad_host!', 'http://[bad'])
def test_unusable_uri_warns(fake_dns, uri):
    assert run(fake_dns, f'rua={uri}')[1] == 'warn'


@pytest.mark.parametrize('rua, status', [
    ('mailto:other@reports.test', 'ok'), ('mailto:x@elsewhere.test', 'warn')])
def test_override_must_stay_on_the_same_host(fake_dns, rua, status):
    assert run(fake_dns, 'rua=mailto:x@reports.test',
               {GRANT: f'v=DMARC1; rua={rua}'})[1] == status


def test_reporting_problem_does_not_soften_a_failed_policy(fake_dns):
    _, status, summary, suggestions = run(
        fake_dns, 'p=none; rua=mailto:x@reports.test', policy='v=DMARC1; ')
    assert status == 'missing'
    assert 'monitoring mode' in summary and 'report destination' in summary


# ---------------------------------------------------------------------------
# Organizational Domain (RFC 9989 §4.10)
# ---------------------------------------------------------------------------

def test_sibling_names_in_one_organisation_need_no_authorisation(fake_dns):
    assert run(fake_dns, 'rua=mailto:x@reports.example.com',
               {'_dmarc.example.com': 'v=DMARC1; p=reject'}, domain='mail.example.com')[1] == 'ok'


def test_names_sharing_only_a_public_suffix_are_separate(fake_dns):
    others = {'_dmarc.co.test': 'v=DMARC1; p=none; psd=y',
              '_dmarc.b.co.test': 'v=DMARC1; p=none'}
    assert run(fake_dns, 'rua=mailto:x@b.co.test', others, domain='a.co.test')[1] == 'warn'


@pytest.mark.parametrize('records, name, expected', [
    ({}, 'a.b.test', 'a.b.test'),
    ({'b.test': ''}, 'a.b.test', 'b.test'),
    ({'a.b.test': '', 'b.test': ''}, 'a.b.test', 'b.test'),
    ({'a.b.test': 'psd=n', 'b.test': ''}, 'a.b.test', 'a.b.test'),
    ({'co.test': 'psd=y'}, 'x.b.co.test', 'b.co.test'),
    ({'co.test': 'psd=y'}, 'co.test', 'co.test'),
    ({'7.8.9.test': ''}, '1.2.3.4.5.6.7.8.9.test', '7.8.9.test'),
])
def test_organizational_domain(fake_dns, records, name, expected):
    fake_dns({(f'_dmarc.{n}', 'TXT'): [f'v=DMARC1; p=none; {t}'] for n, t in records.items()})
    assert check_dns._organizational_domain(name) == expected


def test_tree_walk_makes_at_most_eight_queries(monkeypatch):
    asked = []
    monkeypatch.setattr(check_dns, 'get_dns_records', lambda n, t: asked.append(n) or [])
    check_dns._organizational_domain('.'.join('abcdefghijkl') + '.test')
    assert len(asked) == 8


# ---------------------------------------------------------------------------
# DNS failures
# ---------------------------------------------------------------------------

def test_lookup_failure_is_unverified_only_when_the_policy_passes(fake_dns):
    fake_dns({('_dmarc.example.com', 'TXT'): [STRICT + 'rua=mailto:x@reports.test'],
              (GRANT, 'TXT'): _servfail()})
    with pytest.raises(check_dns.DnsVerificationError):
        check_dns.check_dmarc('example.com')

    fake_dns({('_dmarc.example.com', 'TXT'): ['v=DMARC1; p=none; rua=mailto:x@reports.test'],
              (GRANT, 'TXT'): _servfail()})
    records, status, _, _ = check_dns.check_dmarc('example.com')
    assert status == 'missing'
    assert 'could not be verified' in records[-1]
