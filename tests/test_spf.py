"""
Tests for SPF policy grading: what happens to senders the record does not
list, duplicate records, and lookups counted across the whole include tree.

All DNS traffic is replaced by a fake resolver; no network access is needed.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import check_dns  # noqa: E402
from test_dns_errors import _servfail, fake_dns  # noqa: E402,F401  (fixture)


def run(fake_dns, *records, **others):
    """Check example.com; others maps e.g. a='v=spf1 ...' to a.test."""
    table = {('example.com', 'TXT'): list(records)}
    for name, value in others.items():
        table[(f'{name}.test', 'TXT')] = [value] if isinstance(value, str) else value
    fake_dns(table)
    return check_dns.check_spf('example.com')


def lookups(records):
    return next(r for r in records if r.startswith('DNS Lookups:'))


# ---------------------------------------------------------------------------
# Policy for unlisted senders
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('record, expected', [
    ('v=spf1 mx -all', 'ok'),
    ('v=spf1 mx ~all', 'ok'),
    ('V=SPF1 MX -ALL', 'ok'),
    ('v=spf1 -all +all', 'ok'),             # first 'all' wins
    ('v=spf1 +all', 'missing'),
    ('v=spf1 all', 'missing'),              # no qualifier means '+'
    ('v=spf1 mx +all -all', 'missing'),
    ('v=spf1 ?all', 'warn'),
    ('v=spf1 mx', 'warn'),                  # implicit ?all
    ('v=spf1', 'warn'),
    ('v=spf1 mx exp=all.example.com', 'warn'),
    ('v=spf1 a:all.example.com', 'warn'),   # 'all' inside a hostname
])
def test_all_qualifier(fake_dns, record, expected):
    assert run(fake_dns, record)[1] == expected


@pytest.mark.parametrize('target, expected', [
    ('v=spf1 ip4:192.0.2.1 -all', 'ok'),
    ('v=spf1 +all', 'missing'),
    ('v=spf1 ip4:192.0.2.1', 'warn'),
])
def test_redirect_supplies_the_policy(fake_dns, target, expected):
    records, status, _, _ = run(fake_dns, 'v=spf1 redirect=a.test', a=target)
    assert status == expected
    assert lookups(records) == 'DNS Lookups: 1/10'


def test_redirect_ignored_when_all_present(fake_dns):
    records, status, _, _ = run(fake_dns, 'v=spf1 redirect=a.test -all', a='v=spf1 +all')
    assert status == 'ok'
    assert lookups(records) == 'DNS Lookups: 0/10'


def test_include_that_passes_everyone_fails(fake_dns):
    _, status, summary, _ = run(
        fake_dns, 'v=spf1 include:a.test -all', a='v=spf1 include:b.test ~all',
        b='v=spf1 +all')
    assert status == 'missing'
    assert 'b.test' in summary


def test_include_that_passes_everyone_uses_its_own_qualifier(fake_dns):
    assert run(fake_dns, 'v=spf1 -include:a.test +all', a='v=spf1 +all')[1] == 'ok'


def test_include_policy_is_not_inherited(fake_dns):
    # An include's own -all only means "no match here".
    assert run(fake_dns, 'v=spf1 include:a.test', a='v=spf1 -all')[1] == 'warn'
    assert run(fake_dns, 'v=spf1 include:a.test -all', a='v=spf1 ?all')[1] == 'ok'


def test_all_beyond_display_cap_is_still_seen(fake_dns):
    ips = [f'ip4:192.0.2.{i % 256}' for i in range(200)]
    chunks = '" "'.join(f'{ip} ' for ip in ips)
    records, status, _, _ = run(fake_dns, f'v=spf1 {chunks}+all')
    assert status == 'missing'
    assert 'value truncated' in records[0]      # display is still capped


# ---------------------------------------------------------------------------
# Record selection (RFC 7208 §4.5)
# ---------------------------------------------------------------------------

def test_multiple_records_fail(fake_dns):
    _, status, summary, _ = run(fake_dns, 'v=spf1 a -all', 'v=spf1 mx -all')
    assert status == 'missing'
    assert summary.startswith('2 SPF records are published')


def test_other_txt_records_are_not_spf(fake_dns):
    records, status, _, _ = run(fake_dns, 'v=spf10 +all', 'verify=abc', 'v=spf1 -all')
    assert status == 'ok'
    assert records[0] == 'v=spf1 -all'


def test_no_record_unchanged(fake_dns):
    _, status, summary, _ = run(fake_dns, 'verify=abc')
    assert status == 'missing'
    assert summary.startswith('No SPF record found')


# ---------------------------------------------------------------------------
# Lookup counting across the tree (RFC 7208 §4.6.4)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('nested, count, expected', [
    (9, 10, 'ok'),
    (10, 11, 'warn'),
])
def test_nested_lookups_count_towards_limit(fake_dns, nested, count, expected):
    target = 'v=spf1 ' + ' '.join(f'a:h{i}.test' for i in range(nested)) + ' -all'
    records, status, _, _ = run(fake_dns, 'v=spf1 include:a.test -all', a=target)
    assert lookups(records) == f'DNS Lookups: {count}/10'
    assert status == expected


def test_same_target_counts_each_time(fake_dns):
    records, _, _, _ = run(
        fake_dns, 'v=spf1 include:a.test include:b.test -all',
        a='v=spf1 include:c.test -all', b='v=spf1 include:c.test -all', c='v=spf1 mx -all')
    assert lookups(records) == 'DNS Lookups: 6/10'


def test_fan_out_is_bounded(fake_dns):
    # 10 levels of 10 includes would be 10^10 terms without the cap.
    level = {f'l{i}': 'v=spf1 ' + f'include:l{i + 1}.test ' * 10 + '-all' for i in range(10)}
    records, status, _, _ = run(
        fake_dns, 'v=spf1 include:l0.test -all', l10='v=spf1 -all', **level)
    assert status == 'warn'
    assert lookups(records) == 'DNS Lookups: more than 50/10'


# ---------------------------------------------------------------------------
# Targets that cannot be evaluated
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('record, others, detail', [
    ('v=spf1 include:gone.test -all', {}, 'has no SPF record'),
    ('v=spf1 redirect=gone.test', {}, 'has no SPF record'),
    ('v=spf1 include:a.test -all', {'a': ['v=spf1 -all', 'v=spf1 mx -all']},
     'has 2 SPF records'),
    ('v=spf1 include:a.test -all', {'a': 'v=spf1 include:example.com -all'}, 'loops back'),
    ('v=spf1 include:example.com -all', {}, 'loops back'),
])
def test_permerror_targets_warn(fake_dns, record, others, detail):
    records, status, _, _ = run(fake_dns, record, **others)
    assert status == 'warn'
    assert any(r.startswith('PermError:') and detail in r for r in records)


@pytest.mark.parametrize('target', ['a..test', 'x' * 64 + '.test', ''])
def test_invalid_target_name_does_not_crash(monkeypatch, target):
    # Real name parsing, with the network call replaced.
    import dns.name

    def resolve(name, rdtype, **_kw):
        dns.name.from_text(name)
        if name != 'example.com':
            raise check_dns.dns.resolver.NXDOMAIN()
        return [check_dns.dns.rdata.from_text('IN', 'TXT', f'"v=spf1 include:{target} -all"')]

    monkeypatch.setattr(check_dns._resolver, 'resolve', resolve)
    assert check_dns.check_spf('example.com')[1] == 'warn'


def test_macro_include_is_noted_not_failed(fake_dns):
    records, status, _, _ = run(fake_dns, 'v=spf1 include:%{i}._spf.a.test -all')
    assert status == 'ok'
    assert any('uses macros' in r for r in records)


def test_macro_redirect_is_unverified(fake_dns):
    assert run(fake_dns, 'v=spf1 redirect=%{d}.a.test')[1] == 'unknown'


# ---------------------------------------------------------------------------
# DNS failures inside the tree
# ---------------------------------------------------------------------------

def test_nested_lookup_failure_is_unverified(fake_dns):
    fake_dns({('example.com', 'TXT'): ['v=spf1 include:a.test -all'],
              ('a.test', 'TXT'): _servfail()})
    with pytest.raises(check_dns.DnsVerificationError):
        check_dns.check_spf('example.com')


@pytest.mark.parametrize('tail, expected', [('+all', 'missing'), ('?all', 'warn')])
def test_nested_lookup_failure_does_not_hide_a_known_problem(fake_dns, tail, expected):
    fake_dns({('example.com', 'TXT'): [f'v=spf1 include:a.test {tail}'],
              ('a.test', 'TXT'): _servfail()})
    records, status, _, _ = check_dns.check_spf('example.com')
    assert status == expected
    assert any(r.startswith('Incomplete:') for r in records)
