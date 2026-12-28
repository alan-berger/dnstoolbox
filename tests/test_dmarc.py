"""
Tests for DMARC record parsing (issue #7): tags must be read from a parsed
tag-list, not by substring, so 'sp=' is never mistaken for 'p='.

All DNS traffic is replaced by a fake resolver; no network access is needed.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import check_dns  # noqa: E402
from test_dns_errors import _servfail, fake_dns  # noqa: E402,F401  (fixture)

DMARC = ('_dmarc.example.com', 'TXT')


def run(fake_dns, *records):
    fake_dns({DMARC: list(records)})
    return check_dns.check_dmarc('example.com')


# ---------------------------------------------------------------------------
# The reported bug: tag order
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('record', [
    'v=DMARC1; p=reject; sp=none',
    'v=DMARC1; sp=none; p=reject',      # sp= before p= was read as p=none
    'v=DMARC1;sp=none;p=reject',
    'v=DMARC1; rua=mailto:d@example.com; sp=none; p=reject',
])
def test_policy_read_regardless_of_tag_order(fake_dns, record):
    records, status, summary, _ = run(fake_dns, record)
    assert records[-1] == 'Policy=REJECT, ASPF=R, ADKIM=R, SP=NONE'
    assert status == 'warn'                     # enforced, but sp=none
    assert 'p=reject' in summary


def test_sp_reject_does_not_mask_p_none(fake_dns):
    # The reverse failure: p=none must not inherit enforcement from sp=reject.
    records, status, summary, _ = run(fake_dns, 'v=DMARC1; sp=reject; p=none')
    assert records[-1].startswith('Policy=NONE')
    assert status == 'missing'
    assert "monitoring mode only" in summary


def test_strict_alignment_any_order(fake_dns):
    records, status, _, _ = run(
        fake_dns, 'v=DMARC1; adkim=s; aspf=s; p=quarantine')
    assert records[-1] == 'Policy=QUARANTINE, ASPF=S, ADKIM=S'
    assert status == 'ok'


def test_case_insensitive(fake_dns):
    records, status, _, _ = run(fake_dns, 'V=DMARC1; P=Reject; ASPF=S; ADKIM=S')
    assert records[-1] == 'Policy=REJECT, ASPF=S, ADKIM=S'
    assert status == 'ok'


def test_multi_string_txt_record(fake_dns):
    # Long records are split into several TXT strings.
    records, status, _, _ = run(
        fake_dns, 'v=DMARC1; p=reject; " "aspf=s; adkim=s; rua=mailto:d@example.com')
    assert records[-1] == 'Policy=REJECT, ASPF=S, ADKIM=S'
    assert status == 'ok'


def test_status_line_unchanged_without_sp(fake_dns):
    records, _, _, _ = run(fake_dns, 'v=DMARC1;p=reject;adkim=s;aspf=s')
    assert records[-1] == 'Policy=REJECT, ASPF=S, ADKIM=S'


# ---------------------------------------------------------------------------
# Policies that are published but not fully applied
# ---------------------------------------------------------------------------

STRICT = 'aspf=s; adkim=s'


@pytest.mark.parametrize('policy, tag, weaker', [
    ('reject', 't=y', 'p=quarantine'),
    ('reject', 'T=Y', 'p=quarantine'),
    ('quarantine', 't=y', 'p=none'),
    ('reject', 'pct=0', 'p=quarantine'),
    ('reject', 'pct=99', 'p=quarantine'),
])
def test_partly_applied_policy_warns(fake_dns, policy, tag, weaker):
    _, status, summary, _ = run(fake_dns, f'v=DMARC1; p={policy}; {tag}; {STRICT}')
    assert status == 'warn'
    assert weaker in summary
    assert 'Strong DMARC enforcement' not in summary


@pytest.mark.parametrize('tag', ['t=n', 'pct=100', 't=maybe', 'pct=abc', 'pct=', 'pct=-1'])
def test_default_or_invalid_values_do_not_warn(fake_dns, tag):
    assert run(fake_dns, f'v=DMARC1; p=reject; {tag}; {STRICT}')[1] == 'ok'


@pytest.mark.parametrize('extra, status', [
    ('sp=none', 'warn'), ('np=none', 'warn'), ('sp=reject; np=none', 'warn'),
    ('sp=quarantine', 'ok'), ('sp=reject; np=reject', 'ok'),
])
def test_unprotected_subdomains_warn(fake_dns, extra, status):
    assert run(fake_dns, f'v=DMARC1; p=reject; {extra}; {STRICT}')[1] == status


def test_testing_flag_does_not_soften_p_none(fake_dns):
    assert run(fake_dns, 'v=DMARC1; p=none; t=y')[1] == 'missing'


# ---------------------------------------------------------------------------
# Record validity (RFC 7489 §6.6.3)
# ---------------------------------------------------------------------------

def test_multiple_dmarc_records_fail(fake_dns):
    _, status, summary, _ = run(
        fake_dns, 'v=DMARC1; p=reject', 'v=DMARC1; p=none')
    assert status == 'missing'
    assert summary.startswith('2 DMARC records are published')


def test_non_dmarc_txt_alongside_one_valid_record_is_ignored(fake_dns):
    records, status, _, _ = run(
        fake_dns, 'some-verification=abc123', 'v=DMARC1; p=reject; aspf=s; adkim=s')
    assert status == 'ok'
    assert records[-1] == 'Policy=REJECT, ASPF=S, ADKIM=S'


@pytest.mark.parametrize('record', [
    'some-verification=abc123',
    'p=reject; v=DMARC1',               # v= must be the first tag
    'v=DMARC2; p=reject',
    'v=spf1 -all',
])
def test_txt_without_leading_v_dmarc1_is_not_dmarc(fake_dns, record):
    _, status, summary, _ = run(fake_dns, record)
    assert status == 'missing'
    assert 'none begins with v=DMARC1' in summary


def test_missing_p_tag_treated_as_none(fake_dns):
    records, status, _, _ = run(fake_dns, 'v=DMARC1; rua=mailto:d@example.com')
    assert records[-1].startswith('Policy=MISSING')
    assert status == 'missing'


def test_unrecognised_policy_still_warns(fake_dns):
    _, status, summary, _ = run(fake_dns, 'v=DMARC1; p=rejcet')
    assert status == 'warn'
    assert "'rejcet' is not recognised" in summary


def test_no_record_unchanged(fake_dns):
    fake_dns({})
    _, status, summary, _ = check_dns.check_dmarc('example.com')
    assert status == 'missing'
    assert summary.startswith('No DMARC record found. Without DMARC')


def test_lookup_failure_still_unverified(fake_dns):
    fake_dns({DMARC: _servfail()})
    with pytest.raises(check_dns.DnsVerificationError):
        check_dns.check_dmarc('example.com')


# ---------------------------------------------------------------------------
# Shared parser
# ---------------------------------------------------------------------------

def test_parse_tag_list_first_occurrence_wins_and_keeps_order():
    tags = check_dns._parse_tag_list('v=DMARC1; p=reject; p=none; sp=none')
    assert tags == {'v': 'DMARC1', 'p': 'reject', 'sp': 'none'}
    assert list(tags) == ['v', 'p', 'sp']


def test_parse_tag_list_ignores_malformed_parts():
    assert check_dns._parse_tag_list('v=DMARC1;; junk ; =x; p=none') == {
        'v': 'DMARC1', 'p': 'none'}
