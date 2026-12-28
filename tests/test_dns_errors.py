"""
Tests for DNS lookup-failure handling: SERVFAIL / REFUSED (NoNameservers) and
timeouts must be reported as 'unknown', never as an absent record, and must
never abort the run.

All DNS traffic is replaced by a fake resolver; no network access is needed.
"""

import json
import sys
from pathlib import Path

import dns.exception
import dns.rdata
import dns.rdataclass
import dns.resolver
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import check_dns  # noqa: E402


# ---------------------------------------------------------------------------
# Fake resolver
# ---------------------------------------------------------------------------

def _rdata(rdtype, text):
    """
    Build a real dnspython rdata from presentation-format text.

    TXT values are given as the record's text with each string boundary
    written as '" "' (how dig shows a split record), so 'abc" "def' is a
    two-string TXT record. Using real rdata, not a stub, means tests exercise
    the same rdata.strings / to_text() code paths as live lookups.
    """
    if rdtype == 'TXT':
        text = f'"{text}"'
    return dns.rdata.from_text(dns.rdataclass.IN, rdtype, text)


def _servfail():
    return dns.resolver.NoNameservers()


def _no_answer(*_args, **_kw):
    raise dns.exception.Timeout()


def make_resolver(table):
    """
    table maps (name, rdtype) -> list of record strings, or an exception
    instance to raise. Anything not in the table is NXDOMAIN.
    """
    def resolve(name, rdtype, raise_on_no_answer=True, **_kw):
        result = table.get((str(name).rstrip('.'), rdtype))
        if isinstance(result, BaseException):
            raise result
        if result is None:
            raise dns.resolver.NXDOMAIN()
        return [_rdata(rdtype, r) for r in result]
    return resolve


@pytest.fixture
def fake_dns(monkeypatch):
    def install(table):
        monkeypatch.setattr(check_dns._resolver, 'resolve', make_resolver(table))
        # Nothing answers by default, so DNSSEC tests never reach the network.
        monkeypatch.setattr(check_dns._cd_resolver, 'resolve', _no_answer)
        monkeypatch.setattr(check_dns, '_query_signatures', _no_answer)
    return install


# ---------------------------------------------------------------------------
# get_dns_records
# ---------------------------------------------------------------------------

def test_servfail_raises_verification_error(fake_dns):
    fake_dns({('example.com', 'TXT'): _servfail()})
    with pytest.raises(check_dns.DnsVerificationError) as info:
        check_dns.get_dns_records('example.com', 'TXT')
    assert 'SERVFAIL' in info.value.reason
    assert info.value.name == 'example.com'
    assert info.value.record_type == 'TXT'


def test_timeout_raises_verification_error(fake_dns):
    fake_dns({('example.com', 'TXT'): dns.exception.Timeout()})
    with pytest.raises(check_dns.DnsVerificationError) as info:
        check_dns.get_dns_records('example.com', 'TXT')
    assert 'timed out' in info.value.reason


@pytest.mark.parametrize('exc', [dns.resolver.NXDOMAIN(), dns.resolver.NoAnswer()])
def test_authoritative_absence_still_returns_empty(fake_dns, exc):
    fake_dns({('example.com', 'TXT'): exc})
    assert check_dns.get_dns_records('example.com', 'TXT') == []


# ---------------------------------------------------------------------------
# Individual checks
# ---------------------------------------------------------------------------

def test_dnssec_servfail_is_not_graded_missing(fake_dns):
    # check_dnssec has a broad 'except Exception' that would otherwise call
    # this red.
    fake_dns({('example.com', 'DNSKEY'): _servfail()})
    with pytest.raises(check_dns.DnsVerificationError):
        check_dns.check_dnssec('example.com')


def test_dkim_failed_selector_does_not_void_found_key(fake_dns):
    fake_dns({
        ('default._domainkey.example.com', 'TXT'): _servfail(),
        ('google._domainkey.example.com', 'TXT'): ['v=DKIM1; k=rsa; p=ABC'],
    })
    records, status, _, _ = check_dns.check_dkim(
        'example.com', selectors=['default', 'google'])
    assert status == 'ok'
    assert any('could not be verified' in r for r in records)


def test_dkim_nothing_found_with_failed_selector_is_unverified(fake_dns):
    fake_dns({('default._domainkey.example.com', 'TXT'): _servfail()})
    with pytest.raises(check_dns.DnsVerificationError):
        check_dns.check_dkim('example.com', selectors=['default', 'google'])


# ---------------------------------------------------------------------------
# DANE: per-host handling
# ---------------------------------------------------------------------------

def test_dane_one_host_servfail_keeps_other_host(fake_dns):
    fake_dns({
        ('example.com', 'MX'): ['10 mx1.example.com.', '20 mx2.example.com.'],
        ('_25._tcp.mx1.example.com', 'TLSA'): _servfail(),
        # mx2: TLSA NXDOMAIN (authoritatively absent)
    })
    records, status, summary, suggestions = check_dns.check_dane('example.com')

    # One header line per host, in MX preference order
    headers = [r for r in records if r.startswith('MX ')]
    assert len(headers) == 2
    assert headers[0].startswith('MX 1/2: mx1.example.com — UNVERIFIED: ')
    assert headers[1].startswith('MX 2/2: mx2.example.com — ')
    assert 'UNVERIFIED' not in headers[1]
    # mx2's confirmed finding outranks mx1's unverified lookup
    assert status in ('warn', 'missing')
    assert '1 of 2 MX hosts could not be verified' in summary
    # The unverified host must not be counted as lacking a TLSA record
    assert not any('Publish a TLSA record for every MX host' in s for s in suggestions)


def test_dane_all_hosts_servfail_is_unknown(fake_dns):
    fake_dns({
        ('example.com', 'MX'): ['10 mx1.example.com.', '20 mx2.example.com.'],
        ('_25._tcp.mx1.example.com', 'TLSA'): _servfail(),
        ('_25._tcp.mx2.example.com', 'TLSA'): dns.exception.Timeout(),
    })
    _, status, summary, _ = check_dns.check_dane('example.com')
    assert status == 'unknown'
    assert 'not evidence' in summary


def test_dane_aggregate_ok_plus_unknown_is_unknown():
    def info(host, status, has_tlsa):
        return {
            'host': host, 'status': status, 'has_tlsa': has_tlsa,
            'reason': f'{status} reason', 'provider_name': None,
            'apex': 'example.com', 'apex_signed': True, 'scope_line': None,
            'notes': [], 'detail_lines': [], 'suggestions': [],
            'tlsa_line': 'tlsa at <host>', 'zone_line': 'zone',
        }
    _, status, summary, _ = check_dns._aggregate_dane(
        'example.com',
        [info('mx1.example.com', 'ok', True), info('mx2.example.com', 'unknown', None)],
        [],
    )
    # A pass cannot be claimed for a host that was not checked
    assert status == 'unknown'
    assert 'checked MX host' in summary
    assert summary.endswith(
        '1 of 2 MX hosts could not be verified because the TLSA lookup '
        'failed: mx2.example.com.')


# ---------------------------------------------------------------------------
# State tracking
# ---------------------------------------------------------------------------

def _run_state(state, status, monkeypatch, sent_log):
    monkeypatch.setattr(
        check_dns, 'send_ntfy',
        lambda url, title, body, status, token=None: sent_log.append(title) or True)
    results = {'dane': ('DANE Record', [], status, '', [])}
    return check_dns.process_state(
        'example.com', results, state, 'https://ntfy.invalid/t', 'now')


def test_unknown_runs_send_no_notifications(monkeypatch):
    state, sent = {'checks': {}}, []
    for status in ['ok', 'unknown', 'unknown', 'unknown', 'ok']:
        _run_state(state, status, monkeypatch, sent)
    assert sent == []
    assert state['checks']['dane']['status'] == 'ok'


def test_unknown_does_not_count_toward_degradation(monkeypatch):
    # ok -> warn -> unknown -> warn: the unknown run is transparent, so the
    # alert fires on the second *real* warn, exactly as without it.
    state, sent = {'checks': {}}, []
    _run_state(state, 'ok', monkeypatch, sent)
    _run_state(state, 'warn', monkeypatch, sent)
    _run_state(state, 'unknown', monkeypatch, sent)
    assert sent == []
    assert state['checks']['dane']['consecutive_non_green'] == 1
    _run_state(state, 'warn', monkeypatch, sent)
    assert len(sent) == 1 and '[ALERT]' in sent[0]


def test_unknown_first_run_records_no_baseline(monkeypatch):
    state, sent = {'checks': {}}, []
    _run_state(state, 'unknown', monkeypatch, sent)
    assert 'dane' not in state['checks']


# ---------------------------------------------------------------------------
# End to end
# ---------------------------------------------------------------------------

def test_main_completes_when_a_lookup_servfails(fake_dns, monkeypatch, tmp_path, capsys):
    """The original report: one SERVFAIL used to abort the whole run."""
    fake_dns({('_dmarc.example.com', 'TXT'): _servfail()})
    state_file = tmp_path / 'state.json'
    audit_log  = tmp_path / 'audit.jsonl'
    monkeypatch.setattr(sys, 'argv', [
        'check_dns.py', 'example.com', '--html',
        '--state-file', str(state_file), '--audit-log', str(audit_log),
    ])

    check_dns.main()

    html = capsys.readouterr().out
    assert 'badge-unknown' in html
    assert 'All checks passed' not in html
    # Everything after the check loop still ran
    assert json.loads(state_file.read_text())['last_run'] is not None
    entry = json.loads(audit_log.read_text().splitlines()[-1])
    assert entry['results']['dmarc'] == 'unknown'
    assert entry['results']['spf'] == 'missing'   # other checks still graded


def test_terminal_renderer_handles_unknown(capsys):
    check_dns.print_terminal_result('X', ['r'], 'unknown', 's', ['fix'])
    assert 'UNVERIFIED' in capsys.readouterr().out


def test_html_posture_never_claims_all_passed_with_unverified():
    html = check_dns.generate_html_report('example.com', [
        ('A', [], 'ok', 's', []),
        ('B', ['b'], 'unknown', 's', []),
    ])
    assert 'All checks passed' not in html
    assert 'posture-unknown' in html
    assert '1 unverified' in html


def test_dane_partial_summary_names_the_checked_host(fake_dns):
    fake_dns({
        ('example.com', 'MX'): ['10 mx1.example.com.', '20 mx2.example.com.'],
        ('_25._tcp.mx1.example.com', 'TLSA'): _servfail(),
    })
    _, _, summary, _ = check_dns.check_dane('example.com')
    assert summary.startswith('mx2.example.com: ')
