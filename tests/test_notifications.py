"""
Tests for notification delivery and reporting (issue #10).

- A recovery alert is sent only if a degradation alert was delivered for
  the episode.
- A failed degradation send is retried on the next run.
- send_ntfy() reports delivery only for an HTTP 2xx response.
- Each reported notification states whether it was sent, failed, or not
  sent because no ntfy URL is configured.
"""

import sys
from pathlib import Path

import pytest
import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import check_dns  # noqa: E402

URL = 'https://ntfy.invalid/topic'


class Ntfy:
    """Fake send_ntfy: records titles; returns the next scripted outcome."""

    def __init__(self, outcomes=None):
        self.titles   = []
        self.outcomes = list(outcomes or [])

    def __call__(self, url, title, body, status, token=None):
        self.titles.append(title)
        return self.outcomes.pop(0) if self.outcomes else True


@pytest.fixture
def run(monkeypatch):
    """run(statuses, url=URL, ntfy=None) -> (state, notes per run, fake)."""
    def _run(statuses, url=URL, ntfy=None, state=None):
        ntfy = ntfy or Ntfy()
        monkeypatch.setattr(check_dns, 'send_ntfy', ntfy)
        state, notes = state or {'checks': {}}, []
        for status in statuses:
            results = {'dane': ('DANE Record', [], status, '', [])}
            notes.append(check_dns.process_state('example.com', results, state, url, 'now'))
        return state, notes, ntfy
    return _run


# ---------------------------------------------------------------------------
# Recovery gating
# ---------------------------------------------------------------------------

def test_recovery_without_prior_alert_is_silent(run):
    """One red run then green: nothing was alerted, so nothing to recover."""
    state, notes, ntfy = run(['ok', 'missing', 'ok'])
    assert ntfy.titles == []
    assert notes == [[], [], []]
    assert state['checks']['dane']['status'] == 'ok'
    assert state['checks']['dane']['consecutive_non_green'] == 0


def test_alerted_episode_gets_recovery(run):
    state, notes, ntfy = run(['ok', 'warn', 'warn', 'ok'])
    assert [t.split(']')[0] + ']' for t in ntfy.titles] == ['[ALERT]', '[RECOVERED]']
    assert notes[2] == ['Degradation alert: DANE Record '
                        '(green → amber, 2 consecutive runs) — sent']
    assert notes[3] == ['Recovery: DANE Record (amber → green) — sent']
    assert state['checks']['dane']['notified_at_status'] is None   # reset for next episode


def test_new_episode_after_recovery_alerts_again(run):
    _, _, ntfy = run(['ok', 'warn', 'warn', 'ok', 'missing', 'missing'])
    assert [t.split(']')[0] for t in ntfy.titles] == ['[ALERT', '[RECOVERED', '[ALERT']


# ---------------------------------------------------------------------------
# Delivery failure and retry
# ---------------------------------------------------------------------------

def test_failed_degradation_send_is_retried(run):
    state, notes, ntfy = run(['ok', 'warn', 'warn', 'warn'], ntfy=Ntfy([False, True]))
    assert len(ntfy.titles) == 2                              # retried on run 4
    assert notes[2][0].endswith('— send FAILED (see warning above)')
    assert notes[3][0].endswith('— sent')
    assert state['checks']['dane']['notified_at_status'] == 'warn'


def test_failed_degradation_then_recovery_is_silent(run):
    # The alert never reached the user, so a recovery would be noise.
    _, notes, ntfy = run(['ok', 'warn', 'warn', 'ok'], ntfy=Ntfy([False]))
    assert len(ntfy.titles) == 1
    assert notes[3] == []


# ---------------------------------------------------------------------------
# No URL configured
# ---------------------------------------------------------------------------

def test_no_url_reports_not_sent_once_per_event(run):
    state, notes, ntfy = run(['ok', 'warn', 'warn', 'warn', 'ok'], url=None)
    assert ntfy.titles == []                                  # never called
    assert notes[2] == ['Degradation alert: DANE Record '
                        '(green → amber, 2 consecutive runs) — not sent (no --ntfy-url set)']
    assert notes[3] == []                                     # not repeated every run
    assert notes[4] == ['Recovery: DANE Record (amber → green) — not sent (no --ntfy-url set)']
    assert all('— sent' not in n for run_notes in notes for n in run_notes)


# ---------------------------------------------------------------------------
# send_ntfy delivery result
# ---------------------------------------------------------------------------

class _Resp:
    def __init__(self, status_code):
        self.status_code = status_code


@pytest.mark.parametrize('code, delivered', [
    (200, True), (204, True), (401, False), (403, False), (404, False), (500, False),
])
def test_send_ntfy_reports_http_status(monkeypatch, capsys, code, delivered):
    monkeypatch.setattr(check_dns.requests, 'post', lambda *a, **k: _Resp(code))
    assert check_dns.send_ntfy(URL, 't', 'b', 'warn') is delivered
    assert (f'HTTP {code}' in capsys.readouterr().err) is (not delivered)


def test_send_ntfy_network_error_is_failure(monkeypatch, capsys):
    def boom(*a, **k):
        raise requests.ConnectionError('refused')
    monkeypatch.setattr(check_dns.requests, 'post', boom)
    assert check_dns.send_ntfy(URL, 't', 'b', 'warn') is False
    assert 'ntfy notification failed' in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Escalation (amber -> red within one episode)
# ---------------------------------------------------------------------------

def kinds(ntfy):
    return [t.split(']')[0].lstrip('[') for t in ntfy.titles]


def test_certificate_lifecycle_escalates_then_recovers(run):
    """WARNING at 21 days, FAIL at 10, then renewed: three alerts in total."""
    state, notes, ntfy = run(['ok', 'warn', 'warn', 'warn', 'missing', 'missing', 'ok'])
    assert kinds(ntfy) == ['ALERT', 'ESCALATED', 'RECOVERED']
    assert notes[4] == ['Escalation alert: DANE Record (amber → red, 4 consecutive runs) — sent']
    assert ntfy.titles[1] == '[ESCALATED] DANE Record amber to red - example.com'
    assert notes[5] == []                                    # not repeated
    assert notes[6] == ['Recovery: DANE Record (red → green) — sent']


def test_episode_alerted_at_red_never_escalates(run):
    _, _, ntfy = run(['ok', 'missing', 'missing', 'warn', 'missing', 'missing'])
    assert kinds(ntfy) == ['ALERT']


def test_escalates_at_most_once_per_episode(run):
    _, _, ntfy = run(['ok', 'warn', 'warn', 'missing', 'warn', 'missing', 'warn'])
    assert kinds(ntfy) == ['ALERT', 'ESCALATED']


def test_worsening_before_first_alert_is_a_plain_alert(run):
    # amber for one run, red on the next: the first alert is at red, no escalation.
    _, notes, ntfy = run(['ok', 'warn', 'missing', 'missing'])
    assert kinds(ntfy) == ['ALERT']
    assert notes[2] == ['Degradation alert: DANE Record (green → red, 2 consecutive runs) — sent']


def test_failed_escalation_is_retried(run):
    state, notes, ntfy = run(['ok', 'warn', 'warn', 'missing', 'missing'],
                             ntfy=Ntfy([True, False, True]))
    assert kinds(ntfy) == ['ALERT', 'ESCALATED', 'ESCALATED']
    assert notes[3][0].endswith('— send FAILED (see warning above)')
    assert notes[4][0].endswith('— sent')
    assert state['checks']['dane']['notified_at_status'] == 'missing'


def test_unverified_run_does_not_block_escalation(run):
    _, _, ntfy = run(['ok', 'warn', 'warn', 'unknown', 'missing'])
    assert kinds(ntfy) == ['ALERT', 'ESCALATED']


def test_escalation_without_url_reported_once(run):
    _, notes, _ = run(['ok', 'warn', 'warn', 'missing', 'missing'], url=None)
    assert notes[3] == ['Escalation alert: DANE Record (amber → red, 3 consecutive runs) '
                        '— not sent (no --ntfy-url set)']
    assert notes[4] == []


def test_legacy_boolean_notified_state_is_migrated(run):
    # A state file from before escalation: alerted at amber, boolean flag.
    legacy = {'checks': {'dane': {
        'status': 'warn', 'consecutive_non_green': 3,
        'episode_started_from_green': True, 'notified': True,
        'last_changed': 'then', 'last_run': 'then',
    }}}
    state, _, ntfy = run(['missing', 'ok'], state=legacy)
    assert kinds(ntfy) == ['ESCALATED', 'RECOVERED']
    assert 'notified' not in state['checks']['dane']


def test_legacy_unnotified_state_still_alerts_normally(run):
    legacy = {'checks': {'dane': {
        'status': 'warn', 'consecutive_non_green': 1,
        'episode_started_from_green': True, 'notified': False,
        'last_changed': 'then', 'last_run': 'then',
    }}}
    _, _, ntfy = run(['warn'], state=legacy)
    assert kinds(ntfy) == ['ALERT']


# ---------------------------------------------------------------------------
# Checks that stay unverified
# ---------------------------------------------------------------------------

def _kinds(ntfy):
    return [t.split(']')[0] + ']' for t in ntfy.titles]


def test_persistent_unverified_alerts_once(run):
    _, notes, ntfy = run(['ok'] + ['unknown'] * 10)
    assert _kinds(ntfy) == ['[UNVERIFIED]']
    assert notes[3] == [] and len(notes[4]) == 1          # 4th unverified run


def test_short_unverified_spell_is_silent(run):
    state, _, ntfy = run(['ok', 'unknown', 'unknown', 'unknown', 'ok', 'unknown'])
    assert ntfy.titles == []
    assert state['checks']['dane']['consecutive_unverified'] == 1     # restarted


def test_verified_again_is_announced_then_can_alert_again(run):
    _, _, ntfy = run(['ok'] + ['unknown'] * 4 + ['ok'] + ['unknown'] * 4)
    assert _kinds(ntfy) == ['[UNVERIFIED]', '[VERIFIED]', '[UNVERIFIED]']


def test_problem_found_after_unverified_spell_still_alerts(run):
    _, _, ntfy = run(['ok'] + ['unknown'] * 4 + ['missing', 'missing'])
    assert _kinds(ntfy) == ['[UNVERIFIED]', '[VERIFIED]', '[ALERT]']


def test_unverified_spell_does_not_disturb_an_alerted_episode(run):
    _, _, ntfy = run(['ok', 'warn', 'warn'] + ['unknown'] * 4 + ['warn', 'ok'])
    assert _kinds(ntfy) == ['[ALERT]', '[UNVERIFIED]', '[VERIFIED]', '[RECOVERED]']


def test_failed_unverified_send_is_retried(run):
    _, _, ntfy = run(['ok'] + ['unknown'] * 6, ntfy=Ntfy([False, True]))
    assert len(ntfy.titles) == 2


def test_never_verified_check_does_not_alert(run):
    state, _, ntfy = run(['unknown'] * 10)
    assert ntfy.titles == []
    assert state['checks'] == {}


def test_unverified_alert_groups_checks_and_can_be_disabled(monkeypatch):
    def results(status):
        return {k: (k.upper(), [], status, '', []) for k in ('mx', 'spf', 'dnssec')}

    for runs, expected in ((4, 1), (0, 0)):
        ntfy, state = Ntfy(), {'checks': {}}
        monkeypatch.setattr(check_dns, 'send_ntfy', ntfy)
        for status in ['ok'] + ['unknown'] * 8:
            check_dns.process_state('example.com', results(status), state, URL, 'now',
                                    unverified_alert_runs=runs)
        assert len(ntfy.titles) == expected
