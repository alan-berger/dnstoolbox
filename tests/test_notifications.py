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
    def _run(statuses, url=URL, ntfy=None):
        ntfy = ntfy or Ntfy()
        monkeypatch.setattr(check_dns, 'send_ntfy', ntfy)
        state, notes = {'checks': {}}, []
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
    assert state['checks']['dane']['notified'] is False      # reset for next episode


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
    assert state['checks']['dane']['notified'] is True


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
