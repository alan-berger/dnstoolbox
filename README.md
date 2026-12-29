# dnstoolbox — check_dns

[![Python](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)
[![Maintained](https://img.shields.io/badge/maintained-yes-green.svg)](https://github.com/alan-berger/dnstoolbox/commits/main)
![Checks](https://img.shields.io/badge/checks-MX%20%7C%20SPF%20%7C%20DKIM%20%7C%20DMARC%20%7C%20MTA--STS%20%7C%20TLS--RPT%20%7C%20DNSSEC%20%7C%20DANE%20%7C%20FCrDNS%20%7C%20CAA%20%7C%20CERTS%20%7C%20BIMI-blue)

`check_dns.py` is a single-file Python tool that audits a domain's email-related DNS records and security policies, then reports each finding as **pass / warning / fail** (or **unverified** when a DNS lookup fails) with a one-sentence summary and actionable fix steps. It is designed to be run from the command line, on a cron schedule, or piped into a static HTML report.

It checks: **MX**, **SPF**, **DKIM**, **DMARC**, **MTA-STS**, **TLS-RPT**, **DNSSEC**, **DANE**, **Reverse DNS**, **CAA**, **Certificate expiry**, and **BIMI**.

---

## Features

- Twelve independent checks covering inbound MX, outbound authentication (SPF/DKIM/DMARC) and reverse DNS, transport security (MTA-STS, TLS-RPT, DNSSEC, DANE), certificate-issuance restrictions (CAA), TLS certificate expiry, and brand indicators (BIMI). An optional thirteenth checks SMTP TLS versions.
- Pass / warning / fail output, plus **unverified** for checks that could not be completed because a lookup returned SERVFAIL or timed out, with a colour-coded terminal view and a self-contained HTML report (no external CSS, no JavaScript, no PHP — open it directly in a browser).
- Every non-pass result includes concrete remediation steps citing the relevant RFC and example DNS records.
- **TLS certificate expiry monitoring** for the domain's MX hosts and MTA-STS policy host, discovered automatically, plus any other endpoints you list (submission, IMAP, web, custom ports). See [Certificate expiry checking](#certificate-expiry-checking).
- **Provider-aware DANE checking.** Remediation depends on who operates the zone the TLSA record must live in, so a domain on Microsoft 365 or Google Workspace is told what it can actually do rather than being handed TLSA publication steps it cannot use. See [DANE checking](#dane-checking).
- Optional state tracking with **two-strike degradation alerting** via [ntfy](https://ntfy.sh) — alerts fire only after a problem is confirmed over two consecutive runs, eliminating false positives from transient resolver hiccups. A recovery notification follows when an alerted problem clears.
- Optional **JSONL audit log** appending one structured record per run for long-term analysis.
- Optional **healthchecks.io-compatible dead man's switch** to alert if the cron job itself stops running.
- Built-in SSRF protection on URLs extracted from DNS records (BIMI logo / VMC), domain-name input validation, DNS-value sanitisation, and per-record size caps.

## Standards & RFCs

| Check    | RFC(s)                            |
|----------|-----------------------------------|
| MX       | RFC 5321, RFC 7505 (null MX)      |
| SPF      | RFC 7208                          |
| DKIM     | RFC 6376                          |
| DMARC    | RFC 7489, RFC 9989, RFC 9990, RFC 9991 |
| MTA-STS  | RFC 8461                          |
| TLS-RPT  | RFC 8460                          |
| DNSSEC   | RFC 4033, 4034, 4035              |
| DANE     | RFC 6698, RFC 7671, RFC 7672 (SMTP DANE) |
| Reverse DNS | RFC 1912 §2.1                  |
| CAA      | RFC 6844, RFC 8659                |
| TLS certificate expiry | RFC 5280 (validity), RFC 8461 §4.3 (MTA-STS), RFC 3207 (SMTP STARTTLS) |
| SMTP TLS versions (`--tls-probe`) | RFC 8996, RFC 3207 |
| BIMI     | BIMI Working Group / SVG Tiny P/S |

## Quick start

```bash
git clone https://github.com/alan-berger/dnstoolbox.git
cd dnstoolbox
pip install -r requirements.txt
python3 check_dns.py example.com
```

The first run will create a `check_dns_state.json` file next to the script for tracking subsequent state changes. Delete it any time to reset the baseline.

## Usage

```text
check_dns.py [-h] [--html] [--dkim-selectors LIST] [--permitted-cas LIST]
             [--state-file PATH] [--audit-log PATH]
             [--ntfy-url URL] [--ntfy-token TOKEN]
             [--unverified-alert-runs N] [--healthcheck-url URL]
             [--dane-strict] [--dane-self-hosted] [--dane-mx-limit N]
             [--tls-probe] [--list-providers]
             [domain]
```

If `domain` is omitted the script prompts for it interactively.

### Common invocations

```bash
# Basic terminal report
python3 check_dns.py example.com

# Self-contained HTML report
python3 check_dns.py example.com --html > report.html

# Override DKIM selectors (default tries: default, google, selector1, selector2, k1, s1, mail, dkim)
python3 check_dns.py example.com --dkim-selectors mailer1,mailer2

# Whitelist multiple CAs for CAA checking
python3 check_dns.py example.com --permitted-cas letsencrypt.org,sectigo.com,digicert.com

# Also monitor certificate expiry on submission and IMAPS endpoints
python3 check_dns.py example.com --cert-host mail.example.com:587 --cert-host imap.example.com:993

# Monitor certificate endpoints listed in a file
python3 check_dns.py example.com --cert-hosts-file /etc/check_dns/cert-hosts.txt

# Show which mail providers the DANE check recognises
python3 check_dns.py --list-providers

# Production: HTML report + ntfy alerts + audit log + dead man's switch
python3 check_dns.py example.com --html \
    --ntfy-url https://ntfy.sh/your-topic \
    --audit-log /var/log/dns_audit.jsonl \
    --healthcheck-url https://hc-ping.com/your-uuid \
    > /var/www/html/dns-report.html
```

### Finding your DKIM selector

The script probes a list of common selectors; if none match you'll get a `missing` result for DKIM. To find the selector your provider actually uses, inspect any delivered email — the `DKIM-Signature:` header contains an `s=` tag, e.g. `s=google` or `s=protonmail3`. Pass it via `--dkim-selectors`:

```bash
python3 check_dns.py example.com --dkim-selectors protonmail3
```

## CLI reference

| Flag                  | Purpose                                                                 |
|-----------------------|-------------------------------------------------------------------------|
| `--html`              | Emit a self-contained HTML report to stdout (no external resources).    |
| `--dkim-selectors`    | Comma-separated list of DKIM selectors to probe (no spaces).            |
| `--permitted-cas`     | Comma-separated list of CA domains accepted in CAA `issue` records.     |
| `--state-file`        | Path to the JSON state file (default: `check_dns_state.json`).          |
| `--audit-log`         | Path to an append-only JSON Lines log (one entry per run).              |
| `--ntfy-url`          | ntfy topic URL for degradation / recovery alerts.                       |
| `--ntfy-token`        | Bearer token for self-hosted ntfy with access control.                  |
| `--unverified-alert-runs N` | Alert once when a check that used to work has been UNVERIFIED for N consecutive runs. `0` disables. Default: `4`. |
| `--healthcheck-url`   | URL pinged unconditionally at the end of every run (dead man's switch). |
| `--dane-strict`       | Grade a missing TLSA record as FAIL even where the provider offers no DANE and the domain owner has no available action. Default is WARNING. |
| `--dane-self-hosted`  | For the DANE and reverse DNS checks: treat MX hosts outside the checked domain as zones you operate (e.g. `example.com` with MX `mail.example.net`). Forces TLSA publication guidance. |
| `--dane-mx-limit N`   | Maximum MX hosts to check for DANE, in preference order. `0` checks all. Default: `5`. |
| `--cert-host H[:P][/PROTO]` | Also check the certificate expiry of this endpoint. Repeatable. See [Certificate expiry checking](#certificate-expiry-checking). |
| `--cert-hosts-file`   | File of certificate endpoints, one `HOST[:PORT][/PROTO]` per line; `#` comments allowed. |
| `--no-cert-discovery` | Check only configured endpoints, not the MX hosts and MTA-STS policy host found in DNS. |
| `--cert-warn-days N`  | WARNING at N days or fewer remaining. Default: `21`.                   |
| `--cert-critical-days N` | FAIL at N days or fewer remaining; must be lower than the warning threshold. Default: `10`. |
| `--tls-probe`         | Also check whether your own MX hosts accept TLS 1.0 or 1.1. Off by default. See [TLS version checking](#tls-version-checking). |
| `--list-providers`    | Print the mail providers recognised by the DANE check and exit.         |

## SPF checking

The SPF check follows `include:` and `redirect=` targets and grades what happens to a sender the record does **not** list:

| Finding | Status |
|---------|--------|
| `-all` or `~all` | PASS |
| `?all`, or no `all` and no `redirect=` (neutral by default) | WARNING |
| More than 10 DNS lookups across the whole include tree | WARNING |
| An `include:`/`redirect=` target with no SPF record, several, or a loop | WARNING |
| `+all` or bare `all`, directly or through an include or redirect | FAIL |
| More than one SPF record | FAIL |

Targets containing macros (`%{i}` and so on) depend on the message being checked, so they are noted and not followed. The separate RFC 7208 limit on void lookups is not checked.

## DMARC report destinations

If `rua=` or `ruf=` sends reports to another organisation, that organisation must publish `<your domain>._report._dmarc.<their domain>` or receivers ignore the address (RFC 9990 §4, RFC 9991 §5). The check looks for that record and gives a WARNING if it's missing, or if a destination isn't a valid `mailto:` URI. Addresses in your own domain need no authorisation. For related domains, the organisation is worked out with the RFC 9989 tree walk.

## Domains that handle no email

A domain that publishes a null MX (`MX 0 .`, RFC 7505) is held to the settings that suit a parked domain:

| Record | Expected | Otherwise |
|--------|----------|-----------|
| MX     | Only the null MX | WARNING if other MX records are published with it |
| SPF    | `v=spf1 -all` | WARNING for `~all` or `?all`; FAIL for `+all` or no record |
| DMARC  | `v=DMARC1; p=reject;` | WARNING for `p=quarantine`; FAIL for `p=none` or no record |

Relaxed DMARC alignment is not reported for these domains, because they send nothing that needs aligning.

## DNSSEC checking

A signed zone only protects anything when its parent publishes a DS record for one of its keys, so the check compares the two:

| Finding | Status |
|---------|--------|
| DS at the parent matches a published DNSKEY | PASS |
| Neither DNSKEY nor DS | FAIL (not signed) |
| DNSKEY but no DS | FAIL (resolvers treat the domain as unsigned) |
| DS but no DNSKEY, or no DS matches a key | FAIL (validating resolvers can't resolve the domain) |

The chain above the parent zone is not checked.

If the chain is intact, the check then reads the signatures (RRSIG) on the zone's DNSKEY, SOA, MX and TLSA records from **each authoritative server** and grades how much of their lifetime is left. Signers use lifetimes from about a day to a month, so the thresholds are a share of the lifetime, not a number of hours:

| Finding | Status |
|---------|--------|
| 15% or more of the lifetime left on every server | PASS |
| Less than 15% left | WARNING |
| Less than 5% left, expired, or a record is unsigned | FAIL |
| A lookup fails, but works with DNSSEC validation turned off | FAIL |
| No signatures could be read | UNVERIFIED |

This needs outbound port 53 to the zone's name servers. If that's blocked, the check asks the configured resolver instead and says so. MX hosts in other zones are not covered.

## DANE checking

DANE is the most involved check in the tool, because a correct answer depends on facts the DNS alone does not make obvious.

### TLSA records live in the MX host's zone, not yours

A TLSA record is published at `_25._tcp.<mx-hostname>`, in whatever zone contains that hostname. If your MX points at `example-com.mail.protection.outlook.com`, that zone belongs to Microsoft — nothing you publish in your own zone has any effect. Telling such a domain to "add a TLSA record" is unactionable advice.

The check therefore works out who operates the relevant zone:

- **Self-hosted MX** (inside the checked domain, or forced with `--dane-self-hosted`) → TLSA publication steps, preceded by a DNSSEC warning if the zone is unsigned.
- **Hosted MX** → provider-appropriate guidance. For Microsoft 365 on a legacy endpoint that means the migration to `*.mx.microsoft` (`Enable-DnssecForVerifiedDomain`, MX cutover, `Enable-SmtpDaneInbound`). For Google Workspace it means saying plainly that no action exists and pointing at MTA-STS instead.

Feasibility is decided from evidence, not from a lookup table: the tool locates the zone cut containing the MX hostname (via the SOA in the authority section of a NODATA response) and probes it for DNSKEY. An unsigned zone cannot carry usable TLSA records, whoever runs it. The provider table supplies **names and vendor-specific procedures only**, so it degrades to correct-but-generic guidance rather than to confidently wrong instructions when a vendor changes their offering.

24 providers are recognised. Inbound DANE posture is asserted for only 5 of them, where it has been verified; the other 19 are listed so the report can name the provider, and the runtime DNSSEC probe answers the feasibility question. `--list-providers` prints the distinction.

### Every MX host is checked

DANE applies per MX host (RFC 7672 §2.2). A sender may select any MX, and if the one it picks has no TLSA record it falls back to opportunistic TLS for that delivery. The overall status is therefore the **worst** of the per-host results, and a domain with a pinned primary and an unpinned backup is reported as a failure — the backup is a downgrade path an attacker can force by blocking the primary.

Hosts with identical findings collapse into a single reporting block, so Google's five MX hosts produce one entry rather than five copies of the same paragraph.

### TLSA records are a set of alternatives, and usage matters

A host's TLSA records are alternatives: the host is authenticated if **any** usable record matches. Providers that rotate keys publish several on purpose and expect some not to match — Microsoft documents exactly this. Checking only the first record produces false failures on correctly configured hosts.

Records are validated according to their certificate usage field:

| Usage | Name    | How it is checked                                                     |
|-------|---------|-----------------------------------------------------------------------|
| 3     | DANE-EE | Compared against the end-entity certificate the server presents.       |
| 2     | DANE-TA | Compared against every certificate in the chain the server presents.   |
| 0, 1  | PKIX-TA / PKIX-EE | Reported and excluded — RFC 7672 §3.1.3 requires SMTP clients to ignore them. |

### Certificate retrieval

The server's certificate is fetched over SMTP with STARTTLS using `smtplib`, which performs the `EHLO` that RFC 5321 requires before `STARTTLS` and frames multi-line responses correctly. Certificate verification is deliberately disabled during the fetch: DANE-EE pins the certificate itself and is routinely used with certificates that do not chain to a public root, so PKIX validation here would reject valid deployments. The certificate is being fetched to hash it, not to make a trust decision.

Each MX host with a TLSA record costs one SMTP connection on port 25. Lower `--dane-mx-limit` if that matters on a scheduled run.

### Known limitations

- **DANE-TA chain-path validation is not performed.** For usage 2 the tool confirms the pinned anchor is *present* in the chain the server sent; it does not verify that the leaf actually chains to that anchor (RFC 7671 §5.2.2 — signatures, validity, basic constraints). A misordered or broken chain containing the right anchor would pass here and fail at a real sender.
- **Chain retrieval is Python-version dependent.** `SSLSocket.get_unverified_chain()` is public from Python 3.13; earlier versions are handled through the equivalent private accessor. Where neither is available the DANE-TA records are reported as *not verified* — with the reason stated — and grade WARNING, never FAIL.
- **Outbound port 25 must be open.** Many cloud providers and consumer ISPs block it. The tool distinguishes this failure from a genuine fault and says so.
- Only SMTP on port 25 (`_25._tcp`) is checked. Submission ports are out of scope.

## Reverse DNS checking

Receivers check the address mail comes **from**, so the check starts with the addresses SPF authorises one by one (`ip4:` and `ip6:` single addresses, `a:host`, and MX hosts if the record contains `mx`). It adds MX hosts inside the domain, which on a single-server setup usually send mail as well.

| Finding | Sending address | MX host SPF doesn't list as a sender |
|---------|-----------------|------------------------------|
| PTR name resolves back to the address | PASS | PASS |
| PTR name just spells out the address, as provider defaults do | WARNING | WARNING |
| No PTR, or the name doesn't resolve back | FAIL | WARNING |

Address ranges, a bare `a`, and anything behind `include:` are not checked. If your MX host is in another domain you run, add `--dane-self-hosted`.

## Certificate expiry checking

The certificate actually served by each endpoint is read over the network and graded on the days left before it expires. Reading the live certificate, not the file on disk, also catches a renewal that succeeded but was never loaded because the service wasn't reloaded.

### Which endpoints are checked

By default the tool works out the mail endpoints from the domain's DNS:

- **every MX host**, on port 25 with STARTTLS. The certificate is shared with the DANE check, so each host costs one connection, not two;
- **`mta-sts.<domain>`** on port 443, when an MTA-STS record is published.

Anything else is added with `--cert-host` (repeatable) or `--cert-hosts-file`. `--no-cert-discovery` turns off the DNS-derived endpoints, so only the configured ones are checked.

### Endpoint format

```
HOST[:PORT][/PROTO]
```

- `PORT` defaults to `443`.
- `PROTO` is how TLS is negotiated, which the port alone doesn't determine: `smtp` sends `EHLO` and `STARTTLS` first; `tls` starts TLS immediately. It defaults to `smtp` for ports 25 and 587, and `tls` for every other port. Override it for unusual setups, e.g. `mx.example.com:2525/smtp`.
- `HOST` must be a DNS hostname, not an IP address. It is also sent as the SNI name, since many servers pick the certificate by name.

A hosts file holds one endpoint per line:

```
# /etc/check_dns/cert-hosts.txt
mail.example.com:587      # submission (STARTTLS)
mail.example.com:465      # submission (implicit TLS)
imap.example.com:993
www.example.com
```

### Grading

| Days remaining | Result |
|---|---|
| More than `--cert-warn-days` (21) | PASS |
| 21 or fewer | WARNING: ACME clients usually renew at 30 days left, so a renewal has probably already failed |
| `--cert-critical-days` (10) or fewer, or expired | FAIL |
| Endpoint not reachable from this host | UNVERIFIED |

The row's overall result is the worst result among its endpoints. An endpoint that can't be reached (timeout, connection refused, DNS failure) is graded **unverified**, not FAIL: on cloud hosts, outbound port 25 is often blocked, and that says nothing about the server. An endpoint that answers but serves no certificate, for example a server that doesn't offer STARTTLS, is a WARNING. Unverified results are handled by alert state tracking the same way as DNS lookup failures.

The certificate isn't validated for trust (chain, hostname): a self-signed MX certificate pinned with DANE-EE is a legitimate setup, and its expiry still matters. Expiry has different consequences depending on where it happens:

- **MX hosts:** senders enforcing MTA-STS reject an expired certificate (RFC 8461 §4.3), so mail stops arriving from them. DANE-EE senders ignore expiry by design (RFC 7672 §3.1.1).
- **`mta-sts.` policy host:** new senders can't fetch the policy. Senders that already cached it keep using it until `max_age` runs out.

## TLS version checking

`--tls-probe` adds a check of the TLS versions your own MX hosts accept on port 25. It connects twice, because a normal connection only shows the best version both sides support: once offering TLS 1.2 and later, and once offering only 1.0 and 1.1.

| Finding | Status |
|---------|--------|
| TLS 1.2 or later works; 1.0 and 1.1 are refused | PASS |
| TLS 1.0 or 1.1 is also accepted | WARNING |
| No STARTTLS, or TLS 1.2 or later doesn't work | FAIL |
| Host unreachable, or the local OpenSSL can't offer the old versions | UNVERIFIED |

It's off by default because a server that refuses old versions logs a failed handshake on every run. **Allowlist the monitoring host in fail2ban or similar before scheduling it.**

## Output

### Terminal

Each check renders as a coloured block with status badge, one-sentence summary, raw DNS detail lines, and (when non-passing) a cyan **How to fix** section listing concrete remediation steps. A final separator and run-summary line round things off.

### HTML

`--html` writes a single standalone HTML document to stdout. Inline CSS, no external scripts or stylesheets, light + dark themes via `prefers-color-scheme`. The whole report is one file — copy it anywhere, serve as static content, or attach to email.

## Notification logic

State is persisted in a JSON file keyed by domain. On each run, every delivery-critical check (everything except BIMI) is compared against its previous value:

- **Degradation** (green → amber/red): alert fires **only after two consecutive non-green runs** originating from a green state. This eliminates false positives from transient DNS resolution issues. Repeated alerts within the same episode are suppressed.
- **Escalation** (amber → red within an episode that was already alerted): **one** further alert fires, marked `[ESCALATED]`. A certificate alerted at WARNING (21 days left) therefore alerts again when it reaches FAIL (10 days), instead of staying silent through the expiry. An episode escalates at most once, since red is the most severe status; going back to amber and red again doesn't repeat it.
- **Recovery** (any non-green → green): alert fires on the first green result, but only if an alert was delivered for that episode. A non-green spell too short to alert on ends silently.
- **Delivery failures**: an alert counts as sent only if the ntfy server accepts it (HTTP 2xx). If a degradation or escalation alert fails to send (network error, expired token, wrong topic URL), the episode is not marked as notified and the next run retries it. The terminal report lists each notification as sent, failed, or not sent (no `--ntfy-url`).
- **Unverified** (a lookup returned SERVFAIL/REFUSED or timed out): the run continues and the check is shown as UNVERIFIED, but its stored status **does not change**. It neither counts toward a degradation nor ends an episode, so a resolver hiccup never produces a degradation alert. NXDOMAIN and NODATA remain authoritative "record absent" answers and are graded normally.
- **Persistently unverified**: if checks that used to work stay UNVERIFIED for 4 consecutive runs (`--unverified-alert-runs`), one `[UNVERIFIED]` alert lists all of them, and one `[VERIFIED]` message follows when they can be checked again. This matters most for DNSSEC, because expired signatures make a validating resolver return SERVFAIL for everything. A check that has never been verified from this host doesn't alert.

If no `--ntfy-url` is given, state is still tracked but no alerts are sent.

### Setting up ntfy

For the public service:

1. Pick any unguessable topic name, e.g. `dns-check-9f3a7b2e`.
2. Subscribe on phone or desktop at `https://ntfy.sh/dns-check-9f3a7b2e`.
3. Pass `--ntfy-url https://ntfy.sh/dns-check-9f3a7b2e` to the script.

For a self-hosted instance with access control, add `--ntfy-token <token>`.

## Running on a schedule

A typical cron entry (twice daily, with HTML report regeneration, alerts, audit log, and dead man's switch):

```cron
0 6,18 * * * /usr/bin/python3 /opt/dnstoolbox/check_dns.py example.com --html \
    --ntfy-url https://ntfy.sh/your-topic \
    --audit-log /var/log/dns_audit.jsonl \
    --healthcheck-url https://hc-ping.com/your-uuid \
    > /var/www/html/dns-report.html 2>> /var/log/check_dns.log
```

Two daily runs is the minimum cadence to make use of the two-strike alerting logic. The healthcheck ping notifies you if the cron itself silently breaks.

## Upgrading from an earlier version

Several checks are stricter than before, so a domain that was green can turn amber or red and alert on the second run after upgrading. The likeliest causes are SPF lookups inside includes, `?all` or a missing `all`, a missing DS record, and DMARC report destinations that were never authorised. No state reset is needed: new checks record a baseline on their first run.

The DANE check now grades some situations differently, so **delete `check_dns_state.json`** (or the entry for the affected domain) on first run after upgrading. Two cases change:

- A hosted MX with no available DANE option now reports WARNING rather than FAIL, unless `--dane-strict` is set.
- A domain with partial TLSA coverage across its MX hosts now reports FAIL where it previously passed on the strength of the primary alone.

DNS lookup failures also changed: a lookup that times out was previously graded as a missing record, and a SERVFAIL aborted the run. Both are now reported as UNVERIFIED. This needs no state reset, since unverified results are never written to state.

Carrying the old state forward is harmless for reporting, but the stored notification state from a previous episode can suppress the alert on the next genuine degradation.

Escalation alerts store the status an episode was alerted at (`notified_at_status`) instead of the earlier `notified` true/false flag. Older state files are read correctly, with an existing `notified: true` treated as alerted at the stored status, so no reset is needed for this change.

## Requirements

- Python 3.9 or newer (3.13+ additionally enables DANE-TA chain verification)
- `dnspython` (DNS resolution and DNSSEC support)
- `requests` (HTTP fetches for MTA-STS policy files and BIMI logos)
- `cryptography` (DANE certificate hashing and certificate expiry parsing)

All listed in `requirements.txt`. No dependencies were added by the DANE work: SMTP handling uses `smtplib` from the standard library.

## Architecture & security notes

The script is a single file by design — easy to read, audit, and drop into any environment. A few specifics worth knowing:

- **Resolver caching is disabled.** Every query goes to the wire; this matters when iterating on DNS changes with short TTLs.
- **SSRF protection** on `BIMI l=` and `a=` URLs: only HTTPS, no IP literals, no loopback / link-local / private ranges, no `.local` / `.internal` / `.arpa`.
- **Domain input is RFC-validated** before any DNS query runs.
- **DNS values are sanitised** — non-printable characters stripped, length capped — before they reach the HTML output, in addition to standard HTML escaping.
- **The HTML report is self-contained.** No external CSS, no fonts, no scripts. Safe to serve as a static file.
- **Notification failures never abort the run.** ntfy and healthcheck errors are logged to stderr only.
- **Zone-cut detection uses the SOA in the authority section** of a NODATA response rather than walking labels upward, which would find a signed TLD above an unsigned provider zone and report a false positive. Where the apex cannot be determined the tool says so rather than guessing.

## Contributing

Issues and pull requests welcome. If you're adding a check, follow the existing 4-tuple return convention (`records, status, summary, suggestions`) so it integrates with the renderers and state tracking without changes. Query DNS through `get_dns_records()`: it returns `[]` only for an authoritative absence and raises `DnsVerificationError` when the lookup fails. Let that exception propagate, since `main()` grades it as unverified. Don't swallow it in a broad `except Exception`, which would turn a resolver fault into a FAIL.

Adding a mail provider to the DANE table is a small, self-contained change: add an entry to `_MAIL_PROVIDERS` with the MX suffixes and, if their inbound DANE posture is genuinely known, the appropriate `inbound_dane` value and guidance. If it is not known, leave `inbound_dane` as `'unknown'` with empty guidance — the report will still name the provider, and the runtime DNSSEC probe supplies the rest. Please don't assert a vendor posture without a source.

## License

MIT — see [LICENSE](LICENSE).
