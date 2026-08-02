# Runbook: Brute Force / Credential Guessing

> See `_TEMPLATE_NOTE.md` in this directory for provenance — this is
> author-written demo content, not a real organization's playbook.

**MITRE ATT&CK:** T1110 (Brute Force), T1110.001 (Password Guessing)
**Applies to alert category:** `brute_force`

## Overview
Repeated authentication failures against a single account or service,
originating from one or few source IPs in a short window, suggest an
attacker (or credential-stuffing bot) attempting to guess valid
credentials. Distinguish from normal user typos by volume, timing
regularity, and whether multiple usernames are being tried from the same
source (spraying) vs. one username from many sources (distributed
guessing).

## Triage Steps
1. Confirm the alert reflects a real spike: check failure count, time
   window, and whether it's against a single account or many (password
   spraying pattern).
2. Check whether the source IP(s) have prior abuse history (AbuseIPDB /
   OTX enrichment) or are internal (VPN/proxy egress) vs. external.
3. Check if any of the attempted logins eventually **succeeded** — this
   changes severity from "attempted" to "likely compromised" and should
   escalate the incident immediately.

## Investigation Steps
1. Pull the full list of usernames targeted and cross-reference against
   privileged accounts (admins, service accounts) — targeting privileged
   accounts raises severity.
2. Check for a subsequent pattern consistent with successful access:
   new login from an unusual location/device shortly after the failures
   stopped, unusual working hours, or impossible-travel indicators.
3. Correlate with any other alerts referencing the same source IP or
   target accounts in the same time window (lateral movement, privilege
   escalation).

## Escalation Criteria
- Any successful login following a burst of failures → escalate to
  incident, treat as likely compromise pending confirmation.
- Privileged/service account targeted → escalate regardless of success.
- Source IP matches known malicious infrastructure in threat intel →
  escalate.

## Remediation actions requiring human approval
*(Recommendations only — the system does not execute these autonomously.)*
- Force password reset on targeted account(s), especially if login
  succeeded.
- Temporarily block or rate-limit the source IP(s) at the perimeter.
- Enable/require MFA on the targeted account if not already enforced.
- Notify the account owner and their manager if a privileged or
  executive account was targeted.
