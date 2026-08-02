# Runbook: Data Exfiltration

> See `_TEMPLATE_NOTE.md` in this directory for provenance — this is
> author-written demo content, not a real organization's playbook.

**MITRE ATT&CK:** T1041 (Exfiltration Over C2 Channel), T1567
(Exfiltration Over Web Service), T1560 (Archive Collected Data)
**Applies to alert category:** `data_exfiltration`

## Overview
An unusually large outbound data transfer is detected, often off-hours,
from a host that doesn't normally send large volumes of traffic
outbound (e.g., a database server or internal workstation, as opposed to
a public-facing web server where large egress may be routine).

## Triage Steps
1. Establish a baseline: is this volume/direction/timing genuinely
   anomalous for this specific host, or is it a known backup/replication
   job that happens to run at this hour? Check for a recurring schedule
   before assuming malicious intent.
2. Identify the destination — internal (another datacenter, backup
   target) vs. external, and if external, check reputation via
   AbuseIPDB/OTX.
3. Identify the user/service account associated with the transfer, if
   available, and whether that account normally has reason to move data
   of this volume.

## Investigation Steps
1. If the destination is external and unrecognized, treat this as
   probable exfiltration and identify what data was likely accessed
   immediately prior (file access logs, database query logs).
2. Check whether the transfer correlates with a preceding compromise
   indicator on the same host (malware detection, suspicious login,
   privilege escalation) — exfiltration is often a late-stage action in
   an intrusion chain, not an isolated event.
3. Check whether the account/host had elevated access to sensitive data
   stores (customer data, credentials, source code) that would raise the
   business impact of confirmed exfiltration.

## Escalation Criteria
- Large transfer to an unrecognized external destination with no
  legitimate business justification → escalate to incident immediately.
- Transfer correlates with a prior compromise indicator on the same host
  → escalate as a multi-stage incident, not standalone.
- Source/destination involves regulated data (PII, financial, health) →
  escalate for potential breach-notification review regardless of other
  factors.

## Remediation actions requiring human approval
*(Recommendations only — the system does not execute these autonomously.)*
- Block the destination and/or isolate the source host to stop ongoing
  transfer.
- Preserve logs and any available packet capture for forensic and
  potential legal/breach-notification purposes.
- Rotate credentials for the account involved.
- Engage legal/compliance if regulated data is confirmed or suspected to
  be involved.
