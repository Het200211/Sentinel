# Runbook: Suspicious Outbound Connection / Command-and-Control

> See `_TEMPLATE_NOTE.md` in this directory for provenance — this is
> author-written demo content, not a real organization's playbook.

**MITRE ATT&CK:** T1071 (Application Layer Protocol), T1105 (Ingress Tool
Transfer), T1572 (Protocol Tunneling), T1090 (Proxy)
**Applies to alert category:** `suspicious_outbound`

## Overview
A host initiates an outbound connection to a destination flagged as
malicious or otherwise suspicious in threat intelligence (reputation
score, known C2 infrastructure, unusual port/protocol combination). This
pattern is consistent with a compromised host beaconing to
command-and-control infrastructure.

## Triage Steps
1. Confirm the destination IP/domain's reputation via enrichment
   (AbuseIPDB confidence score, OTX pulse matches) rather than trusting
   the raw alert alone — some flagged ranges are shared/CDN infrastructure
   with noisy reputation data.
2. Check connection regularity — fixed-interval "beaconing" (e.g., exactly
   every 60s) is a stronger C2 indicator than a one-off connection.
3. Identify the process/service on the source host that initiated the
   connection, if available from the source telemetry.

## Investigation Steps
1. Check what else that host has done recently: new scheduled tasks,
   new services, unusual process creation, or file drops around the same
   time (may indicate the initial infection vector).
2. Check whether other hosts are beaconing to the same destination or
   destination family — multiple hosts affected suggests a wider incident.
3. Review DNS/proxy logs for the domain (if this was DNS-resolved) for
   registration age and infrastructure reuse.

## Escalation Criteria
- Confirmed beaconing pattern to known-malicious infrastructure →
  escalate to incident.
- Multiple hosts affected → escalate as a wider compromise, not an
  isolated event.
- Destination associated with known ransomware/data-theft infrastructure
  in threat intel → escalate as high severity regardless of other
  factors.

## Remediation actions requiring human approval
*(Recommendations only — the system does not execute these autonomously.)*
- Isolate the affected host from the network pending forensic review.
- Block the destination IP/domain at the firewall/proxy.
- Capture a memory/disk forensic image before any remediation that would
  alter host state, if the host is suspected compromised.
- Rotate credentials used on/from that host if credential theft is
  suspected.
