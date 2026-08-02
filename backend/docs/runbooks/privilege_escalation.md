# Runbook: Privilege Escalation

> See `_TEMPLATE_NOTE.md` in this directory for provenance — this is
> author-written demo content, not a real organization's playbook.

**MITRE ATT&CK:** T1078 / T1078.001 / T1078.003 (Valid Accounts — Default
/ Domain), T1098 (Account Manipulation), T1548 (Abuse Elevation Control
Mechanism)
**Applies to alert category:** `privilege_escalation`

## Overview
An account is added to a privileged group (e.g., Domain Admins,
Administrators) or otherwise granted elevated rights. This may be
legitimate (a scheduled access-management change) or malicious (an
attacker escalating a compromised low-privilege account, or an insider
granting themselves unauthorized access).

## Triage Steps
1. Check whether this change was requested through the normal
   access-management/change-ticket process — many "alerts" of this type
   are legitimate and quickly closeable if a corresponding ticket exists.
2. Identify the actor who performed the change and whether they normally
   have rights to manage that group. An actor without normal group-admin
   rights performing this change is a strong red flag.
3. Check the time of day/day of week — privilege changes made off-hours
   or on weekends, without a corresponding change ticket, warrant closer
   scrutiny.

## Investigation Steps
1. Check the actor's own account for prior compromise indicators
   (recent suspicious login, brute-force alert, malware detection) —
   privilege escalation is frequently a follow-on action after initial
   account compromise.
2. Check what the newly-privileged account did immediately after gaining
   elevated rights (e.g., accessing systems/data it couldn't before,
   creating additional accounts, disabling security tooling).
3. Check for other suspicious group changes around the same time by the
   same actor, which may indicate broader privilege-escalation activity
   rather than an isolated change.

## Escalation Criteria
- No corresponding change ticket and actor doesn't normally manage that
  group → escalate to incident.
- Actor's account shows prior compromise indicators → escalate
  immediately, treat as likely account takeover.
- Newly-privileged account used to disable security controls (EDR,
  logging, MFA) → escalate as high severity regardless of other factors.

## Remediation actions requiring human approval
*(Recommendations only — the system does not execute these autonomously.)*
- Revert the privilege change (remove from the privileged group) pending
  confirmation it was authorized.
- Disable the actor's account if compromise is suspected, pending
  investigation.
- Force credential reset for both the actor and the newly-privileged
  account.
- Review audit logs for all actions taken while the account held
  elevated privileges, to scope potential impact.
