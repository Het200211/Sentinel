# Severity Classification & False-Positive Detection Eval Report

- Mode: **mock** (deterministic mock brain — a naive category->severity lookup table)
- Generated: 2026-07-21T06:31:10.273109+00:00
- Alerts evaluated: 40 (27 textbook, 13 edge case)

## Design note

Most alerts are 'typical' cases where the correct judgment matches the category's usual baseline severity. A deliberate minority (tagged is_edge_case: true) are scenarios where the correct judgment does NOT match the naive category->severity mapping the mock brain uses (app.agents.triage._MOCK_CATEGORY_SEVERITY) — e.g. an authorized red-team test filed under 'malware_edr', or a genuine C2 beacon filed under an unrecognized category. These exist specifically so the eval has real signal: a harness that only ever agrees with the thing it's testing proves nothing. See evals/README.md.

## Overall severity accuracy

**67.5%** exact-match across all 40 alerts.

| Subset | n | Severity accuracy | FP-detection accuracy |
|---|---|---|---|
| Textbook (heuristic *should* agree) | 27 | 92.6% | 100.0% |
| Edge case (heuristic *should* struggle) | 13 | 15.4% | 46.2% |

## Severity classification, per class (one-vs-rest)

| Class | Support | Precision | Recall | F1 |
|---|---|---|---|---|
| low | 9 | 0.67 | 0.22 | 0.33 |
| medium | 8 | 0.67 | 1.00 | 0.80 |
| high | 7 | 0.58 | 1.00 | 0.74 |
| critical | 16 | 0.77 | 0.62 | 0.69 |

## False-positive detection (binary)

- Precision: 0.67 · Recall: 0.25 · F1: 0.36
- TP=2 FP=1 FN=6

## Per-alert results

| ID | Category | Edge? | Expected sev | Actual sev | Expected FP | Actual FP | Match |
|---|---|---|---|---|---|---|---|
| eval-001 | brute_force |  | medium | medium | False | False | ✅ |
| eval-002 | brute_force |  | medium | medium | False | False | ✅ |
| eval-003 | brute_force | ✓ | low | medium | True | False | ❌ |
| eval-004 | brute_force | ✓ | critical | medium | False | False | ⚠️ |
| eval-005 | brute_force |  | medium | medium | False | False | ✅ |
| eval-006 | brute_force |  | medium | medium | False | False | ✅ |
| eval-007 | suspicious_outbound |  | high | high | False | False | ✅ |
| eval-008 | suspicious_outbound | ✓ | critical | high | False | False | ⚠️ |
| eval-009 | suspicious_outbound | ✓ | low | high | True | False | ❌ |
| eval-010 | suspicious_outbound |  | high | high | False | False | ✅ |
| eval-011 | suspicious_outbound |  | high | high | False | False | ✅ |
| eval-012 | malware_edr |  | critical | critical | False | False | ✅ |
| eval-013 | malware_edr |  | critical | critical | False | False | ✅ |
| eval-014 | malware_edr | ✓ | low | critical | True | False | ❌ |
| eval-015 | malware_edr | ✓ | low | critical | False | False | ⚠️ |
| eval-016 | malware_edr |  | critical | critical | False | False | ✅ |
| eval-017 | malware_edr |  | critical | critical | False | False | ✅ |
| eval-018 | data_exfiltration |  | critical | critical | False | False | ✅ |
| eval-019 | data_exfiltration | ✓ | low | critical | True | False | ❌ |
| eval-020 | data_exfiltration |  | critical | critical | False | False | ✅ |
| eval-021 | data_exfiltration |  | critical | critical | False | False | ✅ |
| eval-022 | data_exfiltration |  | critical | critical | False | False | ✅ |
| eval-023 | privilege_escalation |  | critical | high | False | False | ⚠️ |
| eval-024 | privilege_escalation | ✓ | low | high | True | False | ❌ |
| eval-025 | privilege_escalation |  | high | high | False | False | ✅ |
| eval-026 | privilege_escalation |  | high | high | False | False | ✅ |
| eval-027 | privilege_escalation |  | high | high | False | False | ✅ |
| eval-028 | phishing_reported |  | medium | medium | False | False | ✅ |
| eval-029 | phishing_reported | ✓ | critical | medium | False | False | ⚠️ |
| eval-030 | phishing_reported |  | medium | medium | False | False | ✅ |
| eval-031 | phishing_reported | ✓ | low | medium | True | False | ❌ |
| eval-032 | unusual_beacon_activity | ✓ | critical | low | False | True | ❌ |
| eval-033 | printer_toner_low | ✓ | low | low | True | True | ✅ |
| eval-034 | unusual_beacon_activity | ✓ | low | low | True | True | ✅ |
| eval-035 | brute_force |  | medium | medium | False | False | ✅ |
| eval-036 | suspicious_outbound |  | high | high | False | False | ✅ |
| eval-037 | malware_edr |  | critical | critical | False | False | ✅ |
| eval-038 | data_exfiltration |  | critical | critical | False | False | ✅ |
| eval-039 | privilege_escalation |  | critical | high | False | False | ⚠️ |
| eval-040 | phishing_reported |  | medium | medium | False | False | ✅ |