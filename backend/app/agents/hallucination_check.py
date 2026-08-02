"""Hallucination check for the Report Writer Agent (§7.4, §8, §13.2).

§13.2 requires an *automated* check — not just a prompt instruction telling
the model to "only cite real data" — that verifies every concrete
indicator-of-compromise claim in a generated report actually traces back to
real source data (the alert(s) being reported on, or their enrichment
results).

Design (two-tier, deliberately not a single fragile approach):

1. **Structured claims** (`ReportOutput.indicators_of_compromise`, a list of
   `IOCClaim(value, ioc_type)`): the model must explicitly tag each claimed
   indicator. These are checked with an *exact-value* match (after
   defanging-normalization) against the source-of-truth set built from real
   data. This is the primary, reliable check.

2. **Freetext narrative fields** (executive_summary, timeline entries,
   impact_assessment, recommended_remediation): best-effort regex
   extraction of IP/hash/domain tokens, with defanging normalization
   applied first (analysts and LLMs writing about threat intel commonly
   write `1[.]2[.]3[.]4` or `evil[.]com` to avoid the text being
   auto-clicked/parsed by mail/chat clients). Usernames are NOT reliably
   regex-extractable from arbitrary prose (no fixed shape) — a
   keyword+colon/equals/quote-anchored heuristic is applied as a
   best-effort supplement (e.g. "user: jdoe123", "account=svc-backup"),
   but this is a known, documented limitation: a fabricated username
   embedded in unanchored prose ("the user jdoe123 logged in") will not
   be caught by this secondary layer. It IS caught if it appears in the
   structured `indicators_of_compromise` list, since that's exact-match
   checked regardless of type. (An earlier, looser version of this regex
   matched on bare whitespace after the keyword and produced false
   positives on ordinary prose like "user accounts were locked" —
   fixed to require an explicit anchor, since a false alarm here silently
   burns a retry and can hard-fail an otherwise-correct report.)

Explicit, intentional scope limitation (documented, not hidden): this check
is literal/exact-value matching. A paraphrase like "the IP in the
203.0.113.x range" contains no complete concrete IP token, so it produces
no false-positive flag — but it also is not validated as a real claim. The
check catches *fabricated concrete values*, not fuzzy paraphrases.

That specific gap is closed by a separate, complementary check —
`app/agents/semantic_hallucination_check.check_report_semantic_grounding`
— which makes a second, independent LLM call to judge whether any
narrative claim, literal or paraphrased, is ungrounded in the real source
data. It is wired in alongside this check (running only after this one
passes) via `app/agents/report_writer._combined_hallucination_check`. See
that module's docstring for the semantic check's own honestly-disclosed
limitations (it's an LLM judgment call, not a deterministic guarantee,
and costs an extra LLM call per report in live mode).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from app.agents.schemas import ReportOutput
from app.models.alert import Alert
from app.models.enrichment_result import EnrichmentResult

# --- Defanging normalization -------------------------------------------------

_DEFANG_REPLACEMENTS: list[tuple[str, str]] = [
    (r"\[\.\]", "."),
    (r"\(\.\)", "."),
    (r"\[dot\]", "."),
    (r"\(dot\)", "."),
    (r"\[at\]", "@"),
    (r"\(at\)", "@"),
    (r"hxxps", "https"),
    (r"hxxp", "http"),
    (r"\[:\]", ":"),
]


def defang_normalize(text: str) -> str:
    """Reverse common threat-intel "defanging" conventions so real regexes
    can match indicators written in that style, e.g. '1[.]2[.]3[.]4' ->
    '1.2.3.4', 'evil[.]com' -> 'evil.com', 'hxxp://x' -> 'http://x'."""
    normalized = text
    for pattern, replacement in _DEFANG_REPLACEMENTS:
        normalized = re.sub(pattern, replacement, normalized, flags=re.IGNORECASE)
    return normalized


# --- Regex extractors (applied to normalized/defanged text) -----------------

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HASH_RE = re.compile(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b")
_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b"
)
# Best-effort: a token immediately anchored to a username-labeling keyword
# via a colon/equals sign or quotes — e.g. "user: jdoe123", "account=svc-backup",
# "login 'jsmith'". Deliberately does NOT match on bare whitespace after the
# keyword (e.g. "user accounts", "login was created") — an earlier version of
# this regex did, and matched ordinary English prose ("user accounts to
# lockout", "account was targeted") as if the next word were a username,
# which flagged legitimate, non-hallucinated report narrative as fabricated.
# The tradeoff (documented, same as the module docstring's username caveat):
# a real username mentioned in flowing prose with no colon/equals/quote
# anchor still won't be caught by this secondary layer, but that's a missed
# catch, not a false alarm — and false alarms on the safety check are worse,
# since every false alarm burns a retry and can hard-fail a good report.
_USERNAME_RE = re.compile(
    r"\b(?:user(?:name)?|account|login)s?"
    r"(?:\s*[:=]\s*|\s+(?=['\"]))"
    r"['\"]?(?P<uname>[A-Za-z0-9._-]{2,64})['\"]?",
    re.IGNORECASE,
)


def extract_iocs_from_text(text: str) -> set[str]:
    """Best-effort regex extraction of IP/hash/domain/username-like tokens
    from arbitrary prose, after defanging normalization. Returns a flat set
    of lowercased value strings (type is not distinguished here — freetext
    extraction is a secondary catch-all, not the primary check)."""
    normalized = defang_normalize(text)
    found: set[str] = set()
    found.update(m.lower() for m in _IPV4_RE.findall(normalized))
    found.update(m.lower() for m in _HASH_RE.findall(normalized))
    found.update(m.lower() for m in _DOMAIN_RE.findall(normalized))
    found.update(m.group("uname").lower() for m in _USERNAME_RE.finditer(normalized))
    return found


@dataclass
class SourceOfTruth:
    """The set of real, verifiable indicator values a report is allowed to
    cite, built from the actual alerts + enrichment results being reported
    on. Union of: alert.entities (exact, structured) + regex-extracted
    tokens from alert.raw_payload + regex-extracted tokens from each
    EnrichmentResult.raw_response."""

    values: set[str] = field(default_factory=set)

    def contains(self, value: str) -> bool:
        return value.strip().lower() in self.values


def build_source_of_truth(
    alerts: list[Alert], enrichment_results: list[EnrichmentResult]
) -> SourceOfTruth:
    values: set[str] = set()

    for alert in alerts:
        entities = alert.entities or {}
        for bucket in ("ips", "hosts", "users", "hashes"):
            for item in entities.get(bucket, []) or []:
                values.add(str(item).strip().lower())
        # raw_payload may contain nested values (e.g. defanged strings from
        # a source that already defangs) — stringify and regex-scan it too.
        values.update(extract_iocs_from_text(str(alert.raw_payload)))

    for result in enrichment_results:
        values.update(extract_iocs_from_text(str(result.raw_response)))

    return SourceOfTruth(values=values)


def check_report_for_hallucinations(
    report: ReportOutput,
    alerts: list[Alert],
    enrichment_results: list[EnrichmentResult],
) -> list[str]:
    """The `extra_check` callable passed to `call_with_validation` for the
    Report Writer Agent. Returns an empty list if every concrete IOC claim
    checks out against real source data, or a list of human-readable issue
    strings (one per fabricated claim) if not — these are fed back to the
    model as retry feedback, exactly like a schema validation error."""
    truth = build_source_of_truth(alerts, enrichment_results)
    issues: list[str] = []

    # Primary check: structured IOC claims, exact match required.
    for claim in report.indicators_of_compromise:
        normalized_value = defang_normalize(claim.value).strip().lower()
        if not truth.contains(normalized_value):
            issues.append(
                f"Claimed IOC '{claim.value}' (type={claim.ioc_type}) does not appear in "
                "any alert entity, alert raw_payload, or enrichment result for this "
                "incident — it appears to be fabricated."
            )

    # Secondary, best-effort check: freetext narrative fields. Only flags
    # concrete-looking tokens (IP/hash/domain/anchored-username shape) that
    # don't trace back to real data. Deliberately does NOT flag vague
    # paraphrases (e.g. "the IP in the 203.0.113.x range") since those
    # contain no complete literal token to check.
    narrative_text = "\n".join(
        [
            report.executive_summary,
            "\n".join(report.timeline),
            report.impact_assessment,
            report.recommended_remediation,
        ]
    )
    for token in extract_iocs_from_text(narrative_text):
        if not truth.contains(token):
            issues.append(
                f"Narrative text references '{token}', which does not appear in any "
                "alert entity, alert raw_payload, or enrichment result for this "
                "incident — it appears to be fabricated."
            )

    return issues
