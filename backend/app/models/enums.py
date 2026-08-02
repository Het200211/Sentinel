"""Shared enums for the canonical data model (§4). Kept in one module so
SQLAlchemy models and Pydantic schemas both import the same source of
truth and never drift apart.
"""
import enum


class AlertStatus(str, enum.Enum):
    NEW = "new"
    ENRICHING = "enriching"
    TRIAGED = "triaged"
    CORRELATED = "correlated"
    CLOSED = "closed"


class IncidentStatus(str, enum.Enum):
    NEW = "new"
    TRIAGED = "triaged"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    CLOSED = "closed"
    FALSE_POSITIVE = "false_positive"


class Severity(str, enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EnrichmentSource(str, enum.Enum):
    VIRUSTOTAL = "virustotal"
    ABUSEIPDB = "abuseipdb"
    OTX = "otx"
    INTERNAL = "internal"
    GEOIP = "geoip"


class RemediationAction(str, enum.Enum):
    """Fixed enum of advisory remediation actions (§7.5). Never free-form
    shell commands — the Recommendation Agent may only choose from this
    set, and every choice lands in the Approval table as `pending` (§13.3).
    """
    ISOLATE_HOST = "isolate_host"
    DISABLE_USER_ACCOUNT = "disable_user_account"
    BLOCK_IP_AT_FIREWALL = "block_ip_at_firewall"
    FORCE_PASSWORD_RESET = "force_password_reset"
    ESCALATE_TO_TIER2 = "escalate_to_tier2"
    NO_ACTION_FALSE_POSITIVE = "no_action_false_positive"


class ApprovalDecision(str, enum.Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
