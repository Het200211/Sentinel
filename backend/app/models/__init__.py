"""Import every ORM model here so Alembic's autogenerate and Base.metadata
see the full schema regardless of which module happens to trigger imports.
"""
from app.models.alert import Alert  # noqa: F401
from app.models.incident import Incident  # noqa: F401
from app.models.enrichment_result import EnrichmentResult  # noqa: F401
from app.models.agent_run import AgentRun  # noqa: F401
from app.models.tool_call import ToolCall  # noqa: F401
from app.models.approval import Approval  # noqa: F401
from app.models.audit_log import AuditLogEntry  # noqa: F401
