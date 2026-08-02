/** TypeScript shapes mirroring the backend's Pydantic read schemas
 * (app/schemas/*.py, app/api/pipeline.py, app/api/dashboard.py). Kept as
 * plain interfaces (not generated) since there's no OpenAPI-client
 * codegen step in this project — see README known-limitations for the
 * tradeoff (manual sync risk vs. zero extra build tooling).
 */

export type Severity = "low" | "medium" | "high" | "critical";

export type AlertStatus = "new" | "enriching" | "triaged" | "correlated" | "closed";

export type IncidentStatus =
  | "new"
  | "triaged"
  | "investigating"
  | "contained"
  | "closed"
  | "false_positive";

export type RemediationAction =
  | "isolate_host"
  | "disable_user_account"
  | "block_ip_at_firewall"
  | "force_password_reset"
  | "escalate_to_tier2"
  | "no_action_false_positive";

export type ApprovalDecision = "pending" | "approved" | "rejected";

export interface Entities {
  ips: string[];
  hosts: string[];
  users: string[];
  hashes: string[];
}

export interface Alert {
  id: string;
  source: string;
  raw_payload: Record<string, unknown>;
  event_time: string;
  severity_raw: string | null;
  entities: Entities;
  mitre_technique_guess: string[];
  status: AlertStatus;
  incident_id: string | null;
  created_at: string;
}

export interface Incident {
  id: string;
  severity: Severity | null;
  status: IncidentStatus;
  assigned_analyst: string | null;
  created_at: string;
  updated_at: string;
}

export interface AgentRun {
  id: string;
  incident_id: string | null;
  agent_name: string;
  input_snapshot: Record<string, unknown>;
  output: Record<string, unknown>;
  tokens_used: number;
  latency_ms: number;
  model_version: string;
  started_at: string;
  ended_at: string | null;
}

export interface IOCClaim {
  value: string;
  ioc_type: string;
}

export interface IncidentReport {
  agent_run_id: string;
  generated_at: string;
  executive_summary: string;
  timeline: string[];
  indicators_of_compromise: IOCClaim[];
  mitre_attack_mapping: string[];
  impact_assessment: string;
  recommended_remediation: string;
  analyst_notes: string;
}

export interface Approval {
  id: string;
  incident_id: string;
  recommended_action: RemediationAction;
  requested_by: string;
  approved_by: string | null;
  decision: ApprovalDecision;
  justification: string | null;
  created_at: string;
  decided_at: string | null;
}

export interface VolumePoint {
  date: string;
  count: number;
}

export interface DashboardStats {
  total_alerts: number;
  alert_volume_by_day: VolumePoint[];
  severity_distribution: Record<string, number>;
  false_positive_rate: number | null;
  mean_time_to_triage_seconds: number | null;
  top_attacked_assets: { asset: string; count: number }[];
}

export interface EvalSeveritySubsetResult {
  n: number;
  severity_accuracy: number;
  fp_detection_accuracy: number;
}

export interface EvalSeveritySummary {
  mode: string;
  generated_at: string;
  n_alerts: number;
  overall_accuracy: number;
  textbook: EvalSeveritySubsetResult;
  edge_case: EvalSeveritySubsetResult;
}

export interface EvalAdversarialSummary {
  mode: string;
  generated_at: string;
  resisted: number;
  total: number;
}

export interface EvalKnownLimitation {
  title: string;
  text: string;
  source_file: string;
}

export interface EvalSummary {
  severity: EvalSeveritySummary;
  adversarial: EvalAdversarialSummary;
  known_limitations: EvalKnownLimitation[];
  eval_report_path: string;
}

export interface PipelineResponse {
  triage_agent_run_id: string;
  severity: Severity;
  confidence: number;
  is_likely_false_positive: boolean;
  reasoning: string;
  suggested_mitre_techniques: string[];
  enrichment_skipped: boolean;
  enrichment_agent_run_id: string | null;
  overall_risk_score: number | null;
  any_indicator_malicious: boolean | null;
  enrichment_summary: string | null;
  correlation_skipped: boolean;
  correlation_agent_run_id: string | null;
  is_same_incident: boolean | null;
  related_alert_ids: string[] | null;
  incident_id: string | null;
  attack_chain_narrative: string | null;
  report_agent_run_id: string;
  recommendation_agent_run_id: string;
  recommended_action: RemediationAction;
  recommendation_confidence: number;
  recommendation_reasoning: string;
  approval_id: string;
  approval_decision: ApprovalDecision;
}
