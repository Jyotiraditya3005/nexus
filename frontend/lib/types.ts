export interface Me {
  kind: string;
  name: string;
  role: string;
  permissions: string[];
  organization: { slug: string; name: string };
}
export interface Org { id: string; slug: string; name: string }
export interface User { id: string; email: string; name: string; role: string; active: boolean }
export interface Agent {
  id: string; name: string; role: string; description: string; active: boolean; created_at: string;
  calls: number; succeeded: number; denied: number;
}
export interface Credential {
  id: string; label: string; key_prefix: string; scopes: string[]; created_at: string;
  expires_at: string | null; revoked_at: string | null; last_used_at: string | null;
}
export interface Server {
  id: string; name: string; description: string; transport: string; template: string | null; environment: string;
  sensitive: boolean; enabled: boolean; own_credentials: boolean; status: string; last_error: string | null; latency_ms: number | null;
  last_health_check: string | null;
}
export interface Tool {
  id: string; server_id: string; name: string; description: string; input_schema: JsonSchema; operation: string;
  risk_level: string; risk_score: number; definition_version: number; quarantined: boolean; quarantine_reason: string | null; available: boolean;
}
export interface JsonSchema {
  type?: string | string[]; properties?: Record<string, JsonSchema>; required?: string[]; description?: string;
  default?: unknown; enum?: unknown[]; anyOf?: JsonSchema[]; title?: string;
}
export type Effect = "allow" | "deny" | "require_approval";
export interface Policy {
  id: string; name: string; role: string; server_name: string; tool_pattern: string; effect: Effect;
  conditions: Record<string, unknown>; rate_limit_per_min: number | null; budget_per_day: number | null;
  priority: number; enabled: boolean;
}
export interface PolicyVersion { version: number; changed_by: string; comment: string; created_at: string; rules: number }
export interface Conflict { type: string; role: string; message: string }
export interface Simulation {
  replayed: number; unchanged: number; stricter: number; looser: number; conflicts: Conflict[];
  changes: { execution_id: string; agent_name: string; server_name: string; tool_name: string; before: string; after: string; reason: string }[];
}
export interface RiskFactor { factor: string; points: number }
export interface Execution {
  id: string; agent_id: string; agent_name: string; server_name: string; tool_name: string;
  arguments: Record<string, unknown> | null; justification: string | null; status: string; source: string;
  submitted_by: string | null; correlation_id: string | null; policy_decision: string | null; policy_reason: string | null;
  policy_version: number | null; operation: string | null; risk_score: number | null; risk_level: string | null;
  risk_factors: RiskFactor[]; result: unknown; error: string | null; started_at: string; finished_at: string | null;
  duration_ms: number | null; gateway_ms: number | null;
}
export interface Approval {
  id: string; execution_id: string; agent_name: string; server_name: string; tool_name: string;
  arguments: Record<string, unknown> | null; justification: string | null; submitted_by: string | null; risk_level: string;
  risk_score: number | null; risk_factors: RiskFactor[]; status: string; required_approvals: number; round: number;
  votes: { reviewer: string; approve: boolean; reason: string | null; created_at: string }[];
  created_at: string; expires_at: string; resolved_at: string | null;
}
export interface AuditEvent {
  id: string; seq: number; event_type: string; actor_type: string; actor_name: string; execution_id: string | null;
  agent_name: string | null; server_name: string | null; tool_name: string | null; detail: Record<string, unknown>;
  timestamp: string; hash: string;
}
export interface Overview {
  calls: number; blocked: number; failed: number; active_agents: number; pending_approvals: number;
  gateway_p95_ms: number | null; upstream_p95_ms: number | null; servers: Record<string, number>;
  by_risk: Record<string, number>; by_outcome: Record<string, number>;
  top_tools: { tool: string; allowed: number; blocked: number }[];
  hourly: { hour: string; allowed: number; blocked: number }[];
}
export interface Incident {
  id: string; agent_id: string; agent_name: string; agent_active: boolean; severity: string; first_seen: string; last_seen: string;
  total_calls: number; signals: Record<string, number>;
  calls: { execution_id: string; at: string; tool: string; status: string; risk_level: string; reason: string | null; signals: string[] }[];
}
export interface Finding {
  id: string; severity: string; category: string; title: string; detail: string; recommendation: string;
  evidence: Record<string, unknown>;
  proposed_change: { action: "update" | "delete"; policy_id: string; changes?: Record<string, unknown> } | null;
}
export interface Analysis {
  summary: string; engine: string; engine_error?: string; comments?: Record<string, string>; findings: Finding[];
}
