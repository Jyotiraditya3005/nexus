// The path one execution took, derived only from its audit events.
import type { AuditEvent, Execution } from "./types";

export type StageState = "idle" | "active" | "done" | "blocked" | "waiting";
export interface Stage { id: string; label: string; sub?: string; state: StageState; at?: string }

export function stagesOf(ex: Execution, events: AuditEvent[]): Stage[] {
  const find = (...types: string[]) => events.find((e) => types.includes(e.event_type));
  const requested = find("tool.requested");
  const verdict = find("policy.allowed", "approval.requested", "policy.denied", "tool.rejected");
  const refusedLater = events.find((e) => e.event_type === "policy.denied" && e.detail.stage === "revalidation");
  // A call that became riskier after approval is asked about again. Only the latest round matters.
  const asked = events.findLast((e) => e.event_type === "approval.requested");
  const closed = find("approval.denied", "approval.expired", "approval.cancelled");
  const votes = events.filter((e) => e.event_type === "approval.approved" && (!asked || e.seq > asked.seq));
  const started = find("tool.started");
  const ended = find("tool.completed", "tool.failed", "tool.interrupted");
  const refused = verdict?.event_type === "policy.denied" || verdict?.event_type === "tool.rejected";

  const stages: Stage[] = [
    { id: "agent", label: ex.agent_name, sub: ex.submitted_by ? `via ${ex.submitted_by}` : ex.source, state: "done", at: requested?.timestamp },
    { id: "policy", label: "Policy", sub: ex.policy_decision?.replaceAll("_", " "), state: !verdict ? "active" : refused ? "blocked" : "done", at: verdict?.timestamp },
    { id: "risk", label: "Risk", sub: ex.risk_score == null ? undefined : `${ex.risk_score} · ${ex.risk_level}`, state: verdict ? "done" : "idle", at: verdict?.timestamp },
  ];
  if (refused) return stages;
  if (asked) {
    const needed = Number(asked.detail.required_approvals ?? 1);
    const approved = votes.length >= needed;
    stages.push({
      id: "approval", label: "Approval", sub: closed ? closed.event_type.split(".")[1] : `${votes.length} of ${needed}`,
      state: closed ? "blocked" : approved ? "done" : "waiting", at: (closed ?? votes.at(-1) ?? asked).timestamp,
    });
    if (refusedLater) stages.push({ id: "revalidate", label: "Recheck", sub: "no longer permitted", state: "blocked", at: refusedLater.timestamp });
    if (closed || refusedLater) return stages;
  }
  const failed = ended && ended.event_type !== "tool.completed";
  const callState: StageState = ended ? (failed ? "blocked" : "done") : started ? "active" : "idle";
  stages.push(
    { id: "server", label: ex.server_name, sub: "MCP server", state: started ? "done" : "idle", at: started?.timestamp },
    { id: "tool", label: ex.tool_name, sub: ex.duration_ms == null ? undefined : `${ex.duration_ms.toFixed(1)} ms`, state: callState, at: ended?.timestamp ?? started?.timestamp },
    { id: "result", label: ex.status === "interrupted" ? "Unknown" : failed ? "Error" : "Result", state: ended ? callState : "idle", at: ended?.timestamp },
  );
  return stages;
}
