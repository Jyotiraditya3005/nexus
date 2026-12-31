"use client";

import Link from "next/link";
import { useState } from "react";
import { Empty, ErrorNote, Json, Page, Panel, Pending, Pill, RiskFactors, Table } from "@/components/ui";
import { send } from "@/lib/api";
import { ago, time } from "@/lib/format";
import { useAction, useApi, useSession } from "@/lib/session";
import type { Approval } from "@/lib/types";

export default function ApprovalsPage() {
  const { data, error, loading, reload } = useApi<Approval[]>("/api/approvals");
  const pending = data?.filter((a) => a.status === "pending") ?? [];
  const resolved = data?.filter((a) => a.status !== "pending").slice(0, 25) ?? [];
  return (
    <Page title="Approvals" desc="Risky calls wait here. Everything is checked again after you approve, so an approval cannot outlive the permission behind it.">
      <Pending error={error} loading={loading} />
      {data && (
        <>
          {pending.length === 0 && <Panel><Empty>Nothing is waiting for a decision.</Empty></Panel>}
          {pending.map((a) => <Request key={a.id} approval={a} reload={reload} />)}
          <Panel title="Recently resolved">
            <Table label="Resolved approvals" head={["Time", "Agent", "Tool", "Outcome", "Reviewers"]} empty={resolved.length ? null : "Nothing yet."}>
              {resolved.map((a) => (
                <tr key={a.id}>
                  <td>{time(a.resolved_at)}</td><td>{a.agent_name}</td>
                  <td><Link className="link" href={`/gateway/?execution=${a.execution_id}`}>{a.server_name}.{a.tool_name}</Link></td>
                  <td><Pill value={a.status} /></td><td>{a.votes.map((v) => v.reviewer).join(", ") || "—"}</td>
                </tr>
              ))}
            </Table>
          </Panel>
        </>
      )}
    </Page>
  );
}

function Request({ approval: a, reload }: { approval: Approval; reload: () => void }) {
  const { me, can } = useSession();
  const { busy, error, run } = useAction();
  const [reason, setReason] = useState("");
  const voted = a.votes.some((v) => v.reviewer === me?.name);
  const own = a.submitted_by === me?.name;
  const decide = (approve: boolean) => void run(() => send("POST", `/api/approvals/${a.id}/decide`, { approve, reason: reason || null })).then(reload);
  return (
    <Panel title={<span className="flex flex-wrap items-center gap-2">{a.agent_name} → {a.server_name}.{a.tool_name}<Pill value={a.risk_level} /></span>} action={<span className="text-xs text-inkDim">expires {ago(a.expires_at)}</span>}>
      <div className="grid gap-4 p-3.5 lg:grid-cols-[1fr_280px]">
        <div className="min-w-0">
          <Json value={a.arguments} />
          <p className="mt-2 text-xs text-inkDim">{a.justification ? `Reason given: ${a.justification}` : "The agent gave no reason."}{a.submitted_by && ` Submitted by ${a.submitted_by}.`}</p>
        </div>
        <div><p className="mb-1 text-xs text-inkFaint">Risk score {a.risk_score}</p><RiskFactors factors={a.risk_factors} /></div>
      </div>
      <div className="border-t border-line p-3.5">
        {a.round > 1 && <p className="mb-2 text-xs text-warn">This was approved before, but has since become riskier, so it needs a fresh decision.</p>}
        {a.required_approvals > 1 && <p className="mb-2 text-xs text-inkDim">Needs {a.required_approvals} people. Approved so far: {a.votes.map((v) => v.reviewer).join(", ") || "nobody"}.</p>}
        {!can("approvals:decide") ? <p className="text-xs text-inkFaint">Your role can view but not decide.</p>
          : own ? <p className="text-xs text-inkFaint">You submitted this call, so someone else must decide it.</p>
          : voted ? <p className="text-xs text-inkFaint">You approved this. Waiting for another person.</p>
          : (
            <div className="flex flex-wrap items-end gap-2">
              <label className="label min-w-56 flex-1">{a.risk_level === "critical" ? "Reason (required)" : "Reason (required to deny)"}<input className="field" maxLength={1000} value={reason} onChange={(e) => setReason(e.target.value)} /></label>
              <button className="btn btn-primary" disabled={busy || (a.risk_level === "critical" && !reason.trim())} onClick={() => decide(true)}>Approve</button>
              <button className="btn btn-danger" disabled={busy || !reason.trim()} onClick={() => decide(false)}>Deny</button>
            </div>
          )}
        <ErrorNote>{error}</ErrorNote>
      </div>
    </Panel>
  );
}
