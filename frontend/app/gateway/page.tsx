"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { Topology } from "@/components/Topology";
import { ErrorNote, Json, Page, Panel, Pending, Pill, RiskFactors, Table } from "@/components/ui";
import { send } from "@/lib/api";
import { dateTime, ms, time, words } from "@/lib/format";
import { fieldsOf, toArguments, type FormField } from "@/lib/schema";
import { useAction, useApi, useSession } from "@/lib/session";
import type { Agent, AuditEvent, Execution, Server, Tool } from "@/lib/types";

export default function GatewayPage() {
  return <Suspense fallback={null}><Gateway /></Suspense>;
}

const PAGE = 25;
const STATUSES = ["success", "failed", "denied", "awaiting_approval", "approved", "running", "expired", "cancelled", "interrupted"];

function Gateway() {
  const { can } = useSession();
  const router = useRouter();
  const selected = useSearchParams().get("execution");
  const [status, setStatus] = useState("");
  const [page, setPage] = useState(0);
  const query = new URLSearchParams({ limit: String(PAGE), offset: String(page * PAGE), ...(status ? { status } : {}) });
  const { data, error, loading } = useApi<{ items: Execution[]; total: number }>(`/api/executions?${query}`);
  const select = (id: string) => router.replace(`/gateway/?execution=${id}`, { scroll: false });

  return (
    <Page title="Gateway" desc="Every tool call, and the path it took through policy, risk, approval and execution.">
      {can("playground:use") && <Playground onDone={select} />}
      {selected && <Detail id={selected} />}
      <Panel
        title="Executions"
        action={
          <select aria-label="Filter by status" className="field w-auto py-1" value={status} onChange={(e) => { setStatus(e.target.value); setPage(0); }}>
            <option value="">All statuses</option>
            {STATUSES.map((s) => <option key={s} value={s}>{words(s)}</option>)}
          </select>
        }
      >
        <Pending error={error} loading={loading} />
        {data && (
          <>
            <Table label="Executions" head={["Time", "Agent", "Tool", "Status", "Risk", "Gateway", "Upstream"]} empty={data.items.length ? null : "No executions match."}>
              {data.items.map((e) => (
                <tr key={e.id} aria-current={e.id === selected || undefined}>
                  <td>{time(e.started_at)}</td>
                  <td>{e.agent_name}</td>
                  <td><button className="link text-left" onClick={() => select(e.id)}>{e.server_name}.{e.tool_name}</button></td>
                  <td><Pill value={e.status} /></td>
                  <td>{e.risk_level && <Pill value={e.risk_level} />}</td>
                  <td>{ms(e.gateway_ms)}</td>
                  <td>{ms(e.duration_ms)}</td>
                </tr>
              ))}
            </Table>
            {data.total > PAGE && (
              <div className="flex items-center justify-end gap-3 p-3 text-xs text-inkDim">
                {page * PAGE + 1}–{Math.min(data.total, (page + 1) * PAGE)} of {data.total}
                <button className="btn py-1" disabled={page === 0} onClick={() => setPage(page - 1)}>Newer</button>
                <button className="btn py-1" disabled={(page + 1) * PAGE >= data.total} onClick={() => setPage(page + 1)}>Older</button>
              </div>
            )}
          </>
        )}
      </Panel>
    </Page>
  );
}

function Detail({ id }: { id: string }) {
  const { data: ex, error, loading } = useApi<Execution>(`/api/executions/${encodeURIComponent(id)}`);
  const { data: events, error: eventsError } = useApi<AuditEvent[]>(`/api/executions/${encodeURIComponent(id)}/events`);
  if (!ex || !events) return <Panel title="Execution"><Pending error={error ?? eventsError} loading={loading} /></Panel>;
  const start = new Date(events[0]?.timestamp ?? ex.started_at).getTime();
  return (
    <Panel title={`${ex.server_name}.${ex.tool_name}`} action={<span className="flex gap-2"><Pill value={ex.status} />{ex.risk_level && <Pill value={ex.risk_level} />}</span>}>
      <Topology execution={ex} events={events} />
      <div className="grid gap-5 border-t border-line p-3.5 lg:grid-cols-2">
        <div className="min-w-0 space-y-4">
          <dl className="grid grid-cols-[110px_1fr] gap-y-1.5 text-xs">
            <dt className="text-inkFaint">Started</dt><dd>{dateTime(ex.started_at)}</dd>
            <dt className="text-inkFaint">Decision</dt><dd>{ex.policy_reason} (policy version {ex.policy_version})</dd>
            {ex.submitted_by && <><dt className="text-inkFaint">Submitted by</dt><dd>{ex.submitted_by}</dd></>}
            {ex.justification && <><dt className="text-inkFaint">Reason given</dt><dd>{ex.justification}</dd></>}
            <dt className="text-inkFaint">Request id</dt><dd className="break-all">{ex.correlation_id}</dd>
          </dl>
          <div><h3 className="mb-1.5 text-xs text-inkFaint">Risk score {ex.risk_score}</h3><RiskFactors factors={ex.risk_factors} /></div>
          <div>
            <h3 className="mb-1.5 text-xs text-inkFaint">Timeline</h3>
            <ol className="text-xs">
              {events.map((e) => (
                <li key={e.id} className="flex gap-3 py-0.5">
                  <span className="w-16 shrink-0 text-right text-inkFaint">+{ms(new Date(e.timestamp).getTime() - start)}</span>
                  <span>{e.event_type}{e.actor_type === "user" && <span className="text-inkDim"> by {e.actor_name}</span>}</span>
                </li>
              ))}
            </ol>
          </div>
        </div>
        <div className="min-w-0 space-y-4">
          {ex.status === "awaiting_approval" && <p className="text-xs text-warn">Waiting for a decision on the <Link className="link" href="/approvals/">Approvals</Link> page.</p>}
          <ErrorNote>{ex.error}</ErrorNote>
          <div><h3 className="mb-1.5 text-xs text-inkFaint">Arguments</h3><Json value={ex.arguments ?? "erased by the retention policy"} /></div>
          {ex.result != null && <div><h3 className="mb-1.5 text-xs text-inkFaint">Result</h3><Json value={ex.result} /></div>}
        </div>
      </div>
    </Panel>
  );
}

function Playground({ onDone }: { onDone: (id: string) => void }) {
  const agents = useApi<Agent[]>("/api/agents");
  const servers = useApi<Server[]>("/api/mcp/servers");
  const tools = useApi<Tool[]>("/api/mcp/tools");
  const { busy, error, run } = useAction();
  const [agentId, setAgent] = useState("");
  const [serverId, setServer] = useState("");
  const [toolId, setTool] = useState("");
  const [values, setValues] = useState<Record<string, string>>({});
  const [why, setWhy] = useState("");

  const active = agents.data?.filter((a) => a.active) ?? [];
  const agent = active.find((a) => a.id === agentId) ?? active[0];
  const server = servers.data?.find((s) => s.id === serverId) ?? servers.data?.[0];
  const options = tools.data?.filter((t) => t.server_id === server?.id && t.available) ?? [];
  const tool = options.find((t) => t.id === toolId) ?? options[0];
  const fields = fieldsOf(tool?.input_schema);
  const loadError = agents.error ?? servers.error ?? tools.error;

  const submit = () => run(async () => {
    if (!agent || !server || !tool) throw new Error("Choose an agent, a server and a tool.");
    const ex = await send<Execution>("POST", "/api/playground/execute", {
      agent_id: agent.id, server_name: server.name, tool_name: tool.name, arguments: toArguments(fields, values), justification: why || null,
    });
    onDone(ex.id);
  });

  return (
    <Panel title="Try a call">
      <form className="grid gap-3.5 p-3.5" onSubmit={(e) => { e.preventDefault(); void submit(); }}>
        <p className="text-xs text-inkDim">This makes a real call under the agent&apos;s policies, recorded with your name.</p>
        <div className="grid gap-3.5 sm:grid-cols-3">
          <label className="label">Agent
            <select className="field" value={agent?.id ?? ""} onChange={(e) => setAgent(e.target.value)}>{active.map((a) => <option key={a.id} value={a.id}>{a.name} ({a.role})</option>)}</select>
          </label>
          <label className="label">Server
            <select className="field" value={server?.id ?? ""} onChange={(e) => { setServer(e.target.value); setTool(""); setValues({}); }}>{servers.data?.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}</select>
          </label>
          <label className="label">Tool
            <select className="field" value={tool?.id ?? ""} onChange={(e) => { setTool(e.target.value); setValues({}); }}>{options.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}</select>
          </label>
        </div>
        {tool && <p className="flex flex-wrap items-center gap-2 text-xs text-inkDim"><Pill value={tool.risk_level} />{tool.description}</p>}
        <div className="grid gap-3.5 sm:grid-cols-2">
          {fields.map((f) => (
            <label key={`${tool?.id}-${f.name}`} className="label">
              <span>{f.name}{f.required && <span className="text-warn"> *</span>}</span>
              <Input field={f} value={values[f.name] ?? f.initial} onChange={(v) => setValues((old) => ({ ...old, [f.name]: v }))} />
            </label>
          ))}
          <label className="label">Reason (shown to approvers)<input className="field" maxLength={1000} value={why} onChange={(e) => setWhy(e.target.value)} /></label>
        </div>
        <ErrorNote>{error ?? loadError}</ErrorNote>
        <div><button className="btn btn-primary" disabled={busy || !tool}>{busy ? "Calling…" : "Call tool"}</button></div>
      </form>
    </Panel>
  );
}

function Input({ field, value, onChange }: { field: FormField; value: string; onChange: (v: string) => void }) {
  if (field.kind === "select" || field.kind === "boolean") {
    const options = field.kind === "boolean" ? ["true", "false"] : (field.options ?? []).map(String);
    return <select className="field" value={value} onChange={(e) => onChange(e.target.value)}><option value="" />{options.map((o) => <option key={o}>{o}</option>)}</select>;
  }
  if (field.kind === "json" || field.name === "sql" || field.name === "body") {
    return <textarea className="field" rows={2} value={value} onChange={(e) => onChange(e.target.value)} />;
  }
  return <input className="field" inputMode={field.kind === "text" ? undefined : "decimal"} value={value} onChange={(e) => onChange(e.target.value)} />;
}
