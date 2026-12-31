"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { Secret } from "@/components/Secret";
import { ErrorNote, Page, Panel, Pending, Pill, Stat, Table } from "@/components/ui";
import { apiBase, send } from "@/lib/api";
import { ago, time } from "@/lib/format";
import { useAction, useApi, useSession } from "@/lib/session";
import type { Agent, Credential, Execution, Policy } from "@/lib/types";

export default function AgentsPage() {
  return <Suspense fallback={null}><Agents /></Suspense>;
}

function Agents() {
  const { can } = useSession();
  const selected = useSearchParams().get("agent");
  const { data, error, loading, reload } = useApi<Agent[]>("/api/agents");
  const agent = data?.find((a) => a.id === selected);
  if (agent) return <Detail agent={agent} reload={reload} />;
  return (
    <Page title="Agents" desc="Each agent has its own identity, role and API keys. The role decides which policies apply.">
      {can("agents:manage") && <Create onDone={reload} />}
      <Pending error={error} loading={loading} />
      {data && (
        <Panel>
          <Table label="Agents" head={["Agent", "Role", "State", "Calls", "Succeeded", "Denied"]} empty={data.length ? null : "No agents yet."}>
            {data.map((a) => (
              <tr key={a.id}>
                <td><Link className="link" href={`/agents/?agent=${a.id}`}>{a.name}</Link><div className="mt-0.5 text-inkFaint">{a.description}</div></td>
                <td>{a.role}</td><td><Pill value={a.active ? "active" : "inactive"} /></td>
                <td>{a.calls}</td><td>{a.succeeded}</td><td>{a.denied}</td>
              </tr>
            ))}
          </Table>
        </Panel>
      )}
    </Page>
  );
}

function Create({ onDone }: { onDone: () => void }) {
  const { busy, error, run } = useAction();
  const [form, setForm] = useState({ name: "", role: "", description: "" });
  const [key, setKey] = useState<string | null>(null);
  const field = (k: keyof typeof form) => ({ className: "field", value: form[k], onChange: (e: React.ChangeEvent<HTMLInputElement>) => setForm({ ...form, [k]: e.target.value }) });
  return (
    <Panel title="Add an agent">
      <form className="p-3.5" onSubmit={(e) => { e.preventDefault(); void run(async () => {
        setKey((await send<{ api_key: string }>("POST", "/api/agents", form)).api_key);
        setForm({ name: "", role: "", description: "" });
        onDone();
      }); }}>
        <div className="grid gap-3.5 sm:grid-cols-3">
          <label className="label">Name<input required placeholder="billing-agent" {...field("name")} /></label>
          <label className="label">Role<input required placeholder="data_analyst" {...field("role")} /></label>
          <label className="label">Description<input {...field("description")} /></label>
        </div>
        <ErrorNote>{error}</ErrorNote>
        {key && <Secret value={key} onClose={() => setKey(null)} />}
        <button className="btn btn-primary mt-3.5" disabled={busy}>Create agent</button>
      </form>
    </Panel>
  );
}

function Detail({ agent, reload }: { agent: Agent; reload: () => void }) {
  const { can } = useSession();
  const manage = can("agents:manage");
  const url = `/api/agents/${agent.id}`;
  const keys = useApi<Credential[]>(`${url}/credentials`);
  const policies = useApi<Policy[]>("/api/policies");
  const history = useApi<{ items: Execution[] }>(`/api/executions?limit=10&agent_id=${agent.id}`);
  const { busy, error, run } = useAction();
  const [key, setKey] = useState<string | null>(null);
  const [days, setDays] = useState("90");
  const [scopes, setScopes] = useState("");
  const mine = policies.data?.filter((p) => p.role === agent.role) ?? [];

  const issue = (revokeOthers: boolean) => run(async () => {
    const r = await send<{ api_key: string }>("POST", `${url}/credentials`, {
      expires_in_days: days ? Number(days) : null, revoke_others: revokeOthers, scopes: scopes.split(",").map((s) => s.trim()).filter(Boolean),
    });
    setKey(r.api_key);
    keys.reload();
  });
  const state = (c: Credential) => (c.revoked_at ? "revoked" : c.expires_at && new Date(c.expires_at) <= new Date() ? "expired" : "active");

  return (
    <Page title={agent.name} desc={agent.description} action={manage && (
      <button className={`btn ${agent.active ? "btn-danger" : ""}`} disabled={busy} onClick={() => void run(() => send("PATCH", url, { active: !agent.active })).then(reload)}>{agent.active ? "Deactivate" : "Activate"}</button>
    )}>
      <Link className="link mb-4 inline-block text-xs" href="/agents/">← All agents</Link>
      <ErrorNote>{error}</ErrorNote>
      <div className="mb-4 grid grid-cols-2 gap-3.5 lg:grid-cols-4">
        <Stat label="Role" value={<span className="font-mono text-base">{agent.role}</span>} /><Stat label="Calls" value={agent.calls} />
        <Stat label="Succeeded" value={agent.succeeded} /><Stat label="Denied" value={agent.denied} />
      </div>
      <Panel title="API keys">
        {manage && (
          <div className="border-b border-line p-3.5">
            <div className="grid items-end gap-3.5 sm:grid-cols-[140px_1fr_auto_auto]">
              <label className="label">Expires after (days)<input className="field" inputMode="numeric" value={days} onChange={(e) => setDays(e.target.value)} /></label>
              <label className="label">Limit to tools (optional)<input className="field" placeholder="github.search_*, docs.*" value={scopes} onChange={(e) => setScopes(e.target.value)} /></label>
              <button className="btn" disabled={busy} onClick={() => void issue(false)}>Add key</button>
              <button className="btn" disabled={busy} onClick={() => { if (confirm("Replace all keys? The current ones stop working immediately.")) void issue(true); }}>Rotate</button>
            </div>
            {key && <Secret value={key} onClose={() => setKey(null)} />}
          </div>
        )}
        <Pending error={keys.error} loading={keys.loading} />
        {keys.data && (
          <Table label="API keys" head={["Key", "State", "Scopes", "Created", "Last used", "Expires", ""]} empty={keys.data.length ? null : "No keys."}>
            {keys.data.map((c) => (
              <tr key={c.id}>
                <td>{c.key_prefix}…</td><td><Pill value={state(c)} /></td><td>{c.scopes.join(", ") || "all permitted tools"}</td>
                <td>{ago(c.created_at)}</td><td>{ago(c.last_used_at)}</td><td>{c.expires_at ? ago(c.expires_at) : "never"}</td>
                <td>{manage && state(c) === "active" && <button className="btn py-1" onClick={() => { if (confirm("Revoke this key now?")) void run(() => send("DELETE", `${url}/credentials/${c.id}`)).then(keys.reload); }}>Revoke</button>}</td>
              </tr>
            ))}
          </Table>
        )}
      </Panel>
      <Panel title="Connect an MCP client">
        <p className="p-3.5 text-xs leading-relaxed text-inkDim">
          Point any MCP client that supports Streamable HTTP at <code className="text-ink">{apiBase() || (typeof window === "undefined" ? "" : window.location.origin)}/mcp</code> and send one of the keys above as <code className="text-ink">Authorization: Bearer …</code>. It will see only the tools this agent may use.
        </p>
      </Panel>
      <Panel title="Policies for this role">
        <Table label="Policies" head={["Policy", "Applies to", "Effect", "Limits"]} empty={mine.length ? null : "None, so every call is denied."}>
          {mine.map((p) => (
            <tr key={p.id}><td>{p.name}</td><td>{p.server_name}.{p.tool_pattern}</td><td><Pill value={p.effect} /></td><td>{[p.rate_limit_per_min && `${p.rate_limit_per_min}/min`, p.budget_per_day && `${p.budget_per_day}/day`].filter(Boolean).join(", ") || "—"}</td></tr>
          ))}
        </Table>
      </Panel>
      <Panel title="Recent calls">
        <Table label="Recent calls" head={["Time", "Tool", "Status"]} empty={history.data?.items.length ? null : history.error ?? "No calls yet."}>
          {history.data?.items.map((e) => <tr key={e.id}><td>{time(e.started_at)}</td><td><Link className="link" href={`/gateway/?execution=${e.id}`}>{e.server_name}.{e.tool_name}</Link></td><td><Pill value={e.status} /></td></tr>)}
        </Table>
      </Panel>
    </Page>
  );
}
