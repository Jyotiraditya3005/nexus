"use client";

import { useState } from "react";
import { ErrorNote, Page, Panel, Pending, Pill, Table } from "@/components/ui";
import { send } from "@/lib/api";
import { ago, ms } from "@/lib/format";
import { useAction, useApi, useSession } from "@/lib/session";
import type { Server, Tool } from "@/lib/types";

interface TemplateInfo {
  name: string; description: string; environment: string; shared_available: boolean;
  settings: { name: string; label: string; required: boolean; secret: boolean }[];
}
interface Catalog { registration_enabled: boolean; templates: TemplateInfo[] }
const TOKEN_FIELD = { name: "TOKEN", label: "Bearer token (optional)", required: false, secret: true };

export default function RegistryPage() {
  const { can } = useSession();
  const servers = useApi<Server[]>("/api/mcp/servers");
  const tools = useApi<Tool[]>("/api/mcp/tools");
  return (
    <Page title="MCP registry" desc="Connected servers and the tools they offer. A tool whose definition changes is blocked until someone reviews it.">
      {can("servers:manage") && <Register onDone={servers.reload} />}
      <Pending error={servers.error ?? tools.error} loading={servers.loading} />
      {servers.data?.length === 0 && <Panel><p className="p-6 text-center text-xs text-inkFaint">No servers registered yet.</p></Panel>}
      {servers.data?.map((s) => (
        <ServerPanel key={s.id} server={s} tools={tools.data?.filter((t) => t.server_id === s.id) ?? []} manage={can("servers:manage")} reload={() => { servers.reload(); tools.reload(); }} />
      ))}
    </Page>
  );
}

function ServerPanel({ server, tools, manage, reload }: { server: Server; tools: Tool[]; manage: boolean; reload: () => void }) {
  const { busy, error, run } = useAction();
  const url = `/api/mcp/servers/${server.id}`;
  const act = (work: () => Promise<unknown>) => void run(work).then(reload);
  return (
    <Panel
      title={<span className="flex flex-wrap items-center gap-2">{server.name}<Pill value={server.status} /><Pill value={server.environment} />{server.sensitive && <Pill value="sensitive" />}</span>}
      action={manage && (
        <span className="flex flex-wrap gap-2">
          {server.enabled && <button className="btn py-1" disabled={busy} onClick={() => act(() => send("POST", `${url}/reconnect`))}>Reconnect</button>}
          <button className="btn py-1" disabled={busy} onClick={() => act(() => send("PATCH", url, { enabled: !server.enabled }))}>{server.enabled ? "Disable" : "Enable"}</button>
          <button className="btn py-1" disabled={busy} onClick={() => { if (confirm(`Remove ${server.name}? Its tools stop working immediately.`)) act(() => send("DELETE", url)); }}>Remove</button>
        </span>
      )}
    >
      <p className="px-3.5 py-2.5 text-xs text-inkDim">
        {server.description} · {server.transport}{server.own_credentials && " · own credentials"} · checked {ago(server.last_health_check)}{server.latency_ms != null && ` · ${ms(server.latency_ms)}`}
      </p>
      {(error || server.last_error) && <div className="px-3.5"><ErrorNote>{error ?? server.last_error}</ErrorNote></div>}
      <Table label={`Tools of ${server.name}`} head={["Tool", "Description", "Operation", "Risk", ""]} empty={tools.length ? null : "No tools discovered."}>
        {tools.map((t) => (
          <tr key={t.id} className={t.available ? "" : "opacity-50"}>
            <td className="text-white">{t.name}</td>
            <td className="min-w-52">{t.description || "—"}</td>
            <td><Pill value={t.operation} /></td>
            <td className="whitespace-nowrap"><Pill value={t.risk_level} /> {t.risk_score}</td>
            <td>
              {!t.available && "no longer offered"}
              {t.quarantined && (manage && !t.quarantine_reason?.includes("cannot be used")
                ? <button className="btn btn-danger py-1" onClick={() => { if (confirm(`Allow ${t.name}? It was blocked because ${t.quarantine_reason}. Its description is now:\n\n${t.description}`)) act(() => send("POST", `${url}/tools/${t.id}/accept`)); }}>Blocked: review</button>
                : <Pill value="blocked" />)}
              {t.quarantined && <div className="mt-1 max-w-64 text-danger">{t.quarantine_reason}</div>}
            </td>
          </tr>
        ))}
      </Table>
    </Panel>
  );
}

function Register({ onDone }: { onDone: () => void }) {
  const { data } = useApi<Catalog>("/api/mcp/templates");
  const { busy, error, run } = useAction();
  const [mode, setMode] = useState<"template" | "url">("template");
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [source, setSource] = useState("");
  const [config, setConfig] = useState<Record<string, string>>({});
  const [own, setOwn] = useState(false);
  const [environment, setEnvironment] = useState("");
  if (!data) return null;
  if (!data.registration_enabled) return <p className="mb-4 text-xs text-inkFaint">Adding servers is turned off on this deployment (NEXUS_ALLOW_DYNAMIC_SERVERS).</p>;
  const template = data.templates.find((t) => t.name === source) ?? data.templates[0];
  const settings = mode === "url" ? [TOKEN_FIELD] : template?.settings ?? [];
  const useOwn = mode === "url" || own || !template?.shared_available;
  const submit = () => run(async () => {
    const from = mode === "template" ? { template: template?.name } : { url: source };
    await send("POST", "/api/mcp/servers", { name, description: description || (mode === "template" ? template?.description : ""), environment: environment || null, ...from,
      config: useOwn && Object.values(config).some(Boolean) ? Object.fromEntries(Object.entries(config).filter(([, v]) => v)) : null });
    setConfig({});
    setName("");
    setDescription("");
    onDone();
  });
  return (
    <Panel title="Add a server">
      <form className="grid gap-3.5 p-3.5 sm:grid-cols-2 lg:grid-cols-3" onSubmit={(e) => { e.preventDefault(); void submit(); }}>
        <label className="label">Source
          <select className="field" value={mode} onChange={(e) => { setMode(e.target.value as typeof mode); setSource(""); setConfig({}); }}>
            <option value="template">From the trusted catalog</option><option value="url">Remote server (URL)</option>
          </select>
        </label>
        {mode === "template" ? (
          <label className="label">Template<select className="field" value={template?.name} onChange={(e) => { setSource(e.target.value); setConfig({}); }}>{data.templates.map((t) => <option key={t.name}>{t.name}</option>)}</select></label>
        ) : (
          <label className="label">URL<input className="field" required type="url" placeholder="https://mcp.example.com/mcp" value={source} onChange={(e) => setSource(e.target.value)} /></label>
        )}
        <label className="label">Name<input className="field" required placeholder="billing-db" value={name} onChange={(e) => setName(e.target.value)} /></label>
        <label className="label">Environment
          <select className="field" value={environment} onChange={(e) => setEnvironment(e.target.value)}><option value="">Default</option><option>development</option><option>production</option></select>
        </label>
        <label className="label">Description<input className="field" value={description} onChange={(e) => setDescription(e.target.value)} /></label>
        {mode === "template" && settings.length > 0 && template?.shared_available && (
          <label className="flex items-center gap-2 text-xs text-inkDim sm:col-span-2 lg:col-span-3">
            <input type="checkbox" checked={own} onChange={(e) => setOwn(e.target.checked)} />
            Use this organization&apos;s own credentials instead of the deployment&apos;s
          </label>
        )}
        {useOwn && settings.map((f) => (
          <label key={f.name} className="label">{f.label}{f.required && " *"}
            <input className="field" type={f.secret ? "password" : "text"} autoComplete="off" required={f.required} value={config[f.name] ?? ""} onChange={(e) => setConfig({ ...config, [f.name]: e.target.value })} />
          </label>
        ))}
        {useOwn && settings.length > 0 && <p className="text-xs text-inkFaint sm:col-span-2 lg:col-span-3">Stored encrypted, and never shown again.</p>}
        <div className="sm:col-span-2 lg:col-span-3">
          <ErrorNote>{error}</ErrorNote>
          <button className="btn btn-primary" disabled={busy}>{busy ? "Connecting…" : "Connect"}</button>
        </div>
      </form>
    </Panel>
  );
}
