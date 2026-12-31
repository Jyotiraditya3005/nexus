"use client";

import { useState } from "react";
import { ConditionBuilder } from "@/components/ConditionBuilder";
import { SimulationResult } from "@/components/SimulationResult";
import { ErrorNote, Page, Panel, Pending, Pill, Table } from "@/components/ui";
import { send } from "@/lib/api";
import { describe, emptyDraft, toConditions, type Draft } from "@/lib/conditions";
import { ago } from "@/lib/format";
import { useAction, useApi, useSession } from "@/lib/session";
import type { Conflict, Policy, PolicyVersion, Simulation } from "@/lib/types";

export default function PoliciesPage() {
  const { can } = useSession();
  const manage = can("policies:manage");
  const policies = useApi<Policy[]>("/api/policies");
  const conflicts = useApi<Conflict[]>("/api/policies/conflicts");
  const versions = useApi<PolicyVersion[]>("/api/policies/versions");
  const { error, run } = useAction();
  const reload = () => { policies.reload(); conflicts.reload(); versions.reload(); };
  const roles = [...new Set(policies.data?.map((p) => p.role))];

  return (
    <Page title="Policies" desc="Rules are tried in priority order, lowest number first. At equal priority the stricter rule wins. If nothing matches, the call is denied.">
      <Builder manage={manage} onSaved={reload} />
      <ErrorNote>{error}</ErrorNote>
      {!!conflicts.data?.length && (
        <Panel title="Conflicts">
          <ul>{conflicts.data.map((c, i) => <li key={i} className="flex gap-3 border-b border-lineSoft px-3.5 py-2 text-xs"><Pill value={c.type} /><span>{c.message}</span></li>)}</ul>
        </Panel>
      )}
      <Pending error={policies.error} loading={policies.loading} />
      {policies.data?.length === 0 && <Panel><p className="p-6 text-center text-xs text-inkFaint">No policies yet, so every call is denied.</p></Panel>}
      {roles.map((role) => (
        <Panel key={role} title={role}>
          <Table label={`Policies for ${role}`} head={["Order", "Name", "Applies to", "Effect", "Conditions", "Limits", ""]}>
            {policies.data!.filter((p) => p.role === role).map((p) => (
              <tr key={p.id} className={p.enabled ? "" : "opacity-50"}>
                <td>{p.priority}</td><td>{p.name}</td><td>{p.server_name}.{p.tool_pattern}</td><td><Pill value={p.effect} /></td>
                <td className="max-w-64 break-words text-inkDim">{describe(p.conditions).map((c) => <div key={c}>{c}</div>)}{Object.keys(p.conditions).length === 0 && "—"}</td>
                <td>{[p.rate_limit_per_min && `${p.rate_limit_per_min}/min`, p.budget_per_day && `${p.budget_per_day}/day`].filter(Boolean).join(", ") || "—"}</td>
                <td className="whitespace-nowrap">{manage && (
                  <span className="flex gap-2">
                    <button className="btn py-1" onClick={() => void run(() => send("PATCH", `/api/policies/${p.id}`, { enabled: !p.enabled })).then(reload)}>{p.enabled ? "Disable" : "Enable"}</button>
                    <button className="btn py-1" onClick={() => { if (confirm(`Remove '${p.name}'?`)) void run(() => send("DELETE", `/api/policies/${p.id}`)).then(reload); }}>Remove</button>
                  </span>
                )}</td>
              </tr>
            ))}
          </Table>
        </Panel>
      ))}
      <Panel title="History">
        <Table label="Policy history" head={["Version", "Change", "By", "When", "Rules", ""]} empty={versions.data?.length ? null : versions.error ?? "No changes yet."}>
          {versions.data?.map((v, i) => (
            <tr key={v.version}>
              <td>{v.version}</td><td>{v.comment}</td><td>{v.changed_by}</td><td>{ago(v.created_at)}</td><td>{v.rules}</td>
              <td>{manage && i > 0 && <button className="btn py-1" onClick={() => { if (confirm(`Restore the ${v.rules} rules of version ${v.version}?`)) void run(() => send("POST", `/api/policies/versions/${v.version}/rollback`)).then(reload); }}>Restore</button>}</td>
            </tr>
          ))}
        </Table>
      </Panel>
    </Page>
  );
}

function Builder({ manage, onSaved }: { manage: boolean; onSaved: () => void }) {
  const blank = { name: "", role: "", server_name: "", tool_pattern: "", effect: "allow", rate: "", budget: "", priority: "100" };
  const [f, setF] = useState(blank);
  const [conditions, setConditions] = useState<Draft>(emptyDraft);
  const [report, setReport] = useState<Simulation | null>(null);
  const { busy, error, run } = useAction();
  const bind = (k: keyof typeof blank) => ({
    className: "field", value: f[k],
    onChange: (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => { setF({ ...f, [k]: e.target.value }); setReport(null); },
  });
  const body = () => ({
    name: f.name, role: f.role, server_name: f.server_name, tool_pattern: f.tool_pattern, effect: f.effect, priority: Number(f.priority),
    rate_limit_per_min: f.rate ? Number(f.rate) : null, budget_per_day: f.budget ? Number(f.budget) : null, conditions: toConditions(conditions),
  });
  return (
    <Panel title={manage ? "Add a policy" : "Simulate a policy"}>
      <form className="p-3.5" onSubmit={(e) => { e.preventDefault(); void run(async () => { setReport(await send<Simulation>("POST", "/api/policies/simulate", { add: [body()] })); }); }}>
        <div className="grid gap-3.5 sm:grid-cols-2 lg:grid-cols-4">
          <label className="label">Name<input required placeholder="analyst-read" {...bind("name")} /></label>
          <label className="label">Agent role<input required placeholder="data_analyst" {...bind("role")} /></label>
          <label className="label">Server<input required placeholder="postgres or *" {...bind("server_name")} /></label>
          <label className="label">Tool<input required placeholder="query or get_*" {...bind("tool_pattern")} /></label>
          <label className="label">Effect<select {...bind("effect")}><option value="allow">allow</option><option value="require_approval">require approval</option><option value="deny">deny</option></select></label>
          <label className="label">Order (lowest first)<input inputMode="numeric" required {...bind("priority")} /></label>
          <label className="label">Calls per minute, per agent<input inputMode="numeric" {...bind("rate")} /></label>
          <label className="label">Calls per day, per agent<input inputMode="numeric" {...bind("budget")} /></label>
        </div>
        <ConditionBuilder value={conditions} onChange={(c) => { setConditions(c); setReport(null); }} />
        <ErrorNote>{error}</ErrorNote>
        <div className="mt-3.5 flex gap-2">
          <button className="btn" disabled={busy}>Simulate</button>
          {manage && <button type="button" className="btn btn-primary" disabled={busy} onClick={(e) => { if (e.currentTarget.form!.reportValidity()) void run(async () => { await send("POST", "/api/policies", body()); setF(blank); setConditions(emptyDraft); setReport(null); onSaved(); }); }}>Save policy</button>}
        </div>
        {report && <SimulationResult report={report} />}
      </form>
    </Panel>
  );
}
