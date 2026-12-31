"use client";

import Link from "next/link";
import { useState } from "react";
import { Empty, ErrorNote, Page, Panel, Pending, Pill, Table } from "@/components/ui";
import { send } from "@/lib/api";
import { ago, dateTime, time } from "@/lib/format";
import { useAction, useApi, useSession } from "@/lib/session";
import type { Incident } from "@/lib/types";

export default function IncidentsPage() {
  const [days, setDays] = useState("7");
  const [open, setOpen] = useState<string | null>(null);
  const { data, error, loading, reload } = useApi<{ incidents: Incident[]; truncated: boolean }>(`/api/security/incidents?days=${days}`);
  return (
    <Page title="Incidents" desc="Suspicious calls by the same agent, grouped so you can see the whole story and act on it. An occasional denial is normal and is left out."
      action={<select aria-label="Period" className="field w-auto" value={days} onChange={(e) => setDays(e.target.value)}><option value="1">Last day</option><option value="7">Last 7 days</option><option value="30">Last 30 days</option></select>}>
      <Pending error={error} loading={loading} />
      {data?.truncated && <p className="mb-3 text-xs text-warn">There is more activity than can be shown. Choose a shorter period.</p>}
      {data?.incidents.length === 0 && <Panel><Empty>No incidents in this period.</Empty></Panel>}
      {data?.incidents.map((i) => <Card key={i.id} incident={i} open={open === i.id} toggle={() => setOpen(open === i.id ? null : i.id)} reload={reload} />)}
    </Page>
  );
}

function Card({ incident: i, open, toggle, reload }: { incident: Incident; open: boolean; toggle: () => void; reload: () => void }) {
  const { can } = useSession();
  const { busy, error, run } = useAction();
  const contain = () => {
    if (confirm(`Stop ${i.agent_name}? Its API keys stop working now, and approved calls that have not started will not run.`)) {
      void run(() => send("PATCH", `/api/agents/${i.agent_id}`, { active: false })).then(reload);
    }
  };
  return (
    <Panel title={<span className="flex flex-wrap items-center gap-2"><Pill value={i.severity} />{i.agent_name}{!i.agent_active && <Pill value="agent stopped" />}</span>}
      action={<button className="btn py-1" aria-expanded={open} onClick={toggle}>{open ? "Close" : "Investigate"}</button>}>
      <div className="p-3.5 text-xs text-inkDim">
        <p>{i.total_calls} notable calls, {dateTime(i.first_seen)} to {time(i.last_seen)} ({ago(i.last_seen)})</p>
        <p className="mt-2 flex flex-wrap gap-1.5">{Object.entries(i.signals).map(([s, n]) => <span key={s} className="pill" data-tone="idle">{s} × {n}</span>)}</p>
      </div>
      {open && (
        <div className="border-t border-line">
          <div className="flex flex-wrap gap-2 p-3.5">
            {can("agents:manage") && i.agent_active && <button className="btn btn-danger py-1" disabled={busy} onClick={contain}>Stop this agent</button>}
            <Link className="btn py-1" href={`/agents/?agent=${i.agent_id}`}>Keys and permissions</Link>
            <ErrorNote>{error}</ErrorNote>
          </div>
          <Table label={`Calls by ${i.agent_name}`} head={["Time", "Tool", "Status", "Risk", "Why it is here", "Reason"]}>
            {i.calls.map((c) => (
              <tr key={c.execution_id}>
                <td>{time(c.at)}</td><td><Link className="link" href={`/gateway/?execution=${c.execution_id}`}>{c.tool}</Link></td>
                <td><Pill value={c.status} /></td><td><Pill value={c.risk_level} /></td><td>{c.signals.join(", ")}</td><td className="min-w-52 text-inkDim">{c.reason}</td>
              </tr>
            ))}
          </Table>
          {i.total_calls > i.calls.length && <p className="p-3 text-xs text-inkFaint">Showing the first {i.calls.length}.</p>}
        </div>
      )}
    </Panel>
  );
}
