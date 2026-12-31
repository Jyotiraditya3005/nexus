"use client";

import Link from "next/link";
import { useState } from "react";
import { ErrorNote, Page, Panel, Pending, Table } from "@/components/ui";
import { get, request } from "@/lib/api";
import { dateTime } from "@/lib/format";
import { useAction, useApi, useSession } from "@/lib/session";
import type { AuditEvent } from "@/lib/types";

const TYPES = ["tool", "policy", "approval", "server", "agent", "credential", "user", "auth", "audit"];
interface Verdict { valid: boolean; events_checked: number; checkpoints_checked?: number; reason?: string; first_problem_seq?: number }

export default function AuditPage() {
  const { can } = useSession();
  const [draft, setDraft] = useState({ agent_name: "", server_name: "", actor_name: "" });
  const [filter, setFilter] = useState<Record<string, string>>({});
  const [cursors, setCursors] = useState<number[]>([]);
  const [verdict, setVerdict] = useState<Verdict | null>(null);
  const { busy, error, run } = useAction();
  const active = Object.fromEntries(Object.entries(filter).filter(([, v]) => v));
  const before = cursors.at(-1);
  const query = new URLSearchParams({ ...active, limit: "50", ...(before ? { before_seq: String(before) } : {}) });
  const { data, error: loadError, loading } = useApi<{ items: AuditEvent[]; next_before_seq: number | null }>(`/api/audit/events?${query}`);
  const apply = (next: Record<string, string>) => { setFilter(next); setCursors([]); };

  const download = (format: string) => run(async () => {
    const blob = await (await request(`/api/audit/export?${new URLSearchParams({ ...active, format })}`)).blob();
    const link = Object.assign(document.createElement("a"), { href: URL.createObjectURL(blob), download: `nexus-audit.${format}` });
    link.click();
    URL.revokeObjectURL(link.href);
  });

  return (
    <Page title="Audit log" desc="Each event is chained to the one before it with a keyed hash, so edits and deletions can be detected. Secrets are masked." action={
      <div className="flex flex-wrap gap-2">
        <button className="btn" disabled={busy} onClick={() => void run(async () => setVerdict(await get<Verdict>("/api/audit/verify")))}>Verify integrity</button>
        {can("audit:export") && <><button className="btn" disabled={busy} onClick={() => void download("csv")}>Export CSV</button><button className="btn" disabled={busy} onClick={() => void download("json")}>Export JSON</button></>}
      </div>
    }>
      <ErrorNote>{error}</ErrorNote>
      {verdict && (
        <p role="status" className={`mb-4 rounded border p-3 text-xs ${verdict.valid ? "border-liveDim text-live" : "border-danger text-danger"}`}>
          {verdict.valid ? `✓ Intact. ${verdict.events_checked} events and ${verdict.checkpoints_checked} signed checkpoints checked.` : `✕ Tampering detected at event ${verdict.first_problem_seq}: ${verdict.reason}.`}
        </p>
      )}
      <Panel>
        <form className="grid items-end gap-3 border-b border-line p-3.5 sm:grid-cols-5" onSubmit={(e) => { e.preventDefault(); apply({ ...filter, ...draft }); }}>
          <label className="label">Event<select className="field" value={filter.event_type ?? ""} onChange={(e) => apply({ ...filter, event_type: e.target.value })}><option value="">All</option>{TYPES.map((t) => <option key={t}>{t}</option>)}</select></label>
          <label className="label">Agent<input className="field" value={draft.agent_name} onChange={(e) => setDraft({ ...draft, agent_name: e.target.value })} /></label>
          <label className="label">Server<input className="field" value={draft.server_name} onChange={(e) => setDraft({ ...draft, server_name: e.target.value })} /></label>
          <label className="label">Done by<input className="field" value={draft.actor_name} onChange={(e) => setDraft({ ...draft, actor_name: e.target.value })} /></label>
          <button className="btn">Search</button>
        </form>
        <Pending error={loadError} loading={loading} />
        {data && (
          <Table label="Audit events" head={["#", "Time", "Event", "Done by", "Subject", "Detail"]} empty={data.items.length ? null : "No events match."}>
            {data.items.map((e) => (
              <tr key={e.id}>
                <td className="text-inkFaint" title={e.hash}>{e.seq}</td><td className="whitespace-nowrap">{dateTime(e.timestamp)}</td><td>{e.event_type}</td><td>{e.actor_name}</td>
                <td>{e.execution_id ? <Link className="link" href={`/gateway/?execution=${e.execution_id}`}>{e.server_name}.{e.tool_name}</Link> : e.server_name ?? e.agent_name ?? "—"}</td>
                <td className="max-w-md"><details><summary className="cursor-pointer truncate text-inkDim">{JSON.stringify(e.detail)}</summary><pre className="mt-2 whitespace-pre-wrap break-all">{JSON.stringify(e.detail, null, 2)}</pre></details></td>
              </tr>
            ))}
          </Table>
        )}
        <div className="flex justify-end gap-2 p-3">
          <button className="btn py-1" disabled={!cursors.length} onClick={() => setCursors(cursors.slice(0, -1))}>Newer</button>
          <button className="btn py-1" disabled={!data?.next_before_seq} onClick={() => setCursors([...cursors, data!.next_before_seq!])}>Older</button>
        </div>
      </Panel>
    </Page>
  );
}
