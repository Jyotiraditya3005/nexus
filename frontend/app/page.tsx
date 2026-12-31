"use client";

import Link from "next/link";
import { useEffect } from "react";
import { Bars, RankedBars } from "@/components/Bars";
import { Empty, Page, Panel, Pending, Pill, Stat } from "@/components/ui";
import { fill, ms, time, words } from "@/lib/format";
import { useApi, useSession } from "@/lib/session";
import type { Overview } from "@/lib/types";

export default function OverviewPage() {
  const { recent, can } = useSession();
  const { data, error, loading, reload } = useApi<Overview>("/api/stats/overview");
  useEffect(() => {
    const timer = setInterval(reload, 30000);
    return () => clearInterval(timer);
  }, [reload]);

  return (
    <Page title="Overview" desc="Tool calls through the gateway over the last 24 hours.">
      <Pending error={error} loading={loading} />
      {data && (
        <>
          <div className="mb-4 grid grid-cols-2 gap-3.5 lg:grid-cols-4">
            <Stat label="Tool calls" value={data.calls.toLocaleString()} note={`${data.failed} failed upstream`} />
            <Stat label="Blocked by policy" value={data.blocked.toLocaleString()} />
            <Stat label="Waiting for approval" value={data.pending_approvals} />
            <Stat label="Gateway latency, p95" value={ms(data.gateway_p95_ms)} note={`upstream p95 ${ms(data.upstream_p95_ms)}`} />
            <Stat label="Agents active" value={data.active_agents} />
            <Stat label="MCP servers healthy" value={`${data.servers.healthy ?? 0} / ${Object.values(data.servers).reduce((a, b) => a + b, 0)}`} />
          </div>
          <div className="grid gap-x-4 lg:grid-cols-3">
            <Panel title="Busiest tools"><RankedBars unit="calls" rows={data.top_tools.map((t) => ({ label: t.tool, ok: t.allowed, bad: t.blocked }))} /></Panel>
            <Panel title="By risk"><RankedBars unit="calls" rows={["critical", "high", "medium", "low"].filter((r) => data.by_risk[r]).map((r) => ({ label: r, ok: data.by_risk[r]!, bad: 0 }))} plain /></Panel>
            <Panel title="By outcome"><RankedBars unit="calls" rows={Object.entries(data.by_outcome).sort((a, b) => b[1] - a[1]).map(([k, n]) => ({ label: words(k), ok: n, bad: 0 }))} plain /></Panel>
          </div>
          <Panel title="Calls per hour">
            {data.hourly.length ? (
              <Bars title="Tool calls per hour" unit="Hour" data={fill(data.hourly, (h) => h.hour, "hour", 24, (hour) => ({ hour, allowed: 0, blocked: 0 })).map((h) => ({ key: h.hour, label: time(h.hour).slice(0, 5), ok: h.allowed, bad: h.blocked }))} />
            ) : <Empty>No calls yet. Try one on the <Link className="link" href="/gateway/">Gateway</Link> page.</Empty>}
          </Panel>
        </>
      )}
      {can("audit:read") && (
        <Panel title="Live activity">
          {recent.length === 0 && <Empty>New events appear here as they happen.</Empty>}
          <ul className="max-h-96 overflow-y-auto">
            {recent.slice(0, 40).map((e) => (
              <li key={e.id} className="flex flex-wrap items-baseline gap-x-4 gap-y-1 border-b border-lineSoft px-3.5 py-2 text-xs">
                <time className="text-inkFaint">{time(e.timestamp)}</time>
                <span className="w-40"><Pill value={e.event_type} /></span>
                <span className="text-ink">{e.agent_name ?? e.actor_name}</span>
                {e.server_name && (
                  e.execution_id
                    ? <Link className="link" href={`/gateway/?execution=${e.execution_id}`}>{e.server_name}.{e.tool_name}</Link>
                    : <span>{e.server_name}{e.tool_name ? `.${e.tool_name}` : ""}</span>
                )}
              </li>
            ))}
          </ul>
        </Panel>
      )}
    </Page>
  );
}
