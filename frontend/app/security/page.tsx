"use client";

import { useState } from "react";
import { Bars } from "@/components/Bars";
import { SimulationResult } from "@/components/SimulationResult";
import { Empty, ErrorNote, Page, Panel, Pending, Pill } from "@/components/ui";
import { get, send } from "@/lib/api";
import { fill } from "@/lib/format";
import { useAction, useApi, useSession } from "@/lib/session";
import type { Analysis, Finding, Simulation } from "@/lib/types";

export default function SecurityPage() {
  const [analysis, setAnalysis] = useState<Analysis | null>(null);
  const { busy, error, run } = useAction();
  const trends = useApi<{ day: string; calls: number; denied: number }[]>("/api/security/trends?days=14");
  const analyze = () => run(async () => setAnalysis(await get<Analysis>("/api/security/analyze")));
  return (
    <Page title="Security" desc="Findings come from fixed rules over real activity, each with its evidence. If a Claude API key is configured, Claude writes the summary; it cannot add findings or change anything."
      action={<button className="btn btn-primary" disabled={busy} onClick={() => void analyze()}>{busy ? "Analyzing…" : "Run analysis"}</button>}>
      <ErrorNote>{error}</ErrorNote>
      <Panel title="Calls per day">
        <Pending error={trends.error} loading={trends.loading} />
        {trends.data && (trends.data.length ? <Bars title="Tool calls per day" unit="Day" data={fill(trends.data, (d) => d.day, "day", 14, (day) => ({ day, calls: 0, denied: 0 })).map((d) => ({ key: d.day, label: d.day.slice(5), ok: d.calls - d.denied, bad: d.denied }))} /> : <Empty>No calls yet.</Empty>)}
      </Panel>
      <Panel title="Findings">
        {!analysis && <Empty>Run an analysis to check permissions, behaviour, tools and keys.</Empty>}
        {analysis && (
          <>
            <p className="border-b border-line p-3.5 text-xs leading-relaxed">{analysis.summary}</p>
            {analysis.engine_error && <p className="px-3.5 pt-2 text-xs text-warn">The written summary is unavailable, so this is the rule-based one.</p>}
            {analysis.findings.length === 0 && <Empty>No findings.</Empty>}
            {analysis.findings.map((f) => <FindingRow key={f.id} finding={f} comment={analysis.comments?.[f.id]} onApplied={() => void analyze()} />)}
          </>
        )}
      </Panel>
    </Page>
  );
}

function FindingRow({ finding: f, comment, onApplied }: { finding: Finding; comment?: string; onApplied: () => void }) {
  const { can } = useSession();
  const { busy, error, run } = useAction();
  const [report, setReport] = useState<Simulation | null>(null);
  const change = f.proposed_change;
  const url = `/api/policies/${change?.policy_id}`;
  const simulate = () => run(async () => {
    const body = change!.action === "delete" ? { remove: [change!.policy_id] } : { update: { [change!.policy_id]: change!.changes } };
    setReport(await send<Simulation>("POST", "/api/policies/simulate", body));
  });
  const apply = () => run(async () => {
    await (change!.action === "delete" ? send("DELETE", url) : send("PATCH", url, change!.changes));
    onApplied();
  });
  return (
    <article className="border-b border-lineSoft p-3.5 text-xs leading-relaxed">
      <h3 className="mb-1 flex items-center gap-2 font-display text-[13px] text-white"><Pill value={f.severity} />{f.title}</h3>
      <p className="text-inkDim">{f.detail} {comment}</p>
      <p className="mt-1 text-ink">{f.recommendation}</p>
      {change && (
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <span className="text-inkFaint">Proposed: {change.action === "delete" ? "remove this policy" : "require approval instead"}</span>
          <button className="btn py-1" disabled={busy} onClick={() => void simulate()}>Simulate</button>
          {report && can("policies:manage") && <button className="btn btn-primary py-1" disabled={busy} onClick={() => void apply()}>Apply</button>}
        </div>
      )}
      <ErrorNote>{error}</ErrorNote>
      {report && <SimulationResult report={report} />}
    </article>
  );
}
