import type { Simulation } from "@/lib/types";
import { Pill, Table } from "./ui";

export function SimulationResult({ report }: { report: Simulation }) {
  const changed = report.stricter + report.looser;
  return (
    <div className="mt-4 rounded border border-line" role="status">
      <p className="p-3 text-xs text-ink">
        {changed
          ? `Of the last ${report.replayed} calls, ${changed} would be decided differently: ${report.stricter} more strictly, ${report.looser} less strictly.`
          : `None of the last ${report.replayed} calls would be decided differently.`}
      </p>
      {report.conflicts.map((c, i) => <p key={i} className="flex gap-2 px-3 pb-2 text-xs text-inkDim"><Pill value={c.type} />{c.message}</p>)}
      {changed > 0 && (
        <Table label="Changed decisions" head={["Agent", "Tool", "Now", "Then"]}>
          {report.changes.slice(0, 10).map((c) => <tr key={c.execution_id}><td>{c.agent_name}</td><td>{c.server_name}.{c.tool_name}</td><td><Pill value={c.before} /></td><td><Pill value={c.after} /></td></tr>)}
        </Table>
      )}
    </div>
  );
}
