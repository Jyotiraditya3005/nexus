import { tone, words } from "@/lib/format";

export function Page({ title, desc, action, children }: { title: string; desc?: string; action?: React.ReactNode; children: React.ReactNode }) {
  return (
    <>
      <header className="mb-5 flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-white">{title}</h1>
          {desc && <p className="mt-1 max-w-2xl text-xs leading-relaxed text-inkDim">{desc}</p>}
        </div>
        {action}
      </header>
      {children}
    </>
  );
}

export function Panel({ title, action, children }: { title?: React.ReactNode; action?: React.ReactNode; children: React.ReactNode }) {
  return (
    <section className="mb-4 min-w-0 rounded border border-line bg-panel">
      {title && (
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-3.5 py-2.5">
          <h2 className="text-[13px] font-medium text-ink">{title}</h2>
          {action}
        </div>
      )}
      {children}
    </section>
  );
}

export const Pill = ({ value }: { value: string }) => <span className="pill" data-tone={tone(value)}>{words(value)}</span>;
export const Empty = ({ children }: { children: React.ReactNode }) => <div className="px-5 py-9 text-center text-xs text-inkFaint">{children}</div>;

export function ErrorNote({ children }: { children: React.ReactNode }) {
  if (!children) return null;
  return <div role="alert" className="my-2 rounded border border-dangerDim bg-dangerDim/20 px-3 py-2 text-xs text-danger">{children}</div>;
}

export function Stat({ label, value, note }: { label: string; value: React.ReactNode; note?: string }) {
  return (
    <div className="rounded border border-line bg-panel p-4">
      <div className="font-display text-2xl font-bold text-white">{value}</div>
      <div className="mt-1 text-xs text-inkDim">{label}</div>
      {note && <div className="mt-0.5 text-[11px] text-inkFaint">{note}</div>}
    </div>
  );
}

export function Table({ head, children, empty, label }: { head: string[]; children: React.ReactNode; empty?: React.ReactNode; label: string }) {
  return (
    <div className="overflow-x-auto">
      <table className="table w-full border-collapse text-xs" aria-label={label}>
        <thead><tr>{head.map((h, i) => <th key={i} scope="col">{h}</th>)}</tr></thead>
        <tbody>{empty ? <tr><td colSpan={head.length}><Empty>{empty}</Empty></td></tr> : children}</tbody>
      </table>
    </div>
  );
}

/** What to show while data is missing: loading, or the reason it failed. */
export function Pending({ error, loading }: { error: string | null; loading: boolean }) {
  if (error) return <ErrorNote>{error}</ErrorNote>;
  return loading ? <Empty>Loading…</Empty> : null;
}

export const Json = ({ value }: { value: unknown }) => (
  <pre className="max-h-80 overflow-auto whitespace-pre-wrap break-all rounded border border-lineSoft bg-bg p-3 text-xs text-inkDim">
    {typeof value === "string" ? value : JSON.stringify(value, null, 2)}
  </pre>
);

export function RiskFactors({ factors }: { factors: { factor: string; points: number }[] }) {
  return (
    <ul className="text-xs text-inkDim">
      {factors.map((f) => (
        <li key={f.factor} className="flex justify-between gap-4 py-0.5"><span>{f.factor}</span><span className="text-ink">+{f.points}</span></li>
      ))}
    </ul>
  );
}
