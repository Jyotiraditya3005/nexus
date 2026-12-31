"use client";

import { useState } from "react";

export interface Bar { key: string; label: string; ok: number; bad: number }
const OK = "#1f9e91";
const BAD = "#ef5a6f";
const H = 160;

const niceMax = (v: number) => {
  if (v <= 4) return 4;
  const p = 10 ** Math.floor(Math.log10(v));
  return ([1, 2, 4, 5, 10].find((m) => m * p >= v) ?? 10) * p;
};

/** Stacked bars: permitted below, blocked on top. */
export function Bars({ data, title, unit }: { data: Bar[]; title: string; unit: string }) {
  const [hover, setHover] = useState<number | null>(null);
  const [table, setTable] = useState(false);
  const max = niceMax(Math.max(0, ...data.map((d) => d.ok + d.bad)));
  const shown = hover === null ? null : data[hover];
  const every = Math.ceil(data.length / 8);

  return (
    <div className="p-3.5">
      <div className="mb-3 flex flex-wrap items-center gap-4 text-xs text-inkDim">
        <span className="flex items-center gap-1.5"><i className="h-2.5 w-2.5 rounded-sm" style={{ background: OK }} />Permitted</span>
        <span className="flex items-center gap-1.5"><i className="h-2.5 w-2.5 rounded-sm" style={{ background: BAD }} />Blocked</span>
        <span className="min-h-4 flex-1 text-right text-ink" aria-live="polite">
          {shown && `${shown.label}: ${shown.ok} permitted, ${shown.bad} blocked`}
        </span>
        <button className="link" onClick={() => setTable(!table)}>{table ? "Show chart" : "Show table"}</button>
      </div>
      {table ? (
        <table className="table w-full text-xs" aria-label={title}>
          <thead><tr><th>{unit}</th><th>Permitted</th><th>Blocked</th></tr></thead>
          <tbody>{data.map((d) => <tr key={d.key}><td>{d.label}</td><td>{d.ok}</td><td>{d.bad}</td></tr>)}</tbody>
        </table>
      ) : (
        <div className="flex" role="img" aria-label={`${title}. Use "Show table" for the values.`}>
          <div className="relative w-9 shrink-0 text-right text-[11px] text-inkFaint" style={{ height: H }}>
            {[1, 0.5, 0].map((f) => <span key={f} className="absolute right-2 -translate-y-1/2" style={{ top: H * (1 - f) }}>{max * f}</span>)}
          </div>
          <div className="min-w-0 flex-1">
            <div className="relative" style={{ height: H }} onMouseLeave={() => setHover(null)}>
              {[0, 0.5, 1].map((f) => <div key={f} className="absolute inset-x-0 border-t border-line" style={{ top: H * f }} />)}
              <div className="absolute inset-0 flex">
                {data.map((d, i) => (
                  <div key={d.key} onMouseEnter={() => setHover(i)} className={`flex h-full flex-1 flex-col items-center justify-end ${hover === i ? "bg-white/5" : ""}`}>
                    <div className="flex w-3/5 max-w-6 flex-col gap-0.5">
                      {d.bad > 0 && <div className="rounded-t" style={{ height: Math.max(2, (d.bad / max) * H - 1), background: BAD }} />}
                      {d.ok > 0 && <div className={d.bad ? "" : "rounded-t"} style={{ height: Math.max(2, (d.ok / max) * H - 1), background: OK }} />}
                    </div>
                  </div>
                ))}
              </div>
            </div>
            <div className="mt-1.5 flex text-[11px] text-inkFaint">
              {data.map((d, i) => <span key={d.key} className="flex-1 overflow-visible whitespace-nowrap text-center">{i % every === 0 ? d.label : ""}</span>)}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

/** Horizontal bars for comparing named things. Values are written out, so nothing depends on colour. */
export function RankedBars({ rows, unit, plain }: { rows: { label: string; ok: number; bad: number }[]; unit: string; plain?: boolean }) {
  const max = Math.max(1, ...rows.map((r) => r.ok + r.bad));
  if (!rows.length) return <p className="px-5 py-9 text-center text-xs text-inkFaint">Nothing yet.</p>;
  return (
    <ul className="space-y-2.5 p-3.5 text-xs">
      {rows.map((r) => (
        <li key={r.label}>
          <div className="mb-1 flex justify-between gap-3">
            <span className="truncate text-ink" title={r.label}>{r.label}</span>
            <span className="shrink-0 text-inkDim">{r.ok + r.bad} {unit}{r.bad > 0 && `, ${r.bad} blocked`}</span>
          </div>
          <div className="flex h-2 gap-0.5" aria-hidden>
            {r.ok > 0 && <i className={r.bad ? "" : "rounded-r"} style={{ width: `${(r.ok / max) * 100}%`, background: plain ? "#7c8fa6" : OK }} />}
            {r.bad > 0 && <i className="rounded-r" style={{ width: `${(r.bad / max) * 100}%`, background: BAD }} />}
          </div>
        </li>
      ))}
    </ul>
  );
}
