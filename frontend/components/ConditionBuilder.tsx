"use client";

import { DAYS, needsValue, OPERATORS, type ArgumentRow, type Draft, type Operator } from "@/lib/conditions";

const OPERATIONS = ["read", "write", "destructive"];
const toggle = <T,>(items: T[], item: T) => (items.includes(item) ? items.filter((i) => i !== item) : [...items, item]);

function Chips<T extends string | number>({ label, options, selected, onChange }: { label: string; options: { value: T; text: string }[]; selected: T[]; onChange: (v: T[]) => void }) {
  return (
    <fieldset>
      <legend className="mb-1.5 text-xs text-inkDim">{label}</legend>
      <div className="flex flex-wrap gap-1.5">
        {options.map((o) => (
          <button key={o.value} type="button" aria-pressed={selected.includes(o.value)} onClick={() => onChange(toggle(selected, o.value))}
            className={`btn px-2.5 py-1.5 ${selected.includes(o.value) ? "border-live bg-liveDim text-white" : ""}`}>{o.text}</button>
        ))}
      </div>
    </fieldset>
  );
}

export function ConditionBuilder({ value: d, onChange }: { value: Draft; onChange: (d: Draft) => void }) {
  const set = (patch: Partial<Draft>) => onChange({ ...d, ...patch });
  const setArg = (i: number, patch: Partial<ArgumentRow>) => set({ args: d.args.map((a, j) => (i === j ? { ...a, ...patch } : a)) });
  return (
    <section aria-label="Conditions" className="mt-4 rounded border border-line p-3.5">
      <h3 className="mb-3 text-xs text-ink">Only when all of these are true <span className="text-inkFaint">(optional)</span></h3>
      <div className="grid gap-3.5 sm:grid-cols-2 lg:grid-cols-4">
        <label className="label">Environment
          <select className="field" value={d.environment} onChange={(e) => set({ environment: e.target.value })}><option value="">any</option><option>development</option><option>production</option></select>
        </label>
        <Chips label="Operation (none means any)" options={OPERATIONS.map((o) => ({ value: o, text: o }))} selected={d.operations} onChange={(operations) => set({ operations })} />
        <label className="label">Agents<input className="field" placeholder="any, or names with commas" value={d.agents} onChange={(e) => set({ agents: e.target.value })} /></label>
        <label className="label">Risk score at most<input className="field" type="number" min={0} max={100} placeholder="any" value={d.maxRisk} onChange={(e) => set({ maxRisk: e.target.value })} /></label>
      </div>
      <label className="mt-4 flex items-center gap-2 text-xs text-inkDim">
        <input type="checkbox" checked={d.hours} onChange={(e) => set({ hours: e.target.checked, timezone: d.timezone === "UTC" ? Intl.DateTimeFormat().resolvedOptions().timeZone : d.timezone })} />
        During certain hours
      </label>
      {d.hours && (
        <div className="mt-2 grid items-end gap-3.5 sm:grid-cols-[auto_auto_1fr_auto]">
          <label className="label">From<input className="field" type="time" required value={d.start} onChange={(e) => set({ start: e.target.value })} /></label>
          <label className="label">To<input className="field" type="time" required value={d.end} onChange={(e) => set({ end: e.target.value })} /></label>
          <label className="label">Time zone<input className="field" required value={d.timezone} onChange={(e) => set({ timezone: e.target.value })} /></label>
          <Chips label="Days" options={DAYS.map((text, value) => ({ value, text }))} selected={d.days} onChange={(days) => set({ days })} />
        </div>
      )}
      <div className="mt-4 space-y-2">
        {d.args.map((a, i) => (
          <div key={i} className="grid items-end gap-2 sm:grid-cols-[1fr_170px_1fr_auto]">
            <label className="label">Argument<input className="field" placeholder="max_rows" value={a.path} onChange={(e) => setArg(i, { path: e.target.value })} /></label>
            <label className="label">Test
              <select className="field" value={a.op} onChange={(e) => setArg(i, { op: e.target.value as Operator })}>{Object.entries(OPERATORS).map(([k, text]) => <option key={k} value={k}>{text}</option>)}</select>
            </label>
            {needsValue(a.op) ? <label className="label">Value<input className="field" placeholder={a.op.endsWith("in") ? "one, two" : a.op === "matches" ? "feature/*" : ""} value={a.value} onChange={(e) => setArg(i, { value: e.target.value })} /></label> : <span />}
            <button type="button" className="btn" onClick={() => set({ args: d.args.filter((_, j) => j !== i) })}>Remove</button>
          </div>
        ))}
        <button type="button" className="btn" onClick={() => set({ args: [...d.args, { path: "", op: "equals", value: "" }] })}>Add an argument condition</button>
      </div>
    </section>
  );
}
