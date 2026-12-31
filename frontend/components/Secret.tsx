"use client";

import { useState } from "react";

/** An API key, shown once. */
export function Secret({ value, onClose }: { value: string; onClose: () => void }) {
  const [copied, setCopied] = useState(false);
  return (
    <div role="status" className="my-3 rounded border border-live bg-liveDim/30 p-3 text-xs">
      <p className="mb-2 text-ink">Copy this API key now. It is not stored and cannot be shown again.</p>
      <code className="block break-all rounded bg-bg p-2 text-live">{value}</code>
      <div className="mt-2 flex gap-2">
        <button className="btn py-1" onClick={() => void navigator.clipboard.writeText(value).then(() => setCopied(true))}>{copied ? "Copied" : "Copy"}</button>
        <button className="btn py-1" onClick={onClose}>Done</button>
      </div>
    </div>
  );
}
