"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState } from "react";
import { useApi, useSession } from "@/lib/session";
import type { Approval, Org } from "@/lib/types";
import { SignIn } from "./SignIn";
import { Empty } from "./ui";

const NAV = [
  { href: "/", label: "Overview", needs: "executions:read" },
  { href: "/registry/", label: "MCP registry", needs: "servers:read" },
  { href: "/gateway/", label: "Gateway", needs: "executions:read" },
  { href: "/agents/", label: "Agents", needs: "agents:read" },
  { href: "/policies/", label: "Policies", needs: "policies:read" },
  { href: "/approvals/", label: "Approvals", needs: "approvals:read" },
  { href: "/audit/", label: "Audit log", needs: "audit:read" },
  { href: "/incidents/", label: "Incidents", needs: "security:analyze" },
  { href: "/security/", label: "Security", needs: "security:analyze" },
  { href: "/team/", label: "Team", needs: "users:manage" },
];

export function Shell({ children }: { children: React.ReactNode }) {
  const { me, ready, can, live, signOut } = useSession();
  const path = usePathname();
  const [open, setOpen] = useState(false);
  const normal = path.endsWith("/") ? path : `${path}/`;
  // The way back from the identity provider has no session yet.
  if (normal === "/callback/") return <>{children}</>;
  if (!ready) return <Empty>Loading…</Empty>;
  if (!me) return <SignIn />;
  const here = NAV.find((n) => n.href === normal);

  return (
    <div className="min-h-full md:grid md:h-screen md:grid-cols-[220px_1fr] md:grid-rows-[56px_1fr]">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:z-10 focus:bg-panel focus:p-3">Skip to content</a>
      <div className="flex items-center justify-between border-b border-line px-4 py-3 md:border-r md:py-0">
        <div className="flex items-center gap-2.5">
          <span aria-hidden className="h-2.5 w-2.5 rounded-full bg-live shadow-[0_0_8px_#35d0c0]" />
          <span className="font-display text-[15px] font-bold tracking-wide text-white">NEXUS</span>
          <span className="text-[11px] text-inkFaint">control plane</span>
        </div>
        <button className="btn md:hidden" aria-expanded={open} aria-controls="nav" onClick={() => setOpen(!open)}>Menu</button>
      </div>
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-4 py-2 text-xs text-inkDim md:py-0">
        <span>
          {can("audit:read") && (
            <><span aria-hidden className={`mr-1.5 inline-block h-1.5 w-1.5 rounded-full ${live ? "bg-live" : "bg-inkFaint"}`} />{live ? "live" : "reconnecting…"}</>
          )}
        </span>
        <div className="flex flex-wrap items-center gap-3">
          {can("orgs:manage") ? <OrgPicker current={me.organization.slug} /> : <span>{me.organization.name}</span>}
          <span className="text-ink">{me.name}</span>
          <span>{me.role.replaceAll("_", " ")}</span>
          <button className="btn py-1" onClick={() => void signOut()}>Sign out</button>
        </div>
      </div>
      <nav id="nav" aria-label="Main" className={`${open ? "flex" : "hidden"} flex-col gap-0.5 overflow-y-auto border-r border-line py-3 md:flex`}>
        {NAV.filter((n) => can(n.needs)).map((n) => (
          <Link
            key={n.href} href={n.href} onClick={() => setOpen(false)} aria-current={here === n ? "page" : undefined}
            className={`flex items-center justify-between border-l-2 px-5 py-2.5 font-display text-sm ${here === n ? "border-live bg-panel text-white" : "border-transparent text-inkDim hover:bg-panel hover:text-ink"}`}
          >
            {n.label}
            {n.href === "/approvals/" && <PendingBadge />}
          </Link>
        ))}
      </nav>
      <main id="main" className="min-w-0 overflow-y-auto px-4 pb-16 pt-5 md:px-6">
        {here && !can(here.needs) ? <Empty>Your role does not include this page.</Empty> : <div key={me.organization.slug}>{children}</div>}
      </main>
    </div>
  );
}

function PendingBadge() {
  const { data } = useApi<Approval[]>("/api/approvals?status=pending");
  if (!data?.length) return null;
  return <span aria-label={`${data.length} pending`} className="rounded-full bg-warn px-1.5 font-mono text-[11px] text-bg">{data.length}</span>;
}

function OrgPicker({ current }: { current: string }) {
  const { selectOrg } = useSession();
  const { data } = useApi<Org[]>("/api/organizations");
  return (
    <select aria-label="Organization" className="field w-auto py-1" value={current} onChange={(e) => void selectOrg(e.target.value)}>
      {(data ?? [{ id: "", slug: current, name: current }]).map((o) => <option key={o.slug} value={o.slug}>{o.name}</option>)}
    </select>
  );
}
