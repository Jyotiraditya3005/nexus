"use client";

import { useState } from "react";
import { ErrorNote, Page, Panel, Pending, Pill, Table } from "@/components/ui";
import { send } from "@/lib/api";
import { words } from "@/lib/format";
import { useAction, useApi, useSession } from "@/lib/session";
import type { User } from "@/lib/types";

const ROLES = ["org_admin", "security_analyst", "approver"];

export default function TeamPage() {
  const { me, can } = useSession();
  const { data, error, loading, reload } = useApi<User[]>("/api/users");
  const action = useAction();
  const roles = can("orgs:manage") ? ["super_admin", ...ROLES] : ROLES;
  const blank = { email: "", name: "", role: "approver", password: "" };
  const [f, setF] = useState(blank);
  const bind = (k: keyof typeof blank) => ({ className: "field", value: f[k], onChange: (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => setF({ ...f, [k]: e.target.value }) });
  return (
    <Page title="Team" desc="People who can sign in. Decisions are recorded under these accounts.">
      <Panel title="Add a person">
        <form className="p-3.5" onSubmit={(e) => { e.preventDefault(); void action.run(async () => { await send("POST", "/api/users", f); setF(blank); reload(); }); }}>
          <div className="grid gap-3.5 sm:grid-cols-2 lg:grid-cols-4">
            <label className="label">Email<input required type="email" {...bind("email")} /></label>
            <label className="label">Name<input {...bind("name")} /></label>
            <label className="label">Role<select {...bind("role")}>{roles.map((r) => <option key={r} value={r}>{words(r)}</option>)}</select></label>
            <label className="label">First password (12+ characters)<input required type="password" minLength={12} autoComplete="new-password" {...bind("password")} /></label>
          </div>
          <ErrorNote>{action.error}</ErrorNote>
          <button className="btn btn-primary mt-3.5" disabled={action.busy}>Add</button>
        </form>
      </Panel>
      <Pending error={error} loading={loading} />
      {data && (
        <Panel>
          <Table label="Team" head={["Person", "Role", "State", ""]}>
            {data.map((u) => (
              <tr key={u.id}>
                <td>{u.email}<div className="text-inkFaint">{u.name}</div></td><td>{words(u.role)}</td><td><Pill value={u.active ? "active" : "inactive"} /></td>
                <td>{u.email !== me?.name && <button className="btn py-1" onClick={() => void action.run(() => send("PATCH", `/api/users/${u.id}`, { active: !u.active })).then(reload)}>{u.active ? "Deactivate" : "Activate"}</button>}</td>
              </tr>
            ))}
          </Table>
        </Panel>
      )}
    </Page>
  );
}
