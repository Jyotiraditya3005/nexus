"use client";

import { useEffect, useState } from "react";
import { get } from "@/lib/api";
import { startSso } from "@/lib/sso";
import { useAction, useSession } from "@/lib/session";
import { ErrorNote } from "./ui";

export function SignIn() {
  const { signIn } = useSession();
  const { busy, error, run } = useAction();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [demo, setDemo] = useState<{ email: string; password: string; role: string }[]>([]);

  const [sso, setSso] = useState(false);

  useEffect(() => {
    get<{ enabled: boolean }>("/api/auth/sso/config").then((c) => setSso(c.enabled)).catch(() => {});
    // Exists only when the server runs in demo mode; otherwise this is a 404.
    get<{ users: typeof demo }>("/api/dev/demo-credentials").then((d) => setDemo(d.users)).catch(() => {});
  }, []);

  return (
    <main className="mx-auto flex min-h-screen max-w-sm flex-col justify-center px-5 py-10">
      <h1 className="font-display text-2xl font-bold text-white">NEXUS</h1>
      <p className="mb-6 mt-1 text-xs text-inkDim">Sign in to the control plane.</p>
      {sso && (
        <>
          <button className="btn btn-primary" disabled={busy} onClick={() => void run(startSso)}>Sign in with single sign-on</button>
          <p className="my-4 text-center text-xs text-inkFaint">or with a local account</p>
        </>
      )}
      <form className="flex flex-col gap-3.5" onSubmit={(e) => { e.preventDefault(); void run(() => signIn(email, password)); }}>
        <label className="label">Email<input className="field" type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} /></label>
        <label className="label">Password<input className="field" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} /></label>
        <ErrorNote>{error}</ErrorNote>
        <button className={`btn ${sso ? "" : "btn-primary"}`} disabled={busy}>{busy ? "Signing in…" : "Sign in"}</button>
      </form>
      {demo.length > 0 && (
        <section className="mt-8 border-t border-line pt-4">
          <h2 className="mb-2 text-xs text-inkDim">Demo mode: sign in as</h2>
          <div className="grid gap-2">
            {demo.map((u) => (
              <button key={u.email} className="btn justify-between" disabled={busy} onClick={() => void run(() => signIn(u.email, u.password))}>
                <span>{u.email}</span><span className="text-inkFaint">{u.role.replaceAll("_", " ")}</span>
              </button>
            ))}
          </div>
        </section>
      )}
    </main>
  );
}
