"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { ErrorNote } from "@/components/ui";
import { useSession } from "@/lib/session";
import { finishSso } from "@/lib/sso";

export default function CallbackPage() {
  const { adopt } = useSession();
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);
  const started = useRef(false);

  useEffect(() => {
    if (started.current) return; // a code works once
    started.current = true;
    const query = new URLSearchParams(window.location.search);
    window.history.replaceState(null, "", "/callback/"); // keep the code out of the history
    finishSso(query).then(adopt).then(() => router.replace("/")).catch((e: Error) => setError(e.message));
  }, [adopt, router]);

  return (
    <main className="mx-auto flex min-h-screen max-w-sm flex-col justify-center px-5">
      <h1 className="font-display text-2xl font-bold text-white">NEXUS</h1>
      {error ? <><ErrorNote>{error}</ErrorNote><Link className="link text-xs" href="/">Back to sign-in</Link></> : <p role="status" className="mt-2 text-xs text-inkDim">Signing you in…</p>}
    </main>
  );
}
