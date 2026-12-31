"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import { get, request, send, session } from "./api";
import { follow } from "./sse";
import type { AuditEvent, Me } from "./types";

interface Session {
  me: Me | null;
  ready: boolean;
  signIn: (email: string, password: string) => Promise<void>;
  /** Starts using a session issued by single sign-on. */
  adopt: (token: string) => Promise<void>;
  signOut: () => Promise<void>;
  selectOrg: (slug: string | null) => Promise<void>;
  can: (permission: string) => boolean;
  live: boolean;
  /** The newest events first, as they arrive. */
  recent: AuditEvent[];
  /** Goes up when something changed; useApi watches it. */
  revision: number;
}

const Context = createContext<Session | null>(null);

export function useSession(): Session {
  const value = useContext(Context);
  if (!value) throw new Error("useSession needs a SessionProvider");
  return value;
}

export function SessionProvider({ children }: { children: React.ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const [ready, setReady] = useState(false);
  const [live, setLive] = useState(false);
  const [recent, setRecent] = useState<AuditEvent[]>([]);
  const [revision, setRevision] = useState(0);
  const pending = useRef<ReturnType<typeof setTimeout> | null>(null);

  const clear = useCallback(() => {
    session.setToken(null);
    session.setOrg(null);
    setMe(null);
    setRecent([]);
  }, []);

  const load = useCallback(async () => {
    const next = session.token() ? await get<Me>("/api/auth/me") : await Promise.resolve(null);
    setMe(next);
  }, []);

  useEffect(() => {
    void (async () => {
      try {
        await load();
      } catch {
        // An expired session is cleared by the signed-out event; anything else shows the sign-in page.
      }
      setReady(true);
    })();
    window.addEventListener("nexus:signed-out", clear);
    return () => window.removeEventListener("nexus:signed-out", clear);
  }, [load, clear]);

  const canStream = !!me?.permissions.includes("audit:read");
  const identity = me ? `${me.name}@${me.organization.slug}` : null;

  // One connection per signed-in identity. Refreshing data never reopens it.
  useEffect(() => {
    if (!identity) return;
    if (!canStream) {
      const timer = setInterval(() => setRevision((r) => r + 1), 5000);
      return () => clearInterval(timer);
    }
    const abort = new AbortController();
    void follow(
      (lastId, signal) => request("/api/stream/events", { signal, headers: lastId ? { "Last-Event-ID": lastId } : {} }),
      {
        onState: setLive,
        onMessage: (m) => {
          const event = JSON.parse(m.data) as AuditEvent;
          setRecent((prev) => [event, ...prev].slice(0, 100));
          pending.current ??= setTimeout(() => {
            pending.current = null;
            setRevision((r) => r + 1);
          }, 400);
        },
      },
      abort.signal,
    );
    return () => {
      abort.abort();
      if (pending.current) clearTimeout(pending.current);
      pending.current = null;
    };
  }, [identity, canStream]);

  const value = useMemo<Session>(
    () => ({
      me, ready, live, recent, revision,
      can: (p) => !!me?.permissions.includes(p),
      signIn: async (email, password) => {
        const { token } = await send<{ token: string }>("POST", "/api/auth/login", { email, password });
        session.setToken(token);
        await load();
      },
      adopt: async (token) => {
        session.setToken(token);
        await load();
      },
      signOut: async () => {
        await send("POST", "/api/auth/logout").catch(() => {});
        clear();
      },
      selectOrg: async (slug) => {
        session.setOrg(slug);
        setRecent([]);
        await load();
        setRevision((r) => r + 1);
      },
    }),
    [me, ready, live, recent, revision, load, clear],
  );
  return <Context.Provider value={value}>{children}</Context.Provider>;
}

/** Loads a path, keeps it fresh as events arrive, and reports errors instead of showing empty data. */
export function useApi<T>(path: string | null) {
  const { revision } = useSession();
  const [state, setState] = useState<{ path: string | null; data: T | null; error: string | null }>({ path: null, data: null, error: null });
  const [manual, setManual] = useState(0);

  useEffect(() => {
    if (!path) return;
    const abort = new AbortController();
    get<T>(path, abort.signal)
      .then((data) => setState({ path, data, error: null }))
      .catch((e: Error) => {
        if (e.name !== "AbortError") setState((s) => ({ path, data: s.path === path ? s.data : null, error: e.message }));
      });
    return () => abort.abort();
  }, [path, revision, manual]);

  const current = state.path === path;
  return {
    data: current ? state.data : null,
    error: current ? state.error : null,
    loading: !!path && !current,
    reload: useCallback(() => setManual((n) => n + 1), []),
  };
}

/** Runs a change and holds its progress and error message. */
export function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const run = useCallback(async (work: () => Promise<unknown>): Promise<boolean> => {
    setBusy(true);
    setError(null);
    try {
      await work();
      return true;
    } catch (e) {
      setError((e as Error).message);
      return false;
    } finally {
      setBusy(false);
    }
  }, []);
  return { busy, error, run };
}
