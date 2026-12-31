// Every request goes through here: base address, session token, organization, errors.

declare global {
  interface Window { NEXUS_API_BASE?: string }
}

export function apiBase(): string {
  return (typeof window !== "undefined" && window.NEXUS_API_BASE) || process.env.NEXT_PUBLIC_NEXUS_API_BASE || "";
}

export class ApiError extends Error {
  constructor(message: string, readonly status: number) {
    super(message);
  }
}

// sessionStorage: gone when the tab closes, and never sent automatically, so there is no CSRF surface.
const TOKEN = "nexus.token";
const ORG = "nexus.org";
const read = (key: string) => (typeof window === "undefined" ? null : sessionStorage.getItem(key));
const write = (key: string, value: string | null) =>
  value === null ? sessionStorage.removeItem(key) : sessionStorage.setItem(key, value);

export const session = {
  token: () => read(TOKEN),
  setToken: (v: string | null) => write(TOKEN, v),
  org: () => read(ORG),
  setOrg: (v: string | null) => write(ORG, v),
};

export function authHeaders(): Record<string, string> {
  const headers: Record<string, string> = {};
  const token = session.token();
  const org = session.org();
  if (token) headers.Authorization = `Bearer ${token}`;
  if (org) headers["X-Nexus-Org"] = org;
  return headers;
}

function messageFrom(body: unknown, fallback: string): string {
  const detail = (body as { detail?: unknown } | null)?.detail;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    // FastAPI validation errors: name the field.
    return detail
      .map((d: { loc?: (string | number)[]; msg?: string }) => `${(d.loc ?? []).slice(1).join(".")}: ${d.msg ?? "invalid"}`)
      .join("; ");
  }
  return fallback;
}

export async function request(path: string, init: RequestInit = {}): Promise<Response> {
  let res: Response;
  try {
    res = await fetch(`${apiBase()}${path}`, { ...init, headers: { ...authHeaders(), ...(init.headers as Record<string, string>) } });
  } catch (e) {
    if ((e as Error).name === "AbortError") throw e;
    throw new ApiError("Cannot reach the NEXUS server.", 0);
  }
  if (!res.ok) {
    if (res.status === 401 && !path.endsWith("/auth/login")) window.dispatchEvent(new Event("nexus:signed-out"));
    throw new ApiError(messageFrom(await res.json().catch(() => null), res.statusText || `HTTP ${res.status}`), res.status);
  }
  return res;
}

export async function get<T>(path: string, signal?: AbortSignal): Promise<T> {
  return (await request(path, { signal })).json();
}

export async function send<T>(method: "POST" | "PATCH" | "DELETE", path: string, body?: unknown): Promise<T> {
  const res = await request(path, {
    method,
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return (res.status === 204 ? null : await res.json()) as T;
}
