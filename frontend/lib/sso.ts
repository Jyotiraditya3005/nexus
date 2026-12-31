// OpenID Connect authorization code flow with PKCE. The provider's tokens never
// reach the browser: the server trades the code for a NEXUS session.
import { get, send } from "./api";

const KEY = "nexus.sso";
const MAX_AGE = 10 * 60 * 1000;

const base64url = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
export const random = () => base64url(crypto.getRandomValues(new Uint8Array(48)));
export async function challenge(verifier: string) {
  return base64url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier))));
}
const callback = () => `${window.location.origin}/callback/`;

export async function startSso(): Promise<void> {
  if (!crypto.subtle) throw new Error("Single sign-on needs an https address.");
  const [{ client_id, scope }, { authorization_endpoint }] = await Promise.all([
    get<{ client_id: string; scope: string }>("/api/auth/sso/config"), get<{ authorization_endpoint: string }>("/api/auth/sso/start"),
  ]);
  const saved = { state: random(), nonce: random(), verifier: random(), at: Date.now() };
  sessionStorage.setItem(KEY, JSON.stringify(saved));
  const url = new URL(authorization_endpoint);
  for (const [k, v] of Object.entries({
    response_type: "code", client_id, scope, redirect_uri: callback(), state: saved.state, nonce: saved.nonce,
    code_challenge: await challenge(saved.verifier), code_challenge_method: "S256",
  })) url.searchParams.set(k, v);
  window.location.assign(url.toString());
}

/** Finishes a sign-in this tab started, and returns the session token. */
export async function finishSso(query: URLSearchParams): Promise<string> {
  const raw = sessionStorage.getItem(KEY);
  sessionStorage.removeItem(KEY);
  if (query.get("error")) throw new Error("The identity provider did not complete the sign-in.");
  const saved = raw ? (JSON.parse(raw) as { state: string; nonce: string; verifier: string; at: number }) : null;
  const code = query.get("code");
  if (!saved || !code || query.get("state") !== saved.state || Date.now() - saved.at > MAX_AGE) {
    throw new Error("This sign-in has expired or was not started here. Please try again.");
  }
  const { token } = await send<{ token: string }>("POST", "/api/auth/sso/callback", {
    code, code_verifier: saved.verifier, nonce: saved.nonce, redirect_uri: callback(),
  });
  return token;
}
