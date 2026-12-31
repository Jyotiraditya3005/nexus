"""Sign-in with tokens from an identity provider, using a local one with real RSA keys."""
import http.server
import json
import threading
import time
import urllib.parse

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from support.harness import Nexus, free_port


@pytest.fixture(scope="module")
def oidc(tmp_path_factory):
    key, wrong = (rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2))
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key())) | {"kid": "k1", "use": "sig", "alg": "RS256"}

    answers, requests = {}, []

    class Handler(http.server.BaseHTTPRequestHandler):
        def _json(self, body, status=200):
            self.send_response(status)
            self.end_headers()
            self.wfile.write(json.dumps(body).encode())

        def do_GET(self):
            if self.path.endswith("/openid-configuration"):
                self._json({"issuer": issuer, "authorization_endpoint": f"{issuer}/auth", "token_endpoint": f"{issuer}/token", "jwks_uri": f"{issuer}/keys"})
            else:
                self._json({"keys": [jwk]})

        def do_POST(self):
            form = {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode()).items()}
            requests.append(form)
            answer = answers.pop(form["code"], None)  # like the real thing, a code works once
            self._json({"id_token": answer} if answer else {"error": "invalid_grant"}, 200 if answer else 400)

        def log_message(self, *args):
            pass

    port = free_port()
    idp = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=idp.serve_forever, daemon=True).start()
    issuer = f"http://127.0.0.1:{port}/realms/nexus"
    instance = Nexus(tmp_path_factory.mktemp("oidc") / "data", NEXUS_OIDC_ISSUER=issuer, NEXUS_OIDC_AUDIENCE="nexus", NEXUS_OIDC_CLIENT_ID="nexus-dashboard").start()

    def token(signer=key, **claims):
        payload = {"iss": issuer, "aud": "nexus", "sub": "u1", "exp": time.time() + 60, "email": "sso@corp.test", "nexus_role": "approver"}
        return {"Authorization": "Bearer " + jwt.encode({**payload, **claims}, signer, algorithm="RS256", headers={"kid": "k1"})}

    instance.token, instance.wrong_key = token, wrong
    instance.answers, instance.requests = answers, requests
    yield instance
    instance.stop()
    idp.shutdown()


def test_oidc_sign_in_maps_role_and_follows_changes(oidc):
    me = oidc.http.get("/api/auth/me", headers=oidc.token()).json()
    assert me["name"] == "sso@corp.test" and me["role"] == "approver"
    assert oidc.http.get("/api/auth/me", headers=oidc.token(nexus_role="security_analyst")).json()["role"] == "security_analyst"


@pytest.mark.parametrize("claims", [
    {"aud": "other"}, {"iss": "http://evil"}, {"exp": 1}, {"nexus_role": "root"}, {"nexus_role": None}, {"nexus_org": "missing"},
    {"sub": "u2", "email": "admin@demo.local", "nexus_role": "super_admin"},
])
def test_oidc_rejects_bad_tokens(oidc, claims):
    assert oidc.http.get("/api/auth/me", headers=oidc.token(**claims)).status_code == 401


def test_oidc_rejects_wrong_signatures(oidc):
    assert oidc.http.get("/api/auth/me", headers=oidc.token(oidc.wrong_key)).status_code == 401
    unsigned = jwt.encode({"sub": "u1"}, None, algorithm="none")
    assert oidc.http.get("/api/auth/me", headers={"Authorization": f"Bearer {unsigned}"}).status_code == 401


# ---------------------------------------------------- dashboard sign-in --
CALLBACK = "http://127.0.0.1:3000/callback/"


def finish(oidc, code="good", nonce="n" * 32, redirect_uri=CALLBACK):
    body = {"code": code, "code_verifier": "v" * 64, "nonce": nonce, "redirect_uri": redirect_uri}
    return oidc.http.post("/api/auth/sso/callback", json=body)


def id_token(oidc, *signer, **claims):
    return oidc.token(*signer, **{"aud": "nexus-dashboard", "nonce": "n" * 32, "sub": "sso-1", "email": "one@corp.test", **claims})["Authorization"].split()[1]


def test_dashboard_sign_in_issues_a_normal_session(oidc):
    assert oidc.http.get("/api/auth/sso/config").json() == {"enabled": True, "client_id": "nexus-dashboard", "scope": "openid email profile"}
    assert oidc.http.get("/api/auth/sso/start").json()["authorization_endpoint"].endswith("/auth")
    oidc.answers["good"] = id_token(oidc)
    session = {"Authorization": f"Bearer {finish(oidc).json()['token']}"}
    assert oidc.requests[-1]["code_verifier"] == "v" * 64 and "client_secret" not in oidc.requests[-1]
    me = oidc.http.get("/api/auth/me", headers=session).json()
    assert (me["name"], me["role"]) == ("one@corp.test", "approver")
    assert finish(oidc).status_code == 401, "a code cannot be used twice"

    # Losing the role at the provider ends the sessions that relied on it.
    oidc.answers["again"] = id_token(oidc, nexus_role="security_analyst")
    assert finish(oidc, "again").status_code == 200
    assert oidc.http.get("/api/auth/me", headers=session).status_code == 401


@pytest.mark.parametrize(("claims", "status"), [
    ({"nonce": "another-browser-entirely"}, 401), ({"aud": "nexus"}, 401), ({"iss": "http://evil"}, 401), ({"exp": 1}, 401),
    ({"nexus_role": None}, 403), ({"email_verified": False}, 403), ({"nexus_org": "nope"}, 403),
    ({"sub": "thief", "email": "admin@demo.local", "nexus_role": "super_admin"}, 403),
])
def test_dashboard_sign_in_refuses_bad_answers(oidc, claims, status):
    oidc.answers["bad"] = id_token(oidc, **{"sub": "sso-2", "email": "two@corp.test", **claims})
    assert finish(oidc, "bad").status_code == status


def test_dashboard_sign_in_refuses_forged_tokens_and_foreign_addresses(oidc):
    oidc.answers["forged"] = id_token(oidc, oidc.wrong_key)
    assert finish(oidc, "forged").status_code == 401
    oidc.answers["elsewhere"] = id_token(oidc)
    assert finish(oidc, "elsewhere", redirect_uri="https://evil.example/callback/").status_code == 400
    assert "elsewhere" in oidc.answers, "the code was never sent on"


def test_role_can_come_from_a_nested_list(oidc, monkeypatch):
    from nexus.config import get_settings

    monkeypatch.setattr(get_settings(), "oidc_role_claim", "realm_access.roles")
    roles = {"roles": ["offline_access", "approver", "org_admin"]}
    assert oidc.http.get("/api/auth/me", headers=oidc.token(sub="nested", email="n@corp.test", realm_access=roles)).json()["role"] == "org_admin"
