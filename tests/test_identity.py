"""Authentication, roles, credentials, tenant isolation and OIDC."""

import pytest

READS = ["/api/agents", "/api/policies", "/api/mcp/servers", "/api/mcp/tools", "/api/executions", "/api/approvals",
         "/api/audit/events", "/api/audit/verify", "/api/audit/export", "/api/security/analyze", "/api/security/incidents", "/api/stats/overview",
         "/api/users", "/api/stream/events", "/api/organizations"]


@pytest.mark.parametrize("path", READS)
def test_nothing_is_readable_without_credentials(nexus, path):
    assert nexus.http.get(path).status_code == 401
    assert nexus.http.get(path, headers={"Authorization": "Bearer nexus_wrong"}).status_code == 401


@pytest.mark.parametrize("path", [p for p in READS if p not in ("/api/executions", "/api/approvals")])
def test_agent_keys_cannot_read_the_control_plane(nexus, path):
    assert nexus.http.get(path, headers=nexus.as_agent("devops-agent")).status_code == 403


def test_an_agent_sees_only_its_own_history(nexus):
    mine = nexus.call(nexus.as_agent("analytics-agent"), "postgres", "list_tables")
    other = nexus.call(nexus.as_agent("devops-agent"), "postgres", "execute", {"sql": "DELETE FROM transactions WHERE id=99"})
    headers = nexus.as_agent("analytics-agent")
    listed = nexus.http.get("/api/executions", headers=headers).json()
    assert {e["agent_name"] for e in listed["items"]} == {"analytics-agent"}
    assert nexus.http.get(f"/api/executions/{mine['id']}", headers=headers).status_code == 200
    for suffix in ("", "/events"):
        assert nexus.http.get(f"/api/executions/{other['id']}{suffix}", headers=headers).status_code == 404
    assert nexus.http.get("/api/approvals", headers=headers).json() == []
    pending = nexus.approval_for(other["id"])
    assert nexus.http.post(f"/api/approvals/{pending['id']}/cancel", headers=headers).status_code == 404


@pytest.mark.parametrize(("who", "allowed", "refused"), [
    ("analyst", ["/api/audit/events", "/api/security/analyze?use_llm=false"], ["/api/users", "/api/organizations"]),
    ("approver", ["/api/approvals", "/api/executions"], ["/api/audit/events", "/api/security/analyze", "/api/users"]),
])
def test_roles(nexus, who, allowed, refused):
    headers = nexus.as_user(who)
    assert [nexus.http.get(p, headers=headers).status_code for p in allowed] == [200] * len(allowed)
    assert [nexus.http.get(p, headers=headers).status_code for p in refused] == [403] * len(refused)
    assert nexus.http.post("/api/agents", headers=headers, json={"name": "x", "role": "y"}).status_code == 403


def test_sign_in_failures_are_uniform_and_throttled(nexus):
    def attempt(email):
        return nexus.http.post("/api/auth/login", json={"email": email, "password": "definitely-wrong"})

    known, unknown = attempt("approver2@demo.local"), attempt("nobody@demo.local")
    assert (known.status_code, known.text) == (unknown.status_code, unknown.text) == (401, unknown.text)
    codes = [attempt("nobody@demo.local").status_code for _ in range(11)]
    assert codes[-1] == 429


def test_successful_sign_ins_do_not_use_up_the_limit(nexus):
    nexus.http.post("/api/users", headers=nexus.admin, json={"email": "often@demo.local", "role": "approver", "password": "often-password-1"})
    for _ in range(14):
        nexus.login("often@demo.local", "often-password-1")


def test_sign_out_and_password_change_end_sessions(nexus):
    user = nexus.http.post("/api/users", headers=nexus.admin, json={
        "email": "temp@demo.local", "role": "approver", "password": "first-password-1"}).json()
    session = nexus.login("temp@demo.local", "first-password-1")
    assert nexus.http.post("/api/auth/logout", headers=session).status_code == 204
    assert nexus.http.get("/api/auth/me", headers=session).status_code == 401
    session = nexus.login("temp@demo.local", "first-password-1")
    nexus.http.patch(f"/api/users/{user['id']}", headers=nexus.admin, json={"password": "second-password-2"})
    assert nexus.http.get("/api/auth/me", headers=session).status_code == 401


def test_credential_scopes_expiry_rotation_and_revocation(nexus):
    agent = nexus.new_agent(scopes=["docs.search_*"])
    assert nexus.call(agent["headers"], "docs", "search_docs", {"query": "x"})["status"] == "success"
    assert "scopes" in nexus.call(agent["headers"], "docs", "get_doc", {"name": "auth-runbook.md"})["error"]

    url = f"/api/agents/{agent['id']}/credentials"
    rotated = nexus.http.post(url, headers=nexus.admin, json={"revoke_others": True}).json()
    fresh = {"Authorization": f"Bearer {rotated['api_key']}"}
    assert nexus.http.get("/api/executions", headers=agent["headers"]).status_code == 401
    assert nexus.http.get("/api/executions", headers=fresh).status_code == 200
    assert "api_key" not in nexus.http.get(url, headers=nexus.admin).text

    from datetime import timedelta

    from nexus.db.models import AgentCredential
    from nexus.db.session import db_session
    from nexus.util import utcnow

    with db_session() as db:
        db.get(AgentCredential, rotated["id"]).expires_at = utcnow() - timedelta(seconds=1)
    assert nexus.http.get("/api/executions", headers=fresh).status_code == 401

    last = nexus.http.post(url, headers=nexus.admin, json={}).json()
    assert nexus.http.delete(f"{url}/{last['id']}", headers=nexus.admin).status_code == 204
    assert nexus.http.get("/api/executions", headers={"Authorization": f"Bearer {last['api_key']}"}).status_code == 401


def test_deactivated_agent_is_locked_out(nexus):
    agent = nexus.new_agent()
    nexus.http.patch(f"/api/agents/{agent['id']}", headers=nexus.admin, json={"active": False})
    assert nexus.http.get("/api/executions", headers=agent["headers"]).status_code == 401


def test_tenants_are_isolated(nexus):
    assert nexus.http.post("/api/organizations", headers=nexus.admin, json={"slug": "acme", "name": "Acme"}).status_code == 201
    acme = {**nexus.admin, "X-Nexus-Org": "acme"}
    created = nexus.http.post("/api/users", headers=acme, json={"email": "boss@acme.test", "role": "org_admin", "password": "acme-password-1"})
    assert created.status_code == 201
    boss = nexus.login("boss@acme.test", "acme-password-1")

    for path in ("/api/agents", "/api/policies", "/api/mcp/servers", "/api/mcp/tools", "/api/approvals"):
        assert nexus.http.get(path, headers=boss).json() == [], path
    assert nexus.http.get("/api/executions", headers=boss).json()["total"] == 0
    names = {e["event_type"] for e in nexus.http.get("/api/audit/events", headers=boss).json()["items"]}
    assert names <= {"organization.created", "user.created", "auth.login"}

    # Knowing another tenant's ids is no help.
    policy = nexus.http.get("/api/policies", headers=nexus.admin).json()[0]["id"]
    agent = nexus.http.get("/api/agents", headers=nexus.admin).json()[0]["id"]
    server = nexus.server("docs")["id"]
    execution = nexus.call(nexus.as_agent("analytics-agent"), "postgres", "list_tables")["id"]
    held = nexus.call(nexus.as_agent("devops-agent"), "postgres", "execute", {"sql": "DELETE FROM transactions WHERE id=98"})
    approval = nexus.approval_for(held["id"])["id"]
    attempts = [
        ("PATCH", f"/api/policies/{policy}", {"effect": "allow"}), ("DELETE", f"/api/policies/{policy}", None),
        ("PATCH", f"/api/agents/{agent}", {"active": False}), ("POST", f"/api/agents/{agent}/credentials", {}),
        ("GET", f"/api/agents/{agent}/credentials", None), ("PATCH", f"/api/mcp/servers/{server}", {"enabled": False}),
        ("DELETE", f"/api/mcp/servers/{server}", None), ("POST", f"/api/mcp/servers/{server}/reconnect", None),
        ("GET", f"/api/mcp/servers/{server}/tools", None), ("GET", f"/api/executions/{execution}", None),
        ("GET", f"/api/executions/{execution}/events", None),
        ("POST", f"/api/approvals/{approval}/decide", {"approve": True, "reason": "x"}), ("POST", f"/api/approvals/{approval}/cancel", None),
        ("POST", "/api/playground/execute", {"agent_id": agent, "server_name": "docs", "tool_name": "search_docs", "arguments": {}}),
        ("POST", "/api/policies/check", {"agent_id": agent, "server_name": "docs", "tool_name": "x"}),
        ("POST", "/api/policies/simulate", {"remove": [policy]}),
    ]
    codes = {f"{m} {p}": nexus.http.request(m, p, headers=boss, json=b).status_code for m, p, b in attempts}
    assert set(codes.values()) == {404}, codes
    assert nexus.http.get("/api/agents", headers={**boss, "X-Nexus-Org": "default"}).status_code == 403


def test_privilege_escalation_is_refused(nexus):
    nexus.http.post("/api/users", headers=nexus.admin, json={"email": "org@demo.local", "role": "org_admin", "password": "org-password-123"})
    org_admin = nexus.login("org@demo.local", "org-password-123")
    new = {"email": "root@demo.local", "role": "super_admin", "password": "root-password-123"}
    assert nexus.http.post("/api/users", headers=org_admin, json=new).status_code == 403
    users = {u["email"]: u["id"] for u in nexus.http.get("/api/users", headers=org_admin).json()}
    takeover = nexus.http.patch(f"/api/users/{users['admin@demo.local']}", headers=org_admin, json={"password": "stolen-password-1"})
    assert takeover.status_code == 403
    assert nexus.http.patch(f"/api/users/{users['org@demo.local']}", headers=org_admin, json={"role": "super_admin"}).status_code == 403
