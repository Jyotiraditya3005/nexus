"""Upstream access belongs to an organization: credentials, hosts, folders and classification."""
import json

import pytest

from nexus.config import get_settings
from nexus.registry.catalog import Template, check_remote_url, spec_for, templates
from support.harness import Nexus

DEPLOYMENT = {
    "MCP_POSTGRES_READ_DSN": "postgresql://shared:deployment-secret@db.internal/prod", "MCP_GITHUB_TOKEN": "deployment-token",
    "MCP_GITHUB_REPOS": "corp/secret", "MCP_DOCS_DIR": "", "NEXUS_MCP_SECRET_X": "deployment-remote",
    "NEXUS_CONNECTOR_HOSTS": "db.internal,acme@acme-db.example:5432,*@public-db.example",
    "NEXUS_ALLOWED_REMOTE_HOSTS": "tools.internal,acme@acme-tools.example",
}


@pytest.fixture(scope="module")
def two(tmp_path_factory):
    """One deployment with its own credentials, and a second organization with its own administrator."""
    root = tmp_path_factory.mktemp("connectors")
    (root / "docs").mkdir()
    (root / "docs" / "internal.md").write_text("deployment-only document about fraud")
    nexus = Nexus(root / "data", **{**DEPLOYMENT, "MCP_DOCS_DIR": str(root / "docs"), "NEXUS_CONNECT_TIMEOUT_SECONDS": "3"}).start()
    nexus.http.post("/api/organizations", headers=nexus.admin, json={"slug": "acme", "name": "Acme"})
    in_acme = {**nexus.admin, "X-Nexus-Org": "acme"}
    for email, headers in (("boss@acme.test", in_acme), ("boss@corp.test", nexus.admin)):
        nexus.http.post("/api/users", headers=headers, json={"email": email, "role": "org_admin", "password": "a-long-password-1"})
    nexus.acme, nexus.corp = (nexus.login(e, "a-long-password-1") for e in ("boss@acme.test", "boss@corp.test"))
    yield nexus
    nexus.stop()


def register(nexus, headers, **body):
    return nexus.http.post("/api/mcp/servers", headers=headers, json=body)


def spec(nexus, server_id, slug):
    from nexus.db.models import MCPServer
    from nexus.db.session import db_session

    with db_session() as db:
        server = db.get(MCPServer, server_id)
    return spec_for(server, slug)


def test_another_organization_cannot_borrow_the_deployments_credentials(two):
    for template in ("postgresql", "github-api"):
        r = register(two, two.acme, name="x", template=template)
        assert r.status_code == 422 and "its own connection settings" in r.text
    assert register(two, two.acme, name="x", url="https://acme-tools.example/mcp", auth_env="NEXUS_MCP_SECRET_X").status_code == 403


def test_own_credentials_replace_the_deployments_and_are_never_shown(two):
    dsn = "postgresql://acme:acme-secret@acme-db.example/app"
    created = register(two, two.acme, name="own-db", template="postgresql", config={"MCP_POSTGRES_READ_DSN": dsn})
    assert created.status_code == 201 and created.json()["own_credentials"] is True and "acme-secret" not in created.text
    env = spec(two, created.json()["id"], "acme").env
    assert env["MCP_POSTGRES_READ_DSN"] == dsn and "deployment" not in json.dumps(env)

    # Its own repository list must not be combined with the deployment's token.
    github = register(two, two.acme, name="own-gh", template="github-api", config={"MCP_GITHUB_REPOS": "corp/secret"})
    assert "MCP_GITHUB_TOKEN" not in spec(two, github.json()["id"], "acme").env

    seen = "".join(two.http.get(p, headers=two.acme).text for p in ("/api/mcp/servers", "/api/audit/events", "/api/audit/export"))
    assert "acme-secret" not in seen
    from sqlalchemy import text

    from nexus.db.session import get_engine

    with get_engine().connect() as conn:
        assert "acme-secret" not in str(conn.execute(text("SELECT config FROM mcp_servers")).all())


def test_the_default_organization_still_uses_the_deployments_credentials(two):
    created = register(two, two.admin, name="shared-db", template="postgresql").json()
    assert spec(two, created["id"], "default").env["MCP_POSTGRES_READ_DSN"] == DEPLOYMENT["MCP_POSTGRES_READ_DSN"]


@pytest.mark.parametrize("dsn", [
    "postgresql://a:b@db.internal/prod", "postgresql://a:b@acme-db.example:6000/x", "postgresql://a:b@acme-db.example,db.internal/x",
    "host=acme-db.example hostaddr=10.0.0.5", "host=acme-db.example passfile=/etc/passwd", "service=prod", "host=/var/run/postgresql",
    "dbname=x", "postgresql://a:sekrit@[bad",
])
def test_a_connection_string_reaches_only_the_organizations_hosts(two, dsn):
    r = register(two, two.acme, name="bad", template="postgresql", config={"MCP_POSTGRES_READ_DSN": dsn})
    assert r.status_code == 422 and "sekrit" not in r.text


def test_unknown_or_missing_settings_are_refused(two):
    for config in ({"PATH": "/tmp"}, {"MCP_POSTGRES_SCHEMAS": "x"}, {"MCP_GITHUB_API_URL": "http://10.0.0.1"}):
        assert register(two, two.acme, name="bad", template="postgresql", config=config).status_code == 422
    assert register(two, two.acme, name="bad", template="docs", config={"MCP_DOCS_DIR": "/etc"}).status_code == 422


def test_remote_hosts_are_allowed_per_organization(two):
    check_remote_url("https://acme-tools.example/mcp", "acme")
    check_remote_url("https://tools.internal/mcp", "default")
    for url, org in (("https://tools.internal/mcp", "acme"), ("https://acme-tools.example/mcp", "default")):
        with pytest.raises(ValueError, match="not allowed for this organization"):
            check_remote_url(url, org)


def test_each_organization_has_its_own_documents_and_demo_data(two):
    def ask(headers, server, tool, arguments):
        agent = two.http.post("/api/agents", headers=headers, json={"name": f"bot-{server}-{tool}", "role": "r"}).json()
        two.http.post("/api/policies", headers=headers, json={
            "name": f"p-{server}-{tool}", "role": "r", "server_name": server, "tool_pattern": tool, "effect": "allow"})
        return two.call({"Authorization": f"Bearer {agent['api_key']}"}, server, tool, arguments)["result"]

    assert register(two, two.acme, name="papers", template="docs").json()["status"] == "healthy"
    assert [r["doc"] for r in ask(two.admin, "docs", "search_docs", {"query": "deployment-only"})["results"]] == ["internal.md"]
    assert ask(two.acme, "papers", "search_docs", {"query": "deployment-only"})["results"] == []
    folders = [p.name for p in (two.data_dir / "tenants").iterdir()]
    assert len(folders) == 2


def test_catalog_entries_with_deployment_credentials_are_not_open_to_everyone(two, monkeypatch, tmp_path):
    entry = {"command": "/bin/true", "pass_env": ["BILLING_TOKEN"]}
    (tmp_path / "c.json").write_text(json.dumps({"private": entry, "open": {**entry, "organizations": ["*"]}, "acme-only": {**entry, "organizations": ["acme"]}}))
    monkeypatch.setattr(get_settings(), "server_catalog_path", str(tmp_path / "c.json"))
    names = lambda headers: {t["name"] for t in two.http.get("/api/mcp/templates", headers=headers).json()["templates"]}  # noqa: E731
    assert {"open", "acme-only"} <= names(two.acme) and "private" not in names(two.acme)
    assert {"open", "private"} <= names(two.admin) and "acme-only" not in names(two.admin)
    assert register(two, two.acme, name="x", template="private").status_code == 422


@pytest.mark.parametrize("change", [{"environment": "development"}, {"sensitive": False}])
def test_an_organization_admin_cannot_weaken_the_operators_classification(two, change):
    assert register(two, two.corp, name="weak", template="postgresql", **change).status_code == 403
    if not [s for s in two.http.get("/api/mcp/servers", headers=two.admin).json() if s["name"] == "classified"]:
        register(two, two.corp, name="classified", template="postgresql")
    server = two.server("classified")
    assert (server["environment"], server["sensitive"]) == ("production", True)
    url = f"/api/mcp/servers/{server['id']}"
    assert two.http.patch(url, headers=two.corp, json=change).status_code == 403
    assert two.http.patch(url, headers=two.admin, json=change).status_code == 200, "the platform operator may"
    two.http.patch(url, headers=two.admin, json={"environment": "production", "sensitive": True})


def test_making_a_server_stricter_is_always_allowed(two):
    url = f"/api/mcp/servers/{two.server('docs')['id']}"
    assert two.http.patch(url, headers=two.corp, json={"environment": "production", "sensitive": True}).status_code == 200
    assert two.http.patch(url, headers=two.corp, json={"environment": "development"}).status_code == 200, "back to the operator's own setting"
    remote = register(two, two.acme, name="r", url="https://acme-tools.example/mcp", environment="development")
    assert remote.status_code == 403, "an unclassified remote server counts as production"


def test_bundled_templates_are_well_formed():
    assert all(isinstance(t, Template) for t in templates().values())
    assert not any("DSN" in k or "TOKEN" in k for t in templates().values() if not t.settings for k in t.pass_env)
