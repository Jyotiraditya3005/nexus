"""Policy versions, rollback, simulation, and the security copilot."""
import json
from types import SimpleNamespace

import pytest


def get(nexus, path, **params):
    r = nexus.http.get(path, headers=nexus.admin, params=params)
    assert r.status_code == 200, r.text
    return r.json()


def post(nexus, path, body=None):
    return nexus.http.post(path, headers=nexus.admin, json=body or {})


def test_versions_and_rollback(nexus):
    before = {p["name"]: p for p in get(nexus, "/api/policies")}
    version = get(nexus, "/api/policies/versions")[0]["version"]
    created = nexus.allow("v-role", "docs", conditions={"operation": ["read"]}, rate_limit_per_min=3)
    nexus.http.patch(f"/api/policies/{created['id']}", headers=nexus.admin, json={"rate_limit_per_min": None, "effect": "deny"})
    changed = next(p for p in get(nexus, "/api/policies") if p["id"] == created["id"])
    assert changed["rate_limit_per_min"] is None and changed["effect"] == "deny" and changed["conditions"] == {"operation": ["read"]}
    assert get(nexus, "/api/policies/versions")[0]["version"] == version + 2
    assert post(nexus, f"/api/policies/versions/{version}/rollback").json() == {"version": version + 3}
    assert {p["name"]: p for p in get(nexus, "/api/policies")} == before
    assert get(nexus, "/api/policies/versions")[0]["changed_by"] == "admin@demo.local"
    assert post(nexus, "/api/policies/versions/9999/rollback").status_code == 404


def test_simulation_replays_history_without_side_effects(nexus):
    for _ in range(3):
        nexus.call(nexus.as_agent("analytics-agent"), "postgres", "query", {"sql": "SELECT 1", "max_rows": 5000})
    policy = next(p for p in get(nexus, "/api/policies") if p["name"] == "analyst-pg-read")
    version = get(nexus, "/api/policies/versions")[0]["version"]
    capped = {"arguments": [{"path": "max_rows", "op": "lte", "value": 1000}]}
    report = post(nexus, "/api/policies/simulate", {"update": {policy["id"]: {"conditions": capped}}}).json()
    assert report["stricter"] == 3 and report["looser"] == 0 and {c["after"] for c in report["changes"]} == {"deny"}
    removed = post(nexus, "/api/policies/simulate", {"remove": [policy["id"]]}).json()
    assert removed["stricter"] >= 3
    assert get(nexus, "/api/policies/versions")[0]["version"] == version


def test_check_explains_a_call_without_making_it(nexus):
    agents = {a["name"]: a["id"] for a in get(nexus, "/api/agents")}
    total = get(nexus, "/api/executions")["total"]
    body = {"agent_id": agents["devops-agent"], "server_name": "postgres", "tool_name": "execute", "arguments": {}}
    out = post(nexus, "/api/policies/check", body).json()
    assert out["effect"] == "require_approval" and out["risk"]["level"] == "critical" and "required" in out["argument_problem"]
    assert get(nexus, "/api/executions")["total"] == total


def test_registry_and_gateway_agree_on_risk(nexus):
    """The dashboard's risk label and the gateway's decision come from the same engine."""
    agent = {a["name"]: a["id"] for a in get(nexus, "/api/agents")}["devops-agent"]
    servers = {s["id"]: s["name"] for s in get(nexus, "/api/mcp/servers")}
    for tool in get(nexus, "/api/mcp/tools"):
        body = {"agent_id": agent, "server_name": servers[tool["server_id"]], "tool_name": tool["name"]}
        risk = post(nexus, "/api/policies/check", body).json()["risk"]
        assert (risk["score"], risk["level"]) == (tool["risk_score"], tool["risk_level"]), tool["name"]


@pytest.mark.parametrize("bad", [{"conditions": {"typo": 1}}, {"effect": "maybe"}, {"priority": -1}, {"rate_limit_per_min": 0}, {"x": 1}])
def test_invalid_policies_are_refused(nexus, bad):
    body = {"name": "n", "role": "r", "server_name": "docs", "tool_pattern": "*", "effect": "allow", **bad}
    assert post(nexus, "/api/policies", body).status_code == 422


# ------------------------------------------------------------- copilot --
def analyze(nexus, **params):
    return get(nexus, "/api/security/analyze", **params)


def test_a_denied_attempt_is_not_counted_as_use(nexus):
    policy = nexus.allow("copilot-role", "docs", "get_doc", budget_per_day=1)
    nexus.allow("copilot-role", "docs", "search_docs")
    agent = nexus.new_agent("copilot-role")
    nexus.call(agent["headers"], "docs", "search_docs", {"query": "x"})
    for _ in range(6):
        nexus.call(agent["headers"], "github", "delete_repository")
    report = analyze(nexus, role="copilot-role")
    by_category = {f["category"]: f for f in report["findings"]}
    assert report["calls"] == {"permitted": 1, "denied": 6}, "counts respect the role filter"
    assert by_category["unused_permission"]["proposed_change"] == {"action": "delete", "policy_id": policy["id"]}
    assert by_category["repeated_denials"]["evidence"] == {"denied_24h": 6}
    # The proposal can be simulated, and is only applied by a person through the normal API.
    assert post(nexus, "/api/policies/simulate", {"remove": [policy["id"]]}).status_code == 200


def fake_claude(monkeypatch, reply):
    from nexus.config import get_settings

    class Client:
        def __init__(self, **kw):
            self.messages = SimpleNamespace(create=lambda **k: SimpleNamespace(content=[SimpleNamespace(type="text", text=reply)]))

    monkeypatch.setattr("anthropic.Anthropic", Client)
    monkeypatch.setattr(get_settings(), "anthropic_api_key", "test")


def test_model_output_is_validated_and_cannot_add_findings(nexus, monkeypatch):
    fake_claude(monkeypatch, json.dumps({"summary": "All good.", "comments": {"invented-finding": "x"}}))
    report = analyze(nexus)
    assert report["engine"] == "rules+claude" and report["summary"] == "All good." and report["comments"] == {}


@pytest.mark.parametrize("reply", ["not json", '{"summary": "x", "grant": "admin"}', '{"summary": 5}'])
def test_invalid_model_output_falls_back(nexus, monkeypatch, reply):
    fake_claude(monkeypatch, reply)
    report = analyze(nexus)
    assert report["engine"] == "rules" and "engine_error" in report and report["findings"]


def test_trends(nexus):
    days = get(nexus, "/api/security/trends")
    assert len(days) in (1, 2) and sum(d["calls"] for d in days) == get(nexus, "/api/executions")["total"]
