"""The call pipeline against real MCP subprocesses."""
import threading
import time

from support.harness import eventually


def test_an_allowed_call_runs_and_is_fully_explained(nexus):
    out = nexus.call(nexus.as_agent("analytics-agent"), "postgres", "query", {"sql": "SELECT count(*) AS n FROM transactions"})
    assert out["status"] == "success" and out["result"]["rows"] == [{"n": 5}]
    assert out["risk_score"] == 30 and out["policy_version"] >= 1 and out["policy_reason"] == "matched policy 'analyst-pg-read'"
    events = nexus.http.get(f"/api/executions/{out['id']}/events", headers=nexus.admin).json()
    assert [e["event_type"] for e in events] == ["tool.requested", "policy.allowed", "tool.started", "tool.completed"]
    assert {e["correlation_id"] for e in events} == {out["correlation_id"]}


def test_denied_without_a_policy_and_reveals_nothing(nexus):
    agent = nexus.as_agent("analytics-agent")
    real = nexus.call(agent, "github", "search_code")
    imaginary = nexus.call(agent, "nope", "nothing")
    assert real["status"] == imaginary["status"] == "denied" and real["error"] == imaginary["error"]


def test_arguments_are_checked_against_the_tool_schema(nexus):
    out = nexus.call(nexus.as_agent("analytics-agent"), "postgres", "query", {"sql": 5})
    assert out["status"] == "failed" and "invalid arguments at sql" in out["error"] and out["duration_ms"] is None


def test_secrets_never_reach_responses_or_the_log(nexus, flaky):
    out = nexus.call(flaky["headers"], "flaky", "echo", {"value": "key sk_live_abcdef1234567890abcd"})
    leaked = nexus.call(flaky["headers"], "flaky", "leak")
    assert leaked["status"] == "failed" and "cannot connect" in leaked["error"]
    seen = str(out) + str(leaked) + nexus.http.get("/api/audit/events", headers=nexus.admin).text
    assert "sk_live_abcdef" not in seen and "hunter2secret" not in seen


def test_payloads_are_encrypted_on_disk(nexus):
    marker = "plaintext-marker-8361"
    nexus.call(nexus.as_agent("analytics-agent"), "postgres", "query", {"sql": f"SELECT '{marker}' AS x"})
    from sqlalchemy import text

    from nexus.db.session import get_engine

    with get_engine().connect() as conn:
        rows = conn.execute(text("SELECT arguments, result FROM executions")).all()
    assert rows and not any(marker in str(r) for r in rows)


def test_idempotency_key_runs_once(nexus, flaky):
    def send(arguments):
        return nexus.http.post(
            "/api/tools/execute", headers={**flaky["headers"], "Idempotency-Key": "order-1"},
            json={"server_name": "flaky", "tool_name": "record_call", "arguments": arguments},
        )

    first, again = send({"tag": "once"}), send({"tag": "once"})
    assert first.json()["id"] == again.json()["id"] and again.headers["idempotent-replay"] == "true"
    assert (nexus.flaky_state / "calls.log").read_text().splitlines().count("once") == 1
    assert send({"tag": "different"}).status_code == 409


def test_no_database_connection_is_held_during_the_upstream_call(nexus, flaky):
    from nexus.db.session import get_engine

    before = nexus.call(flaky["headers"], "flaky", "echo", {"value": "x"})
    assert before["status"] == "success"
    thread = threading.Thread(target=nexus.call, args=(flaky["headers"], "flaky", "slow", {"seconds": 1.2}))
    thread.start()
    running = eventually(
        lambda: nexus.http.get("/api/executions", params={"status": "running"}, headers=nexus.admin).json()["items"]
    )
    assert running[0]["tool_name"] == "slow", "the running state is committed and visible to others"
    samples = []
    for _ in range(20):
        samples.append(get_engine().pool.checkedout())
        time.sleep(0.02)
    thread.join()
    assert min(samples) == 0


def test_timeouts_are_reported_and_do_not_block_other_servers(nexus, flaky):
    results = {}
    thread = threading.Thread(target=lambda: results.update(nexus.call(flaky["headers"], "flaky", "slow", {"seconds": 4})))
    thread.start()
    started = time.monotonic()
    assert nexus.call(nexus.as_agent("code-review-agent"), "docs", "search_docs", {"query": "auth"})["status"] == "success"
    assert time.monotonic() - started < 1.5
    thread.join()
    assert results["status"] == "failed" and "may still have taken effect" in results["error"]


def test_rate_limit_is_per_agent_not_per_role(nexus):
    nexus.allow("limited", "docs", "search_docs", rate_limit_per_min=2)
    one, two = nexus.new_agent("limited"), nexus.new_agent("limited")
    outcomes = [nexus.call(one["headers"], "docs", "search_docs", {"query": "x"})["status"] for _ in range(3)]
    assert outcomes == ["success", "success", "denied"]
    assert nexus.call(two["headers"], "docs", "search_docs", {"query": "x"})["status"] == "success"


def test_risk_forces_approval_even_when_policy_allows(nexus):
    nexus.allow("bold", "github")
    agent = nexus.new_agent("bold")
    assert nexus.call(agent["headers"], "github", "search_code", {"repository": "web-frontend", "query": "x"})["status"] == "success"
    out = nexus.call(agent["headers"], "github", "delete_repository", {"repository": "web-frontend"})
    assert out["status"] == "awaiting_approval" and out["policy_decision"] == "allow" and out["risk_level"] == "high"


def test_repeated_denials_raise_the_risk_score(nexus):
    nexus.allow("suspicious", "docs", "search_docs")
    agent = nexus.new_agent("suspicious")
    calm = nexus.call(agent["headers"], "docs", "search_docs", {"query": "x"})
    for _ in range(5):
        nexus.call(agent["headers"], "github", "delete_repository", {})
    alert = nexus.call(agent["headers"], "docs", "search_docs", {"query": "x"})
    assert alert["risk_score"] == calm["risk_score"] + 20


def test_playground_runs_as_an_agent_and_names_the_person(nexus):
    agent = nexus.new_agent("data_analyst")
    body = {"agent_id": agent["id"], "server_name": "postgres", "tool_name": "list_tables", "arguments": {}}
    assert nexus.http.post("/api/playground/execute", headers=nexus.as_user("analyst"), json=body).status_code == 403
    out = nexus.http.post("/api/playground/execute", headers=nexus.admin, json=body).json()
    assert out["status"] == "success" and out["submitted_by"] == "admin@demo.local" and out["agent_name"] == agent["name"]


def test_oversized_and_malformed_requests(nexus):
    agent = nexus.as_agent("analytics-agent")
    big = {"server_name": "postgres", "tool_name": "query", "arguments": {"sql": "x" * 1_100_000}}
    assert nexus.http.post("/api/tools/execute", headers=agent, json=big).status_code == 413
    typo = {"server_name": "postgres", "tool_name": "query", "argumets": {}}
    assert nexus.http.post("/api/tools/execute", headers=agent, json=typo).status_code == 422


def test_payload_retention_erases_data_but_keeps_the_record(nexus, monkeypatch):
    from datetime import timedelta

    from nexus.config import get_settings
    from nexus.db.models import Execution
    from nexus.db.session import db_session
    from nexus.gateway.core import purge_payloads

    out = nexus.call(nexus.as_agent("analytics-agent"), "postgres", "list_tables")
    with db_session() as db:
        ex = db.get(Execution, out["id"])
        ex.finished_at -= timedelta(days=10)
    monkeypatch.setattr(get_settings(), "payload_retention_days", 7)
    assert purge_payloads() == 1
    kept = nexus.execution(out["id"])
    assert kept["arguments"] is None and kept["result"] is None and kept["status"] == "success"
    assert nexus.http.get("/api/audit/verify", headers=nexus.admin).json()["valid"]


def test_overview_and_metrics_use_real_aggregates(nexus):
    stats = nexus.http.get("/api/stats/overview", headers=nexus.admin).json()
    total = nexus.http.get("/api/executions", headers=nexus.admin).json()["total"]
    assert stats["calls"] == total == sum(h["allowed"] + h["blocked"] for h in stats["hourly"]) and stats["blocked"] >= 1
    text = nexus.http.get("/metrics").text
    assert 'nexus_tool_requests_total{decision="deny",source="rest"}' in text and "nexus_gateway_overhead_seconds_bucket" in text
