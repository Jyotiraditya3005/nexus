"""Human approval: who may decide, races, expiry, revalidation and crash recovery."""
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest

from support.harness import eventually


def merge(nexus, agent="code-review-agent", **extra):
    out = nexus.call(nexus.as_agent(agent), "github", "merge_pull_request", {"repository": "web-frontend", "pr_number": 999}, **extra)
    assert out["status"] == "awaiting_approval"
    return out, nexus.approval_for(out["id"])


def held_record(nexus, tag):
    """A held call whose real execution can be counted."""
    out = nexus.call(nexus.held["headers"], "flaky", "record_call", {"tag": tag})
    assert out["status"] == "awaiting_approval"
    return out, nexus.approval_for(out["id"])


@pytest.fixture(scope="module", autouse=True)
def held(nexus, flaky):
    nexus.allow("held", "flaky", effect="require_approval")
    nexus.held = nexus.new_agent("held")


def runs(nexus, tag):
    log = nexus.flaky_state / "calls.log"
    return log.read_text().splitlines().count(tag) if log.exists() else 0


def test_nothing_runs_until_a_person_approves(nexus):
    out, approval = held_record(nexus, "basic")
    assert runs(nexus, "basic") == 0
    done = nexus.decide("approver", approval["id"]).json()
    assert done["status"] == "approved" and done["votes"][0]["reviewer"] == "approver@demo.local"
    assert runs(nexus, "basic") == 1 and nexus.execution(out["id"])["status"] == "success"


def test_only_a_signed_in_person_with_the_role_can_decide(nexus):
    _, approval = merge(nexus)
    url, body = f"/api/approvals/{approval['id']}/decide", {"approve": True, "reason": "x"}
    for headers in (nexus.as_user("analyst"), nexus.service, nexus.as_agent("code-review-agent")):
        assert nexus.http.post(url, headers=headers, json=body).status_code == 403
    assert nexus.http.post(url, headers=nexus.as_user("approver"), json={**body, "reviewer": "ceo"}).status_code == 422


def test_critical_actions_need_two_different_people(nexus):
    out = nexus.call(nexus.as_agent("devops-agent"), "postgres", "execute", {"sql": "DELETE FROM transactions WHERE id=77"})
    approval = nexus.approval_for(out["id"])
    assert out["risk_level"] == "critical" and approval["required_approvals"] == 2
    assert nexus.decide("approver", approval["id"], reason=None).status_code == 422
    assert nexus.decide("approver", approval["id"]).json()["status"] == "pending"
    assert nexus.decide("approver", approval["id"]).status_code == 409
    assert nexus.execution(out["id"])["status"] == "awaiting_approval"
    assert nexus.decide("approver2", approval["id"]).json()["status"] == "approved"
    assert nexus.execution(out["id"])["status"] == "success"


def test_one_denial_is_final_and_needs_a_reason(nexus):
    out, approval = held_record(nexus, "denied")
    assert nexus.decide("approver", approval["id"], False, None).status_code == 422
    assert nexus.decide("approver", approval["id"], False, "not today").json()["status"] == "denied"
    assert nexus.decide("approver2", approval["id"]).status_code == 409
    assert runs(nexus, "denied") == 0 and "not today" in nexus.execution(out["id"])["error"]


def test_you_cannot_approve_your_own_playground_call(nexus):
    body = {"agent_id": nexus.held["id"], "server_name": "flaky", "tool_name": "record_call", "arguments": {"tag": "self"}}
    out = nexus.http.post("/api/playground/execute", headers=nexus.admin, json=body).json()
    approval = nexus.approval_for(out["id"])
    assert nexus.decide("admin", approval["id"]).status_code == 403
    assert nexus.decide("approver", approval["id"]).json()["status"] == "approved"


def test_simultaneous_decisions_run_the_call_exactly_once(nexus):
    nexus.as_user("approver"), nexus.as_user("approver2"), nexus.admin  # sign in first
    for i in range(5):
        _, approval = held_record(nexus, f"race-{i}")
        barrier = threading.Barrier(3)

        def decide(who, approval_id=approval["id"], gate=barrier):
            gate.wait()
            return nexus.decide(who, approval_id).status_code

        with ThreadPoolExecutor(3) as pool:
            codes = sorted(pool.map(decide, ["approver", "approver2", "admin"]))
        assert codes == [200, 409, 409] and runs(nexus, f"race-{i}") == 1


def test_a_request_can_be_cancelled_by_its_agent(nexus):
    out, approval = held_record(nexus, "cancelled")
    r = nexus.http.post(f"/api/approvals/{approval['id']}/cancel", headers=nexus.held["headers"])
    assert r.json()["status"] == "cancelled" and nexus.execution(out["id"])["status"] == "cancelled"
    assert nexus.decide("approver", approval["id"]).status_code == 409


def test_requests_expire(nexus):
    from nexus.db.models import Approval
    from nexus.db.session import db_session
    from nexus.util import utcnow

    out, approval = held_record(nexus, "expired")
    with db_session() as db:
        db.get(Approval, approval["id"]).expires_at = utcnow() - timedelta(seconds=1)
    assert nexus.decide("approver", approval["id"]).status_code == 409
    eventually(lambda: nexus.execution(out["id"])["status"] == "expired")
    assert runs(nexus, "expired") == 0


@pytest.mark.parametrize("change", ["policy", "agent", "key", "server"])
def test_everything_is_checked_again_after_approval(nexus, change):
    """What was true when the call was requested may not be true when it is approved."""
    policy = nexus.allow(f"stale-{change}", "docs", effect="require_approval")
    agent = nexus.new_agent(f"stale-{change}")
    out = nexus.call(agent["headers"], "docs", "search_docs", {"query": "auth"})
    approval = nexus.approval_for(out["id"])
    server = nexus.server("docs")["id"]
    if change == "policy":
        nexus.http.delete(f"/api/policies/{policy['id']}", headers=nexus.admin)
    elif change == "agent":
        nexus.http.patch(f"/api/agents/{agent['id']}", headers=nexus.admin, json={"active": False})
    elif change == "key":
        nexus.http.post(f"/api/agents/{agent['id']}/credentials", headers=nexus.admin, json={"revoke_others": True})
    else:
        nexus.http.patch(f"/api/mcp/servers/{server}", headers=nexus.admin, json={"enabled": False})
    assert nexus.decide("approver", approval["id"]).status_code == 200
    final = nexus.execution(out["id"])
    assert final["status"] == "denied" and "refused after approval" in final["error"]
    if change == "server":
        nexus.http.patch(f"/api/mcp/servers/{server}", headers=nexus.admin, json={"enabled": True})


def test_a_call_that_became_more_dangerous_needs_approval_again(nexus):
    """One person approves a high-risk merge. Before it runs, the server is reclassified as production: now it is critical."""
    from nexus.db.models import Approval, ApprovalStatus, ApprovalVote, Execution, ExecutionStatus
    from nexus.db.session import db_session

    out, approval = merge(nexus)
    assert (approval["risk_level"], approval["required_approvals"]) == ("high", 1)
    server = f"/api/mcp/servers/{nexus.server('github')['id']}"
    nexus.http.patch(server, headers=nexus.admin, json={"environment": "production"})
    try:
        first = nexus.decide("approver", approval["id"]).json()
        assert first["status"] == "pending" and first["required_approvals"] == 2 and first["round"] == 2
        assert first["risk_level"] == "critical" and first["votes"] == [], "the earlier vote was for a safer call"
        assert nexus.execution(out["id"])["status"] == "awaiting_approval"
        assert nexus.decide("approver", approval["id"]).json()["status"] == "pending", "the same person may vote on the new risk"
        assert nexus.decide("approver", approval["id"]).status_code == 409, "but only once"
        assert nexus.decide("approver2", approval["id"]).json()["status"] == "approved"
        assert nexus.execution(out["id"])["finished_at"]
        trail = nexus.http.get(f"/api/executions/{out['id']}/events", headers=nexus.admin).json()
        asked = [e["detail"] for e in trail if e["event_type"] == "approval.requested"]
        assert len(asked) == 2 and "rose from high to critical" in asked[1]["reason"]

        # The same through the recovery worker, not a person's click.
        nexus.http.patch(server, headers=nexus.admin, json={"environment": "development"})
        out, approval = merge(nexus)
        nexus.http.patch(server, headers=nexus.admin, json={"environment": "production"})
        with db_session() as db:
            user = db.query(ApprovalVote).first()
            db.add(ApprovalVote(approval_id=approval["id"], user_id=user.user_id, reviewer=user.reviewer, round=1, approve=True))
            db.get(Approval, approval["id"]).status = ApprovalStatus.approved
            db.get(Execution, out["id"]).status = ExecutionStatus.approved
        eventually(lambda: nexus.approval_for(out["id"])["round"] == 2)
        assert nexus.execution(out["id"])["status"] == "awaiting_approval"
    finally:
        nexus.http.patch(server, headers=nexus.admin, json={"environment": "development"})


def test_approved_work_survives_a_crash_and_unknown_outcomes_are_not_retried(nexus):
    from nexus.db.models import Approval, ApprovalStatus, Execution, ExecutionStatus
    from nexus.db.session import db_session
    from nexus.util import utcnow

    queued, queued_approval = held_record(nexus, "crash-before-start")
    running, running_approval = held_record(nexus, "crash-while-running")
    waiting, waiting_approval = held_record(nexus, "still-waiting")
    with db_session() as db:  # the states a process killed at the worst moment leaves behind
        for a in (queued_approval, running_approval):
            db.get(Approval, a["id"]).status = ApprovalStatus.approved
        db.get(Execution, queued["id"]).status = ExecutionStatus.approved
        ex = db.get(Execution, running["id"])
        ex.status, ex.lease_expires_at = ExecutionStatus.running, utcnow() - timedelta(seconds=1)
    nexus.restart()
    eventually(lambda: nexus.execution(queued["id"])["status"] == "success", 15)
    eventually(lambda: nexus.execution(running["id"])["status"] == "interrupted")
    assert runs(nexus, "crash-before-start") == 1 and runs(nexus, "crash-while-running") == 0
    assert nexus.decide("approver", waiting_approval["id"]).json()["status"] == "approved"
    assert nexus.execution(waiting["id"])["status"] == "success"


def test_a_call_finishes_even_if_the_client_disconnects(nexus, flaky):
    import httpx

    with pytest.raises(httpx.ReadTimeout):
        httpx.post(
            f"{nexus.base}/api/tools/execute", headers=flaky["headers"], timeout=0.4,
            json={"server_name": "flaky", "tool_name": "slow", "arguments": {"seconds": 1, "tag": "abandoned"}},
        )
    eventually(lambda: runs(nexus, "abandoned") == 1)
    latest = nexus.http.get("/api/executions", params={"tool_name": "slow"}, headers=nexus.admin).json()["items"][0]
    eventually(lambda: nexus.execution(latest["id"])["status"] == "success")


@pytest.mark.parametrize("source", ["rest", "mcp"])
def test_webhook_notification_leaves_out_the_arguments(nexus, monkeypatch, source):
    sent = []

    async def capture(url, payload):
        sent.append(payload)

    from nexus.config import get_settings

    monkeypatch.setattr("nexus.gateway.notify._send", capture)
    monkeypatch.setattr(get_settings(), "approval_webhook_url", "http://hook.test")
    if source == "rest":
        held_record(nexus, "very-private-argument")
    else:
        from test_mcp_ingress import call

        held = call(nexus, nexus.held["headers"], "flaky__record_call", {"tag": "very-private-argument"})
        assert held.structured_content["status"] == "awaiting_approval"
    eventually(lambda: sent)
    assert len(sent) == 1
    assert "record_call" in sent[0]["text"] and "very-private-argument" not in json.dumps(sent)
