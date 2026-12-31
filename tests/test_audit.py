"""Tamper evidence, search, export and the live stream."""
import csv
import io
import json
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from support.harness import eventually


def verify(nexus):
    return nexus.http.get("/api/audit/verify", headers=nexus.admin).json()


def sql(statement, **params):
    from sqlalchemy import text

    from nexus.db.session import get_engine

    with get_engine().begin() as conn:
        result = conn.execute(text(statement), params)
        return result.all() if result.returns_rows else None


def activity(nexus, n=3):
    for _ in range(n):
        nexus.call(nexus.as_agent("analytics-agent"), "postgres", "list_tables")


def test_the_chain_holds_under_concurrent_writers(nexus):
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(lambda _: nexus.call(nexus.as_agent("code-review-agent"), "docs", "search_docs", {"query": "a"}), range(40)))
    assert all(r["status"] == "success" for r in results)
    report = verify(nexus)
    assert report["valid"] and report["events_checked"] >= 160


@pytest.mark.parametrize(("change", "undo", "reason"), [
    ("UPDATE audit_events SET agent_name='someone-else' WHERE seq=5", "UPDATE audit_events SET agent_name=:v WHERE seq=5", "altered"),
    ("UPDATE audit_events SET seq=-5 WHERE seq=5", "UPDATE audit_events SET seq=5 WHERE seq=-5", None),
])
def test_edits_and_deletions_are_detected(nexus, change, undo, reason):
    activity(nexus)
    before = sql("SELECT agent_name FROM audit_events WHERE seq=5")[0][0]
    sql(change)
    report = verify(nexus)
    sql(undo, **({"v": before} if ":v" in undo else {}))
    assert not report["valid"] and (reason is None or reason in report["reason"])
    assert verify(nexus)["valid"]


def test_truncation_is_caught_by_the_signed_checkpoint(nexus):
    """Removing the newest events and rewinding the head leaves a consistent chain; only the checkpoint reveals it."""
    activity(nexus)
    assert nexus.http.post("/api/audit/checkpoint", headers=nexus.admin).json()["signature"]
    org, seq, digest = sql("SELECT org_id, seq, hash FROM audit_chain_heads")[0]
    previous = sql("SELECT hash FROM audit_events WHERE seq=:s", s=seq - 1)[0][0]
    sql("UPDATE audit_events SET org_id=(SELECT id FROM organizations LIMIT 1), seq=-1 WHERE seq=:s", s=seq)
    sql("UPDATE audit_chain_heads SET seq=:s, hash=:h", s=seq - 1, h=previous)
    sql("UPDATE audit_events SET seq=1000000 WHERE seq=-1")
    report = verify(nexus)
    sql("UPDATE audit_events SET seq=:s WHERE seq=1000000", s=seq)
    sql("UPDATE audit_chain_heads SET seq=:s, hash=:h", s=seq, h=digest)
    assert not report["valid"] and "checkpoint" in report["reason"]
    assert verify(nexus)["valid"]


def test_search_and_pagination(nexus):
    nexus.call(nexus.as_agent("analytics-agent"), "github", "search_code")
    get = lambda **p: nexus.http.get("/api/audit/events", params=p, headers=nexus.admin).json()  # noqa: E731
    assert {e["event_type"] for e in get(event_type="policy")["items"]} == {"policy.allowed", "policy.changed", "policy.denied"}
    assert {e["agent_name"] for e in get(agent_name="analytics-agent")["items"]} == {"analytics-agent"}
    assert get(event_type="%")["items"] == []
    seen, cursor = [], None
    while True:
        page = get(limit=50, **({"before_seq": cursor} if cursor else {}))
        seen += [e["seq"] for e in page["items"]]
        cursor = page["next_before_seq"]
        if cursor is None:
            break
    assert seen == list(range(seen[0], 0, -1))


def test_export(nexus):
    nexus.http.post("/api/agents", headers=nexus.admin, json={"name": "@SUM-A1", "role": "r"})
    rows = list(csv.DictReader(io.StringIO(nexus.http.get("/api/audit/export", headers=nexus.admin).text)))
    assert [int(r["seq"]) for r in rows] == list(range(1, len(rows) + 1))
    assert not any((v or "").startswith(("=", "+", "-", "@")) for r in rows for v in r.values()), "spreadsheet formulas are defused"
    as_json = nexus.http.get("/api/audit/export?format=json", headers=nexus.as_user("analyst")).json()
    assert len(as_json) == as_json[-1]["seq"] > len(rows) and as_json[-1]["event_type"] == "audit.exported"
    assert nexus.http.get("/api/audit/export", headers=nexus.as_user("approver")).status_code == 403


def read_stream(nexus, headers, count, started=None):
    events = []
    with nexus.http.stream("GET", "/api/stream/events", headers=headers) as r:
        assert r.status_code == 200 and "text/event-stream" in r.headers["content-type"]
        for line in r.iter_lines():
            if started and line.startswith(": connected"):
                started.set()
            if line.startswith("data: "):
                events.append(json.loads(line[6:]))
                if len(events) == count:
                    return events


def test_live_stream_and_lossless_resume(nexus):
    started, received = threading.Event(), []
    reader = threading.Thread(target=lambda: received.extend(read_stream(nexus, nexus.admin, 4, started)))
    reader.start()
    started.wait(5)
    activity(nexus, 1)
    reader.join(10)
    assert [e["event_type"] for e in received] == ["tool.requested", "policy.allowed", "tool.started", "tool.completed"]
    activity(nexus, 100)  # 400 events while disconnected: more than the old bus could hold
    resumed = read_stream(nexus, {**nexus.admin, "Last-Event-ID": str(received[-1]["seq"])}, 400)
    first = received[-1]["seq"] + 1
    assert [e["seq"] for e in resumed] == list(range(first, first + 400))


def test_stream_takes_no_credentials_from_the_url(nexus):
    token = nexus.admin["Authorization"].split()[1]
    assert nexus.http.get(f"/api/stream/events?token={token}").status_code == 401


def test_streams_are_released_on_disconnect(nexus):
    from nexus.gateway.events import bus

    read_stream(nexus, {**nexus.admin, "Last-Event-ID": "0"}, 1)
    eventually(lambda: bus.subscribers == 0)
