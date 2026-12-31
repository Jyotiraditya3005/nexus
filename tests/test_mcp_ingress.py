"""NEXUS as an MCP server, used by the official MCP client."""
import asyncio

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client


def with_client(nexus, headers, work):
    async def main():
        async with httpx2.AsyncClient(headers=headers, timeout=20) as http:
            async with Client(streamable_http_client(f"{nexus.base}/mcp", http_client=http)) as client:
                return await work(client)

    return asyncio.run(main())


def names(nexus, headers):
    async def work(client):
        return {t.name for t in (await client.list_tools()).tools}

    return with_client(nexus, headers, work)


def call(nexus, headers, tool, arguments=None, **kw):
    async def work(client):
        return await client.call_tool(tool, arguments or {}, **kw)

    return with_client(nexus, headers, work)


def test_each_agent_sees_only_its_tools(nexus):
    assert names(nexus, nexus.as_agent("analytics-agent")) == {"postgres__query", "postgres__list_tables", "nexus__get_execution"}
    engineer = names(nexus, nexus.as_agent("code-review-agent"))
    assert "github__merge_pull_request" in engineer and "github__delete_repository" not in engineer
    scoped = nexus.new_agent(scopes=["docs.search_docs"])
    assert names(nexus, scoped["headers"]) == {"docs__search_docs", "nexus__get_execution"}


def test_calls_run_the_same_pipeline(nexus):
    ok = call(nexus, nexus.as_agent("analytics-agent"), "postgres__query", {"sql": "SELECT 1 AS one"})
    assert not ok.is_error and ok.structured_content["rows"] == [{"one": 1}]
    latest = nexus.http.get("/api/executions", headers=nexus.admin).json()["items"][0]
    assert latest["source"] == "mcp" and latest["agent_name"] == "analytics-agent"
    hidden = call(nexus, nexus.as_agent("analytics-agent"), "github__delete_repository", {"repository": "payments-prod"})
    assert hidden.is_error and hidden.structured_content["status"] == "denied"
    assert call(nexus, nexus.as_agent("analytics-agent"), "nonsense").is_error
    failed = call(nexus, nexus.as_agent("analytics-agent"), "postgres__query", {"sql": "DELETE FROM transactions"})
    assert failed.is_error and "not authorized" in failed.structured_content["message"]


def test_a_held_call_can_be_followed_to_its_result(nexus):
    agent = nexus.as_agent("code-review-agent")
    pr = call(nexus, agent, "github__create_pull_request", {"repository": "payments-prod", "title": "t", "head": "h"})
    held = call(nexus, agent, "github__merge_pull_request", {"repository": "payments-prod", "pr_number": pr.structured_content["number"]})
    execution = held.structured_content["execution_id"]
    assert held.structured_content["status"] == "awaiting_approval" and "has not run" in held.structured_content["message"]
    nexus.decide("approver", nexus.approval_for(execution)["id"])
    assert call(nexus, agent, "nexus__get_execution", {"execution_id": execution}).structured_content["state"] == "merged"
    assert call(nexus, nexus.as_agent("devops-agent"), "nexus__get_execution", {"execution_id": execution}).is_error


def test_idempotency_and_justification_travel_in_meta(nexus):
    meta = {"nexus/idempotencyKey": "mcp-1", "nexus/justification": "release 4.2"}
    agent = nexus.as_agent("code-review-agent")
    args = {"repository": "web-frontend", "title": "one issue"}
    first, second = (call(nexus, agent, "github__create_issue", args, meta=meta) for _ in range(2))
    assert first.structured_content["number"] == second.structured_content["number"]
    latest = nexus.http.get("/api/executions", params={"tool_name": "create_issue"}, headers=nexus.admin).json()
    assert latest["total"] == 1 and latest["items"][0]["justification"] == "release 4.2"


def test_only_agent_keys_open_the_endpoint(nexus):
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    for headers in ({}, {"Authorization": "Bearer nexus_wrong"}, nexus.admin, nexus.service):
        r = nexus.http.post("/mcp", headers=headers, json=body)
        assert r.status_code == 401 and r.headers["www-authenticate"] == "Bearer"
    evil = {**nexus.as_agent("analytics-agent"), "Origin": "https://evil.example"}
    assert nexus.http.post("/mcp", headers=evil, json=body).status_code == 403
