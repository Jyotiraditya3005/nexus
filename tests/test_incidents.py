def incidents(nexus, headers=None):
    r = nexus.http.get("/api/security/incidents", headers=headers or nexus.admin)
    assert r.status_code == 200, r.text
    return {i["agent_name"]: i for i in r.json()["incidents"]}


def test_calls_are_grouped_into_incidents_by_severity(nexus):
    nexus.allow("quiet", "docs")
    quiet, prober, leaker = nexus.new_agent("quiet"), nexus.new_agent("quiet"), nexus.new_agent("quiet")
    for _ in range(5):
        nexus.call(quiet["headers"], "docs", "search_docs", {"query": "x"})
    nexus.call(quiet["headers"], "github", "search_code")  # one refusal is policy doing its job
    for _ in range(3):
        nexus.call(prober["headers"], "github", "delete_repository")
    nexus.call(leaker["headers"], "docs", "search_docs", {"query": "sk_live_abcdef1234567890abcd"})
    nexus.call(leaker["headers"], "github", "create_issue")
    found = incidents(nexus)
    assert quiet["name"] not in found
    assert found[prober["name"]]["severity"] == "high" and found[prober["name"]]["signals"] == {"denied": 3, "destructive attempt": 3}
    assert found[leaker["name"]]["severity"] == "critical" and len(found[leaker["name"]]["calls"]) == 2
    assert "sk_live" not in str(found)


def test_overview_breakdowns_add_up(nexus):
    stats = nexus.http.get("/api/stats/overview", headers=nexus.admin).json()
    assert sum(stats["by_outcome"].values()) == sum(stats["by_risk"].values()) == stats["calls"]
    assert stats["top_tools"][0]["allowed"] + stats["top_tools"][0]["blocked"] >= stats["top_tools"][-1]["allowed"]
