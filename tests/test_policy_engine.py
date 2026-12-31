from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from nexus.policy.engine import CallContext, PolicyDecision, Rule, consume_limits, evaluate, find_conflicts, might_permit
from nexus.policy.limiter import MemoryLimiter


def rule(name="r", effect="allow", tool="*", server="github", priority=100, role="eng", **kw):
    return Rule.from_dict({
        "id": name, "name": name, "role": role, "server_name": server, "tool_pattern": tool, "effect": effect,
        "priority": priority, **kw,
    })


def decide(rules, tool="search_code", server="github", role="eng", **kw):
    return evaluate(rules, CallContext(agent_name=kw.pop("agent", "bot"), role=role, server_name=server, tool_name=tool, **kw))


def test_denied_by_default():
    assert decide([]).effect == "deny"
    assert decide([rule(role="other")]).effect == "deny"
    assert decide([rule(server="docs")]).effect == "deny"
    assert decide([rule(enabled=False)]).effect == "deny"


def test_lowest_priority_number_wins():
    rules = [rule("all", priority=100), rule("no-delete", "deny", "delete_*", priority=1)]
    assert decide(rules, "delete_repository").effect == "deny"
    assert decide(rules, "search_code").effect == "allow"


@pytest.mark.parametrize("order", [1, -1])
def test_at_equal_priority_the_stricter_rule_wins_whatever_the_order(order):
    rules = [rule("a", "allow"), rule("b", "require_approval"), rule("c", "deny")][::order]
    assert decide(rules).effect == "deny"
    assert decide([r for r in rules if r.effect != "deny"]).effect == "require_approval"


def test_tool_patterns_are_case_sensitive():
    assert decide([rule(tool="search_*")], "SEARCH_code").effect == "deny"


def test_context_conditions():
    r = [rule(conditions={"environment": ["development"], "operation": ["read"], "agents": ["bot"], "max_risk_score": 30})]
    ok = dict(environment="development", operation="read", risk_score=30)
    assert decide(r, **ok).effect == "allow"
    for bad in ({"environment": "production"}, {"operation": "write"}, {"risk_score": 31}, {"agent": "other"}):
        assert decide(r, **{**ok, **bad}).effect == "deny"


@pytest.mark.parametrize(("condition", "arguments", "expected"), [
    ({"path": "max_rows", "op": "lte", "value": 1000}, {"max_rows": 1000}, True),
    ({"path": "max_rows", "op": "lte", "value": 1000}, {"max_rows": 1001}, False),
    ({"path": "max_rows", "op": "lte", "value": 1000}, {}, False),
    ({"path": "max_rows", "op": "lte", "value": 1000}, {"max_rows": "5"}, False),
    ({"path": "max_rows", "op": "lte", "value": 1000}, {"max_rows": True}, False),
    ({"path": "repo.name", "op": "in", "value": ["a", "b"]}, {"repo": {"name": "b"}}, True),
    ({"path": "repo.name", "op": "in", "value": ["a", "b"]}, {"repo": "b"}, False),
    ({"path": "branch", "op": "matches", "value": "feature/*"}, {"branch": "feature/x"}, True),
    ({"path": "branch", "op": "matches", "value": "feature/*"}, {"branch": "main"}, False),
    ({"path": "force", "op": "exists", "value": False}, {}, True),
    ({"path": "force", "op": "exists", "value": False}, {"force": 1}, False),
])
def test_argument_conditions(condition, arguments, expected):
    decision = decide([rule(conditions={"arguments": [condition]})], arguments=arguments)
    assert (decision.effect == "allow") is expected


def test_a_restrictive_rule_that_cannot_judge_an_argument_still_applies():
    rules = [
        rule("cap", "deny", priority=1, conditions={"arguments": [{"path": "amount", "op": "gte", "value": 100}]}),
        rule("all", priority=2),
    ]
    assert decide(rules, arguments={"amount": 5}).effect == "allow"
    assert decide(rules, arguments={"amount": "999"}).effect == "deny"


def test_time_window_including_overnight_and_time_zone():
    office = [rule(conditions={"time_window": {"start": "09:00", "end": "18:00", "timezone": "Asia/Kolkata", "days": [0]}})]
    monday = datetime(2026, 12, 28, tzinfo=UTC)
    assert decide(office, now=monday.replace(hour=5)).effect == "allow"  # 10:30 in Kolkata
    assert decide(office, now=monday.replace(hour=13)).effect == "deny"  # 18:30
    night = [rule(conditions={"time_window": {"start": "22:00", "end": "02:00", "days": [0]}})]
    assert decide(night, now=monday.replace(hour=23)).effect == "allow"
    assert decide(night, now=monday.replace(day=29, hour=1)).effect == "allow"  # still Monday's night
    assert decide(night, now=monday.replace(hour=1)).effect == "deny"  # Sunday's night


@pytest.mark.parametrize("bad", [
    {"enviroment": ["production"]}, {"arguments": [{"path": "a", "op": "in", "value": "x"}]},
    {"arguments": [{"path": "a", "op": "regex", "value": ".*"}]}, {"time_window": {"start": "09:00", "end": "10:00", "timezone": "Mars"}},
    {"time_window": {"start": "09:00", "end": "10:00", "days": [7]}},
])
def test_malformed_conditions_are_rejected(bad):
    with pytest.raises(ValidationError):
        rule(conditions=bad)


def test_limits_are_per_agent_and_not_consumed_by_evaluation(monkeypatch):
    monkeypatch.setattr("nexus.policy.engine.get_limiter", lambda limiter=MemoryLimiter(): limiter)
    r = [rule(rate_limit_per_min=2)]
    for _ in range(10):
        decision = decide(r)

    def use(agent):
        return consume_limits(decision, agent_id=agent, server_name="github", tool_name="t").effect

    assert [use("one"), use("one"), use("one")] == ["allow", "allow", "deny"]
    assert use("two") == "allow"
    assert consume_limits(PolicyDecision("deny", "x"), agent_id="z", server_name="s", tool_name="t").effect == "deny"


def test_daily_budget(monkeypatch):
    monkeypatch.setattr("nexus.policy.engine.get_limiter", lambda limiter=MemoryLimiter(): limiter)
    decision = decide([rule(budget_per_day=1)])
    first, second = (consume_limits(decision, agent_id="a", server_name="s", tool_name="t") for _ in range(2))
    assert first.effect == "allow" and second.effect == "deny" and "budget" in second.reason


def test_tool_listing_is_generous_only_where_arguments_could_matter():
    conditional = {"arguments": [{"path": "x", "op": "equals", "value": 1}]}
    assert might_permit([rule(conditions=conditional)], role="eng", server_name="github", tool_name="t")
    assert might_permit([rule("d", "deny", priority=1, conditions=conditional), rule("a")], role="eng", server_name="github", tool_name="t")
    assert not might_permit([rule("d", "deny", priority=1), rule("a")], role="eng", server_name="github", tool_name="t")
    assert not might_permit([], role="eng", server_name="github", tool_name="t")


def test_conflicts():
    kinds = lambda *rules: [c["type"] for c in find_conflicts(list(rules))]  # noqa: E731
    assert kinds(rule("a", "deny", priority=1), rule("b", tool="search_code")) == ["unreachable"]
    assert kinds(rule("a", priority=1), rule("b", tool="search_code")) == ["redundant"]
    assert kinds(rule("a", tool="*", conditions={"operation": ["read"]}), rule("b", "deny", "get_*")) == ["ambiguous"]
    assert kinds(rule("a", tool="get_x"), rule("b", "deny", "get_y")) == []
    assert kinds(rule("a", "deny", priority=1, role="x"), rule("b")) == []
