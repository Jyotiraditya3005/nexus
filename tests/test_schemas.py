"""Input schemas come from servers we do not control. A bad one must stop calls, never wave them through."""
import json
import time

import pytest

from nexus.registry.schema import UNUSABLE, argument_problem, schema_defect


def obj(**props):
    return {"type": "object", "properties": props}


DEEP = {"type": "object"}
for _ in range(60):
    DEEP = {"type": "object", "properties": {"a": DEEP}}
BOMB = {"type": "object", "properties": {"x": {"$ref": "#/$defs/a0"}}, "$defs": {
    **{f"a{i}": {"allOf": [{"$ref": f"#/$defs/a{i + 1}"}] * 4} for i in range(12)}, "a12": {"type": "string"}}}

UNUSABLE_SCHEMAS = {
    "empty": {}, "not-an-object": {"type": "string"}, "bad-type": obj(a={"type": "strng"}), "bad-keyword": obj(a={"minimum": "x"}),
    "remote-ref": obj(a={"$ref": "http://169.254.169.254/schema.json"}), "file-ref": obj(a={"$ref": "file:///etc/passwd"}),
    "missing-ref": obj(a={"$ref": "#/$defs/nope"}), "bad-pattern": obj(a={"type": "string", "pattern": "("}),
    "too-deep": DEEP, "too-large": obj(**{f"p{i}": {"description": "x" * 100} for i in range(1000)}),
}


@pytest.mark.parametrize("schema", UNUSABLE_SCHEMAS.values(), ids=UNUSABLE_SCHEMAS.keys())
def test_unusable_schemas_are_found_and_refuse_every_call(schema):
    assert schema_defect(schema)
    assert argument_problem(schema, {}) == UNUSABLE


@pytest.mark.parametrize("schema", [None, [], "x", 5])
def test_nonsense_is_unusable(schema):
    assert schema_defect(schema) and argument_problem(schema, {}) == UNUSABLE


def test_ordinary_schemas_work():
    schema = {**obj(name={"type": "string", "pattern": "^[a-z]+$"}, child={"$ref": "#/$defs/child"}), "required": ["name"],
              "additionalProperties": False, "$defs": {"child": {"type": "object", "patternProperties": {"^x-": {"type": "integer"}},
                                                                 "additionalProperties": {"type": "string"}}}}
    assert schema_defect(schema) is None
    assert argument_problem(schema, {"name": "ok", "child": {"x-1": 1, "other": "s"}}) is None
    for bad in ({}, {"name": "NO"}, {"name": "ok", "extra": 1}, {"name": "ok", "child": {"x-1": "s"}}, {"name": "ok", "child": {"o": 1}}):
        assert argument_problem(schema, bad).startswith("invalid arguments"), bad


@pytest.mark.parametrize(("schema", "arguments"), [
    (obj(a={"type": "string", "pattern": r"^(.*)(.*)(.*)(.*)(.*)\1\2\3\4\5$"}), {"a": "ab" * 100 + "c"}), (BOMB, {"x": "s"}),
], ids=["slow-pattern", "multiplying-references"])
def test_hostile_schemas_cannot_stall_the_gateway(schema, arguments):
    started = time.monotonic()
    assert argument_problem(schema, arguments) == UNUSABLE
    assert time.monotonic() - started < 3


def test_a_tool_with_an_unusable_schema_is_blocked_and_cannot_be_accepted(nexus):
    nexus.flaky_state.mkdir(exist_ok=True)
    (nexus.flaky_state / "schemas.json").write_text(json.dumps({"broken": UNUSABLE_SCHEMAS["remote-ref"], "fine": obj()}))
    created = nexus.http.post("/api/mcp/servers", headers=nexus.admin, json={"name": "odd", "template": "flaky"}).json()
    nexus.allow("odd-role", "odd")
    agent = nexus.new_agent("odd-role")
    assert nexus.call(agent["headers"], "odd", "fine")["status"] == "success"
    out = nexus.call(agent["headers"], "odd", "broken", {"a": 1})
    assert out["status"] == "denied" and UNUSABLE in out["error"]
    tool = nexus.tool("odd", "broken")
    refused = nexus.http.post(f"/api/mcp/servers/{created['id']}/tools/{tool['id']}/accept", headers=nexus.admin)
    assert refused.status_code == 409
    events = nexus.http.get("/api/audit/events", params={"event_type": "tool.schema_rejected"}, headers=nexus.admin).json()["items"]
    assert [e["tool_name"] for e in events] == ["broken"], "reported once, not at every health check"
