import pytest

from support.harness import Nexus, write_catalog


@pytest.fixture(scope="module")
def nexus(tmp_path_factory):
    root = tmp_path_factory.mktemp("nexus")
    instance = Nexus(root / "data", NEXUS_SERVER_CATALOG=write_catalog(root / "catalog.json", root / "flaky")).start()
    instance.flaky_state = root / "flaky"
    yield instance
    instance.stop()


@pytest.fixture(scope="module")
def flaky(nexus):
    """The misbehaving server, registered, with a role that may use it."""
    r = nexus.http.post("/api/mcp/servers", headers=nexus.admin, json={"name": "flaky", "template": "flaky"})
    assert r.status_code == 201 and r.json()["status"] == "healthy", r.text
    nexus.allow("tester", "flaky")
    return nexus.new_agent("tester")
