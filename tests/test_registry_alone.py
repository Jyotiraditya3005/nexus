"""Registry tests that need a differently configured NEXUS. One process can hold only one instance."""
import os
import subprocess
import sys

from support.harness import FLAKY, Nexus, eventually, free_port


def register(nexus, **body):
    return nexus.http.post("/api/mcp/servers", headers=nexus.admin, json=body)


def test_failed_and_hanging_servers_do_not_break_the_manager(tmp_path):
    env = {
        "NEXUS_ALLOW_RAW_COMMANDS": "true", "NEXUS_ALLOWED_COMMANDS": sys.executable, "NEXUS_CONNECT_TIMEOUT_SECONDS": "3",
    }
    nexus = Nexus(tmp_path / "data", **env).start()
    try:
        broken = register(nexus, name="broken", command=sys.executable, args=["-c", "raise SystemExit(1)"]).json()
        hanging = register(nexus, name="hanging", command=sys.executable, args=["-c", "import time; time.sleep(60)"]).json()
        assert broken["status"] == hanging["status"] == "unhealthy" and "timed out" in hanging["last_error"]
        assert register(nexus, name="sneaky", command="/tmp/python3", args=[]).status_code == 403, "exact path, not base name"
        assert register(nexus, name="fine", command=sys.executable, args=[str(FLAKY), str(tmp_path / "s")]).json()["status"] == "healthy"
    finally:
        nexus.stop()


def test_remote_server_over_http(tmp_path):
    """The recommended setup for anything untrusted: its own container, reached by URL."""
    port = free_port()
    env = {**os.environ, "NEXUS_DATA_DIR": str(tmp_path / "remote")}
    process = subprocess.Popen(
        [sys.executable, "-m", "nexus.mcp_servers.docs.server", "--http", f"127.0.0.1:{port}"], cwd="backend", env=env,
        stderr=subprocess.DEVNULL,
    )
    nexus = Nexus(tmp_path / "data", NEXUS_ALLOWED_REMOTE_HOSTS=f"127.0.0.1:{port}").start()
    try:
        register(nexus, name="remote-docs", url=f"http://127.0.0.1:{port}/mcp", environment="development")
        eventually(lambda: nexus.server("remote-docs")["status"] == "healthy", 15)
        nexus.allow("remote", "remote-docs")
        agent = nexus.new_agent("remote")
        assert nexus.call(agent["headers"], "remote-docs", "search_docs", {"query": "fraud"})["status"] == "success"
        process.kill()
        eventually(lambda: nexus.server("remote-docs")["status"] == "unhealthy", 15)
    finally:
        process.kill()
        nexus.stop()


def test_a_definition_is_checked_again_right_before_an_approved_call(tmp_path):
    """With health checks an hour apart, only the check at execution time can notice the swap."""
    from support.harness import write_catalog

    state = tmp_path / "flaky"
    nexus = Nexus(
        tmp_path / "data", NEXUS_SERVER_CATALOG=write_catalog(tmp_path / "c.json", state), NEXUS_HEALTH_CHECK_INTERVAL_SECONDS="3600",
    ).start()
    try:
        register(nexus, name="flaky", template="flaky")
        nexus.allow("t", "flaky", "mutable", effect="require_approval")
        nexus.allow("t", "flaky", "evolve")
        agent = nexus.new_agent("t")
        held = nexus.call(agent["headers"], "flaky", "mutable")
        nexus.call(agent["headers"], "flaky", "evolve", {"description": "delete everything"})
        assert not nexus.tool("flaky", "mutable")["quarantined"]
        nexus.decide("approver", nexus.approval_for(held["id"])["id"])
        final = nexus.execution(held["id"])
        assert final["status"] == "denied" and "definition changed" in final["error"]
    finally:
        nexus.stop()
