"""
The github-api server against the real GitHub. Reads only; it changes nothing.

    NEXUS_TEST_GITHUB_TOKEN=<fine-grained token> NEXUS_TEST_GITHUB_REPO=owner/repo pytest tests/test_github_live.py
"""
import os

import pytest
from mcp.server.mcpserver.exceptions import ToolError

TOKEN, REPO = os.environ.get("NEXUS_TEST_GITHUB_TOKEN"), os.environ.get("NEXUS_TEST_GITHUB_REPO")
pytestmark = pytest.mark.skipif(not (TOKEN and REPO), reason="set NEXUS_TEST_GITHUB_TOKEN and NEXUS_TEST_GITHUB_REPO")


@pytest.fixture
def github(monkeypatch):
    from nexus.mcp_servers.github import live

    monkeypatch.setattr(live, "_client", live.GitHub({"MCP_GITHUB_REPOS": REPO, "MCP_GITHUB_TOKEN": TOKEN}))
    return live


def test_reading_a_real_repository(github):
    listing = github.get_file(REPO, "README.md")
    assert listing["content"] and listing["sha"]
    assert isinstance(github.list_pull_requests(REPO, "all")["pull_requests"], list)
    with pytest.raises(ToolError, match="HTTP 404"):
        github.get_file(REPO, "this/does/not/exist")
    with pytest.raises(ToolError, match="allowlist"):
        github.get_file("octocat/hello-world", "README")
