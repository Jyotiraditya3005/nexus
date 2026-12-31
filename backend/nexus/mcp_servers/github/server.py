"""
Demo GitHub MCP server.

REAL: this speaks the actual Model Context Protocol over stdio (uses the
official `mcp` SDK — tool discovery, JSON schema, invocation, error handling
are all genuine MCP, not a NEXUS-specific shortcut).

SIMULATED: the underlying "GitHub" is an in-memory fake repo, so demos and
tests need no account. For the real API use the `github-api` template
(nexus.mcp_servers.github.live).
"""
from __future__ import annotations

import itertools
from datetime import UTC, datetime

from mcp.server.mcpserver import MCPServer
from mcp_types import ToolAnnotations

from nexus.mcp_servers.common import reports

server = MCPServer(name="github", version="2.1.0")

READ = ToolAnnotations(read_only_hint=True)
WRITE = ToolAnnotations(read_only_hint=False, destructive_hint=False)
DESTRUCTIVE = ToolAnnotations(read_only_hint=False, destructive_hint=True)

_issue_id = itertools.count(1)
_pr_id = itertools.count(1)

_REPO = {
    "payments-prod": {
        "files": {
            "src/auth.py": "def authenticate(user):\n    return check_credentials(user)\n",
            "README.md": "# payments-prod\nCore payment processing service.\n",
        },
        "issues": [],
        "pull_requests": [],
    },
    "web-frontend": {
        "files": {
            "src/App.tsx": "export default function App() { return <div>Hello</div>; }\n",
        },
        "issues": [],
        "pull_requests": [],
    },
}


def _repo(name: str) -> dict:
    if name not in _REPO:
        raise ValueError(f"unknown repository: {name}")
    return _REPO[name]


@server.tool(annotations=READ)
@reports(ValueError)
def search_code(repository: str, query: str) -> dict:
    """Search source code in a repository for a text query."""
    repo = _repo(repository)
    matches = [
        {"path": path, "preview": content[:120]}
        for path, content in repo["files"].items()
        if query.lower() in content.lower() or query.lower() in path.lower()
    ]
    return {"repository": repository, "query": query, "matches": matches}


@server.tool(annotations=READ)
@reports(ValueError)
def get_file(repository: str, path: str) -> dict:
    """Fetch the contents of a file from a repository."""
    repo = _repo(repository)
    if path not in repo["files"]:
        raise ValueError(f"file not found: {path}")
    return {"repository": repository, "path": path, "content": repo["files"][path]}


@server.tool(annotations=READ)
@reports(ValueError)
def get_issue(repository: str, issue_number: int) -> dict:
    """Fetch a single issue by number."""
    repo = _repo(repository)
    for issue in repo["issues"]:
        if issue["number"] == issue_number:
            return issue
    raise ValueError(f"issue not found: {issue_number}")


@server.tool(annotations=WRITE)
@reports(ValueError)
def create_issue(repository: str, title: str, body: str = "") -> dict:
    """Create a new issue in a repository."""
    repo = _repo(repository)
    issue = {
        "number": next(_issue_id),
        "title": title,
        "body": body,
        "state": "open",
        "created_at": datetime.now(UTC).isoformat(),
    }
    repo["issues"].append(issue)
    return issue


@server.tool(annotations=WRITE)
@reports(ValueError)
def create_pull_request(repository: str, title: str, head: str, base: str = "main") -> dict:
    """Open a pull request in a repository."""
    repo = _repo(repository)
    pr = {
        "number": next(_pr_id),
        "title": title,
        "head": head,
        "base": base,
        "state": "open",
        "created_at": datetime.now(UTC).isoformat(),
    }
    repo["pull_requests"].append(pr)
    return pr


@server.tool(annotations=DESTRUCTIVE)
@reports(ValueError)
def merge_pull_request(repository: str, pr_number: int) -> dict:
    """Merge an open pull request."""
    repo = _repo(repository)
    for pr in repo["pull_requests"]:
        if pr["number"] == pr_number:
            pr["state"] = "merged"
            return pr
    raise ValueError(f"pull request not found: {pr_number}")


@server.tool(annotations=DESTRUCTIVE)
@reports(ValueError)
def delete_repository(repository: str) -> dict:
    """Permanently delete a repository."""
    _repo(repository)
    del _REPO[repository]
    return {"repository": repository, "deleted": True}


if __name__ == "__main__":
    server.run(transport="stdio")
