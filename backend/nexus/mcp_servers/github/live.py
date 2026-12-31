"""
GitHub MCP server for the real GitHub REST API.

  MCP_GITHUB_REPOS         comma-separated owner/repo allowlist (required)

and one of:
  MCP_GITHUB_APP_ID, MCP_GITHUB_INSTALLATION_ID, MCP_GITHUB_PRIVATE_KEY_FILE
                           (or MCP_GITHUB_PRIVATE_KEY, the key itself): a GitHub App installation (recommended: short-lived,
                           per-repository tokens)
  MCP_GITHUB_TOKEN         a fine-grained personal access token

The credential stays in this process; agents never see it. The allowlist is
checked here as well as by GitHub. Deleting repositories is deliberately not
offered.
"""
from __future__ import annotations

import base64
import os
import re
import time
from pathlib import Path
from urllib.parse import quote

import httpx
import jwt
from mcp.server.mcpserver import MCPServer
from mcp_types import ToolAnnotations

from nexus.mcp_servers.common import reports

READ = ToolAnnotations(read_only_hint=True, open_world_hint=True)
WRITE = ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=True)
DESTRUCTIVE = ToolAnnotations(read_only_hint=False, destructive_hint=True, open_world_hint=True)
MAX_FILE_BYTES = 256 * 1024

server = MCPServer(name="github-api", version="2.1.0")


class GitHub:
    def __init__(self, env=os.environ, transport: httpx.BaseTransport | None = None) -> None:
        self.repos = {r.strip().lower() for r in env.get("MCP_GITHUB_REPOS", "").split(",") if r.strip()}
        if not self.repos or any(not re.fullmatch(r"[\w.\-]+/[\w.\-]+", r) for r in self.repos):
            raise SystemExit("MCP_GITHUB_REPOS must list the allowed repositories as owner/repo")
        self._token = env.get("MCP_GITHUB_TOKEN")
        self._app = (env.get("MCP_GITHUB_APP_ID"), env.get("MCP_GITHUB_INSTALLATION_ID"), self._private_key(env))
        if not self._token and not all(self._app):
            raise SystemExit("set MCP_GITHUB_TOKEN, or all three GitHub App variables")
        self._expires = 0.0
        self._http = httpx.Client(
            base_url=env.get("MCP_GITHUB_API_URL", "https://api.github.com"), timeout=15, transport=transport,
            headers={"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "nexus-mcp"},
        )

    @staticmethod
    def _private_key(env) -> str | None:
        path = env.get("MCP_GITHUB_PRIVATE_KEY_FILE")
        return env.get("MCP_GITHUB_PRIVATE_KEY") or (Path(path).read_text() if path else None)

    def _bearer(self) -> str:
        app_id, installation, key = self._app
        if not all(self._app):
            return self._token
        if time.time() > self._expires - 60:
            now = int(time.time())
            claims = {"iat": now - 30, "exp": now + 540, "iss": app_id}
            assertion = jwt.encode(claims, key, algorithm="RS256")
            r = self._http.post(
                f"/app/installations/{installation}/access_tokens", headers={"Authorization": f"Bearer {assertion}"},
                json={"repositories": sorted(repo.split("/")[1] for repo in self.repos)},
            )
            if r.status_code != 201:
                raise RuntimeError(f"GitHub refused the app credentials (HTTP {r.status_code})")
            self._token, self._expires = r.json()["token"], now + 3000
        return self._token

    def repo(self, repository: str) -> str:
        if repository.lower() not in self.repos:
            raise ValueError("this repository is not in the allowlist")
        return f"/repos/{repository}"

    def call(self, method: str, path: str, **kwargs):
        r = self._http.request(method, path, headers={"Authorization": f"Bearer {self._bearer()}"}, **kwargs)
        if r.status_code >= 400:
            try:
                message = r.json().get("message", "")
            except ValueError:
                message = ""
            raise RuntimeError(f"GitHub returned HTTP {r.status_code}: {message}"[:300])
        return r.json()


_client: GitHub | None = None


def gh() -> GitHub:
    global _client
    if _client is None:
        _client = GitHub()
    return _client


def _pick(data: dict, *keys: str) -> dict:
    return {k: data.get(k) for k in keys}


_ISSUE = ("number", "title", "state", "body", "html_url", "created_at")


@server.tool(annotations=READ)
@reports(ValueError, RuntimeError, httpx.HTTPError)
def search_code(repository: str, query: str) -> dict:
    """Search code in one allowed repository."""
    gh().repo(repository)
    # A second qualifier would widen the search beyond the allowed repository.
    if re.search(r"\b(repo|org|user|enterprise)\s*:", query, re.IGNORECASE):
        raise ValueError("the query must not contain repo:, org:, user: or enterprise: qualifiers")
    found = gh().call("GET", "/search/code", params={"q": f"{query} repo:{repository}", "per_page": 20})
    return {
        "total": found["total_count"],
        "matches": [
            {"path": i["path"], "url": i["html_url"]}
            for i in found["items"] if i["repository"]["full_name"].lower() == repository.lower()
        ],
    }


@server.tool(annotations=READ)
@reports(ValueError, RuntimeError, httpx.HTTPError)
def get_file(repository: str, path: str, ref: str | None = None) -> dict:
    """Read a text file from a repository."""
    parts = path.strip("/").split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise ValueError("invalid path")
    url = f"{gh().repo(repository)}/contents/" + "/".join(quote(p, safe="") for p in parts)
    data = gh().call("GET", url, params={"ref": ref} if ref else None)
    if isinstance(data, list):
        return {"path": path, "entries": [_pick(e, "name", "type", "size") for e in data]}
    if data.get("size", 0) > MAX_FILE_BYTES or data.get("encoding") != "base64":
        raise ValueError("the file is too large or not a regular file")
    return {"path": data["path"], "sha": data["sha"], "content": base64.b64decode(data["content"]).decode(errors="replace")}


@server.tool(annotations=READ)
@reports(ValueError, RuntimeError, httpx.HTTPError)
def get_issue(repository: str, issue_number: int) -> dict:
    """Read one issue."""
    return _pick(gh().call("GET", f"{gh().repo(repository)}/issues/{int(issue_number)}"), *_ISSUE)


@server.tool(annotations=READ)
@reports(ValueError, RuntimeError, httpx.HTTPError)
def list_pull_requests(repository: str, state: str = "open") -> dict:
    """List pull requests. state is open, closed or all."""
    if state not in ("open", "closed", "all"):
        raise ValueError("state must be open, closed or all")
    data = gh().call("GET", f"{gh().repo(repository)}/pulls", params={"state": state, "per_page": 30})
    return {"pull_requests": [_pick(p, "number", "title", "state", "html_url") for p in data]}


@server.tool(annotations=WRITE)
@reports(ValueError, RuntimeError, httpx.HTTPError)
def create_issue(repository: str, title: str, body: str = "") -> dict:
    """Open an issue."""
    return _pick(gh().call("POST", f"{gh().repo(repository)}/issues", json={"title": title, "body": body}), *_ISSUE)


@server.tool(annotations=WRITE)
@reports(ValueError, RuntimeError, httpx.HTTPError)
def create_pull_request(repository: str, title: str, head: str, base: str = "main", body: str = "") -> dict:
    """Open a pull request."""
    payload = {"title": title, "head": head, "base": base, "body": body}
    return _pick(gh().call("POST", f"{gh().repo(repository)}/pulls", json=payload), *_ISSUE)


@server.tool(annotations=DESTRUCTIVE)
@reports(ValueError, RuntimeError, httpx.HTTPError)
def merge_pull_request(repository: str, pr_number: int, expected_head_sha: str) -> dict:
    """Merge a pull request. Fails if its head is no longer expected_head_sha, so what was approved is what gets merged."""
    return gh().call("PUT", f"{gh().repo(repository)}/pulls/{int(pr_number)}/merge", json={"sha": expected_head_sha})


if __name__ == "__main__":
    gh()
    server.run(transport="stdio")
