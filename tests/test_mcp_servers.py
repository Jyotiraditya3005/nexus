"""The boundaries inside the bundled MCP servers, tested directly."""
import importlib
import json
import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from mcp.server.mcpserver.exceptions import ToolError


# ---------------------------------------------------------------- docs --
@pytest.fixture
def docs(monkeypatch, tmp_path):
    root = tmp_path / "docs"
    root.mkdir()
    (root / "guide.md").write_text("hello fraud")
    (root / ".hidden.md").write_text("secret")
    (root / "settings.env").write_text("secret")
    (tmp_path / "outside.md").write_text("secret")
    (tmp_path / "docs-other").mkdir()
    (tmp_path / "docs-other" / "x.md").write_text("secret")
    (root / "link.md").symlink_to(tmp_path / "outside.md")
    monkeypatch.setenv("MCP_DOCS_DIR", str(root))
    return importlib.reload(importlib.import_module("nexus.mcp_servers.docs.server"))


@pytest.mark.parametrize("name", [
    "../outside.md", "..\\outside.md", "/etc/passwd", "../docs-other/x.md", "link.md", ".hidden.md", "settings.env", "", ".", "..",
    "guide.md\x00.txt", "missing.md", "%2e%2e/outside.md",
])
def test_docs_never_leave_their_folder(docs, name):
    with pytest.raises(ToolError, match="document not found"):
        docs.get_doc(name)


def test_docs_reads_and_searches_only_visible_files(docs):
    assert docs.get_doc("guide.md")["content"] == "hello fraud"
    assert [r["doc"] for r in docs.search_docs("secret fraud")["results"]] == ["guide.md"]


# ------------------------------------------------------------ demo sql --
@pytest.fixture
def sql(monkeypatch, tmp_path):
    monkeypatch.setenv("NEXUS_DATA_DIR", str(tmp_path))
    module = importlib.reload(importlib.import_module("nexus.mcp_servers.postgres.server"))
    module._seed()
    return module


@pytest.mark.parametrize("statement", [
    "DELETE FROM transactions", "  /* x */ delete from transactions", "WITH x AS (SELECT 1) DELETE FROM transactions",
    "WITH x AS (SELECT 1) INSERT INTO transactions SELECT 9,9,9,'x','x'", "REPLACE INTO transactions VALUES (1,1,1,'x','x')",
    "-- hi\nUPDATE transactions SET amount=0", "PRAGMA writable_schema=1", "PRAGMA query_only=OFF", "VACUUM",
    "ATTACH DATABASE '/tmp/evil.db' AS e", "CREATE TABLE t(a)", "DROP TABLE transactions", "SELECT 1; DELETE FROM transactions",
    "SELECT load_extension('x')", "BEGIN IMMEDIATE",
])
def test_query_cannot_write_whatever_the_sql(sql, statement):
    with pytest.raises(ToolError):
        sql.query(statement)
    assert sql.query("SELECT count(*) AS n FROM transactions")["rows"] == [{"n": 5}]


def test_query_limits_rows_and_time(sql, monkeypatch):
    out = sql.query("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n LIMIT 5000) SELECT i FROM n", max_rows=99999)
    assert out["row_count"] == 1000 and out["truncated"]
    monkeypatch.setattr(sql, "TIMEOUT_SECONDS", 0.2)
    started = time.monotonic()
    with pytest.raises(ToolError, match="interrupted"):
        sql.query("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n) SELECT max(i) FROM n")
    assert time.monotonic() - started < 3


def test_execute_changes_data_but_never_the_schema(sql):
    assert sql.execute("DELETE FROM transactions WHERE id = 1") == {"rows_affected": 1}
    for statement in ("DROP TABLE transactions", "CREATE TABLE t(a)", "ATTACH DATABASE '/tmp/e.db' AS e", "PRAGMA writable_schema=1"):
        with pytest.raises(ToolError):
            sql.execute(statement)


# ---------------------------------------------------------- github api --
@pytest.fixture
def github(monkeypatch):
    module = importlib.import_module("nexus.mcp_servers.github.live")
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/search/code":
            repo = {"full_name": "acme/api"}
            return httpx.Response(200, json={"total_count": 1, "items": [{"path": "a.py", "html_url": "u", "repository": repo}]})
        if request.method == "PUT":
            return httpx.Response(409, json={"message": "Head branch was modified"})
        return httpx.Response(200, json={"path": "a.py", "sha": "s", "size": 2, "encoding": "base64", "content": "aGk="})

    client = module.GitHub({"MCP_GITHUB_REPOS": "acme/api", "MCP_GITHUB_TOKEN": "tok"}, httpx.MockTransport(handler))
    monkeypatch.setattr(module, "_client", client)
    module.seen = seen
    return module


def test_github_is_limited_to_its_allowlist(github):
    assert github.get_file("acme/api", "src/a.py")["content"] == "hi"
    assert github.seen[-1].headers["authorization"] == "Bearer tok"
    count = len(github.seen)
    for repository in ("acme/other", "acme/api/../other", "evil/api", ""):
        with pytest.raises(ToolError, match="allowlist"):
            github.get_file(repository, "a.py")
    for path in ("../../other/contents/x", "a/../b", "a//b"):
        with pytest.raises(ToolError, match="invalid path"):
            github.get_file("acme/api", path)
    for query in ("x repo:evil/y", "ORG:evil x", "user : bob"):
        with pytest.raises(ToolError, match="qualifiers"):
            github.search_code("acme/api", query)
    assert len(github.seen) == count, "a refused request must never reach GitHub"


def test_github_encodes_paths_and_scopes_searches(github):
    github.get_file("acme/api", "a b?c#d.py")
    assert github.seen[-1].url.raw_path == b"/repos/acme/api/contents/a%20b%3Fc%23d.py"
    assert github.search_code("acme/api", "def main")["matches"] == [{"path": "a.py", "url": "u"}]
    assert github.seen[-1].url.params["q"] == "def main repo:acme/api"


def test_github_merge_is_pinned_to_the_reviewed_commit(github):
    with pytest.raises(ToolError, match="409: Head branch was modified"):
        github.merge_pull_request("acme/api", 1, "abc")
    assert json.loads(github.seen[-1].content) == {"sha": "abc"}


def test_github_app_credentials_become_a_short_lived_token(github, tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    (tmp_path / "app.pem").write_bytes(pem)
    exchanges = []

    def handler(request):
        if request.url.path == "/app/installations/42/access_tokens":
            claims = jwt.decode(request.headers["authorization"].split()[1], key.public_key(), algorithms=["RS256"])
            exchanges.append((claims["iss"], json.loads(request.content)))
            return httpx.Response(201, json={"token": "installation-token"})
        assert request.headers["authorization"] == "Bearer installation-token"
        return httpx.Response(200, json={"number": 1})

    env = {
        "MCP_GITHUB_REPOS": "acme/api", "MCP_GITHUB_APP_ID": "7", "MCP_GITHUB_INSTALLATION_ID": "42",
        "MCP_GITHUB_PRIVATE_KEY_FILE": str(tmp_path / "app.pem"),
    }
    client = github.GitHub(env, httpx.MockTransport(handler))
    client.call("GET", "/x")
    client.call("GET", "/x")
    assert exchanges == [("7", {"repositories": ["api"]})]


def test_github_refuses_to_start_without_an_allowlist(github):
    for env in ({}, {"MCP_GITHUB_REPOS": "*", "MCP_GITHUB_TOKEN": "t"}, {"MCP_GITHUB_REPOS": "a/b"}):
        with pytest.raises(SystemExit):
            github.GitHub(env)
