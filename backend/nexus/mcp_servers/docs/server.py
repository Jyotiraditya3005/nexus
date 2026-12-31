"""
Documentation MCP server: search and read a folder of Markdown and text files.

The folder is MCP_DOCS_DIR, or a small seeded sample under the NEXUS data
directory. Files are only reachable by a plain name inside that folder: names
with path separators, other extensions, hidden files, and symlinks that lead
out of the folder are refused.

Runs over stdio by default. `--http HOST:PORT` serves Streamable HTTP instead,
for running in its own container.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

from mcp.server.mcpserver import MCPServer
from mcp_types import ToolAnnotations

from nexus.mcp_servers.common import reports

ALLOWED_SUFFIXES = {".md", ".txt"}
MAX_BYTES = 256 * 1024
READ_ONLY = ToolAnnotations(read_only_hint=True, open_world_hint=False)

_SEED = {
    "auth-runbook.md": (
        "# Auth Service Runbook\n\nThe auth service handles login and token issuance. Common failure mode: an expired "
        "signing key causes all logins to fail with 401. Rotate the signing key via the ops console and redeploy.\n"
    ),
    "payments-oncall.md": (
        "# Payments On-Call Guide\n\nIf payments-prod reports elevated error rates, check the transactions table for a "
        "spike in 'flagged' rows first. This usually means the fraud model threshold needs tuning.\n"
    ),
    "mcp-security-policy.md": (
        "# MCP Access Policy\n\nAgents must never be granted repository deletion or database DELETE without an approval "
        "workflow. All destructive tools route through the NEXUS approval queue.\n"
    ),
}


def _docs_dir() -> Path:
    configured = os.environ.get("MCP_DOCS_DIR")
    if configured:
        return Path(configured).resolve(strict=True)
    base = Path(os.environ.get("NEXUS_DATA_DIR") or Path(__file__).resolve().parents[3] / ".data") / "docs"
    base.mkdir(parents=True, exist_ok=True)
    for name, content in _SEED.items():
        if not (base / name).exists():
            (base / name).write_text(content)
    return base.resolve()


DOCS_DIR = _docs_dir()
server = MCPServer(name="docs", version="2.1.0")


def resolve_document(name: str) -> Path:
    """Turn a document name into a path that is guaranteed to be inside DOCS_DIR."""
    refused = ValueError("document not found")  # the same answer for every reason, so nothing can be probed
    if not name or name.startswith(".") or "\x00" in name or "/" in name or "\\" in name or Path(name).name != name:
        raise refused
    path = (DOCS_DIR / name).resolve()
    if not path.is_relative_to(DOCS_DIR) or path.suffix.lower() not in ALLOWED_SUFFIXES or not path.is_file():
        raise refused
    if path.stat().st_size > MAX_BYTES:
        raise ValueError("document is too large")
    return path


def _documents() -> list[Path]:
    found = []
    for candidate in sorted(DOCS_DIR.iterdir()):
        try:
            found.append(resolve_document(candidate.name))
        except ValueError:
            continue
    return found


@server.tool(annotations=READ_ONLY)
@reports(ValueError)
def search_docs(query: str, limit: int = 5) -> dict:
    """Search the documentation. Returns the best matching documents with a preview."""
    terms = [t for t in query.lower().split() if t]
    results = []
    for path in _documents():
        text = path.read_text(errors="replace")
        lowered, name = text.lower(), path.name.lower()
        score = sum(lowered.count(t) + 3 * (t in name) for t in terms)
        if score:
            first = min((i for i in (lowered.find(t) for t in terms) if i >= 0), default=0)
            start = max(0, first - 60)
            results.append({"doc": path.name, "score": score, "preview": text[start : start + 200]})
    results.sort(key=lambda r: (-r["score"], r["doc"]))
    return {"query": query, "results": results[: max(1, min(limit, 20))]}


@server.tool(annotations=READ_ONLY)
@reports(ValueError)
def get_doc(name: str) -> dict:
    """Read one document by its file name."""
    path = resolve_document(name)
    return {"name": path.name, "content": path.read_text(errors="replace")}


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--http":
        host, _, port = sys.argv[2].rpartition(":")
        server.run(transport="streamable-http", host=host, port=int(port))
    else:
        server.run(transport="stdio")
