"""
Trusted server definitions, and which organization may use what.

Registering a server means naming an entry here, never supplying a command.
Operators add entries in a JSON file (NEXUS_SERVER_CATALOG), which lives with
the deployment and cannot be changed through the API.

Isolating rows in the control plane is not enough if every organization then
reaches the same database or repository through one deployment-wide credential.
So upstream access belongs to an organization:

* Credentials in the NEXUS environment serve only the organizations named in
  NEXUS_SHARED_CONNECTOR_ORGS (by default, just the `default` one).
* Any other organization supplies its own settings, stored encrypted. They are
  used instead of the deployment's, never mixed with them.
* Hosts are allowed per organization, as `org@host`, so nobody can point a
  connector at an internal address, such as NEXUS's own database.
* Servers that keep files get a separate folder per organization.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import psycopg
from psycopg.conninfo import conninfo_to_dict
from pydantic import BaseModel, ConfigDict, Field

from ..config import BACKEND_DIR, get_settings
from ..db.models import MCPServer
from .mcp_client import ConnectionSpec


class Setting(BaseModel):
    """One value an organization supplies for its own connection."""

    model_config = ConfigDict(extra="forbid")

    label: str
    required: bool = False
    secret: bool = False
    # What the value is checked for: a PostgreSQL connection string, or nothing.
    kind: Literal["text", "postgres_dsn"] = "text"


class Template(BaseModel):
    model_config = ConfigDict(extra="forbid")

    description: str = ""
    command: str
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    # Variables copied from the NEXUS environment. Nothing else is inherited, and
    # only organizations that may use the deployment's connections receive them.
    pass_env: list[str] = Field(default_factory=list)
    # Settings an organization can supply instead, passed as variables of the same names.
    settings: dict[str, Setting] = Field(default_factory=dict)
    # Organizations that may use this entry. Unset: everyone if it carries no
    # deployment credentials, otherwise only NEXUS_SHARED_CONNECTOR_ORGS.
    organizations: list[str] | None = None
    # Works without `pass_env`, using a private folder per organization.
    private_folder: bool = False
    # The operator's classification. Organization administrators can only make it stricter.
    environment: Literal["development", "production"] = "development"
    sensitive: bool = False


# Not credentials: how any connector reaches the outside.
NETWORK_ENV = ("HTTPS_PROXY", "NO_PROXY", "SSL_CERT_FILE")


def _builtin(module: str, description: str, **kwargs) -> Template:
    return Template(command=sys.executable, args=["-m", f"nexus.mcp_servers.{module}"], description=description, **kwargs)


BUILTIN: dict[str, Template] = {
    "docs": _builtin(
        "docs.server", "Documentation search over a folder of Markdown files", pass_env=["MCP_DOCS_DIR"], private_folder=True,
    ),
    "github": _builtin("github.server", "Simulated GitHub, for demos and tests"),
    "postgres": _builtin(
        "postgres.server", "Demo SQL database (SQLite), for demos and tests", private_folder=True, environment="production",
    ),
    "github-api": _builtin(
        "github.live", "Real GitHub API, limited to an allowlist of repositories",
        pass_env=[
            "MCP_GITHUB_REPOS", "MCP_GITHUB_TOKEN", "MCP_GITHUB_APP_ID", "MCP_GITHUB_INSTALLATION_ID",
            "MCP_GITHUB_PRIVATE_KEY_FILE", "MCP_GITHUB_API_URL",
        ],
        settings={
            "MCP_GITHUB_REPOS": Setting(label="Allowed repositories (owner/repo, ...)", required=True),
            "MCP_GITHUB_TOKEN": Setting(label="Fine-grained access token", secret=True),
            "MCP_GITHUB_APP_ID": Setting(label="or GitHub App id"),
            "MCP_GITHUB_INSTALLATION_ID": Setting(label="App installation id"),
            "MCP_GITHUB_PRIVATE_KEY": Setting(label="App private key (PEM)", secret=True),
        },
        environment="production",
    ),
    "postgresql": _builtin(
        "postgres.live", "Real PostgreSQL through a read-only role",
        pass_env=["MCP_POSTGRES_READ_DSN", "MCP_POSTGRES_WRITE_DSN", "MCP_POSTGRES_SCHEMAS"],
        settings={
            "MCP_POSTGRES_READ_DSN": Setting(label="Connection string, read-only role", required=True, secret=True, kind="postgres_dsn"),
            "MCP_POSTGRES_WRITE_DSN": Setting(label="Connection string, writing role (optional)", secret=True, kind="postgres_dsn"),
            "MCP_POSTGRES_SCHEMAS": Setting(label="Schemas to list (default: public)"),
        },
        environment="production", sensitive=True,
    ),
}
# A remote server takes one optional setting: its bearer token.
REMOTE_TOKEN = "TOKEN"  # noqa: S105 - the name of a setting


def templates() -> dict[str, Template]:
    path = get_settings().server_catalog_path
    extra = {}
    if path:
        extra = {k: Template.model_validate(v) for k, v in json.loads(Path(path).read_text()).items()}
    return {**BUILTIN, **extra}


def is_trusted(server: MCPServer) -> bool:
    """Tool annotations are only believed when the server definition came from the catalog."""
    return server.template is not None


def may_share(org_slug: str) -> bool:
    """Whether this organization may use the credentials in the NEXUS environment."""
    return org_slug in get_settings().shared_connector_orgs


def _host_allowed(entries: list[str], org_slug: str, host: str, port: int | None) -> bool:
    """Entries look like `host`, `host:port`, `org@host` or `*@host`. Without an organization, only those that may share."""
    for entry in entries:
        org, separator, address = entry.rpartition("@")
        if (org in ("*", org_slug) if separator else may_share(org_slug)) and address.lower() in (host, f"{host}:{port}"):
            return True
    return False


def check_remote_url(url: str, org_slug: str) -> None:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.password:
        raise ValueError("url must be a plain http(s) address without credentials")
    if not _host_allowed(get_settings().allowed_remote_hosts, org_slug, parts.hostname, parts.port):
        raise ValueError(f"host '{parts.hostname}' is not allowed for this organization (NEXUS_ALLOWED_REMOTE_HOSTS)")


# libpq also accepts options that read local files or services; none of those are accepted here.
_DSN_KEYS = {"host", "port", "user", "password", "dbname", "sslmode"}


def _check_postgres_dsn(value: str, org_slug: str) -> None:
    try:
        parts = conninfo_to_dict(value)
    except psycopg.ProgrammingError:
        raise ValueError("not a valid PostgreSQL connection string") from None
    if extra := set(parts) - _DSN_KEYS:
        raise ValueError(f"connection option(s) not accepted: {', '.join(sorted(extra))}")
    hosts, ports = str(parts.get("host") or "").split(","), str(parts.get("port") or "5432").split(",")
    for i, host in enumerate(hosts):
        port = ports[i] if len(ports) > 1 and i < len(ports) else ports[0]
        if not host or host.startswith("/") or not _host_allowed(
            get_settings().connector_hosts, org_slug, host.lower(), int(port) if port.isdigit() else None
        ):
            raise ValueError(f"database host '{host or 'local socket'}' is not allowed for this organization (NEXUS_CONNECTOR_HOSTS)")


def check_config(settings: dict[str, Setting], config: dict[str, str], org_slug: str) -> None:
    """Never put a value in the message: it may be a secret."""
    if unknown := set(config) - set(settings):
        raise ValueError(f"unknown setting(s): {', '.join(sorted(unknown))}")
    for name, setting in settings.items():
        value = config.get(name)
        if setting.required and not value:
            raise ValueError(f"{name} is required")
        if value and "\x00" in value:
            raise ValueError(f"{name} contains an invalid character")
        if value and setting.kind == "postgres_dsn":
            _check_postgres_dsn(value, org_slug)


def template_access(name: str, template: Template, org_slug: str) -> bool:
    if template.organizations is not None:
        return "*" in template.organizations or org_slug in template.organizations
    # Anyone may use an entry they can configure themselves, or that needs nothing.
    return bool(may_share(org_slug) or template.settings or template.private_folder or not (template.pass_env or template.env))


def _template_env(name: str, template: Template, config: dict[str, str] | None, org_slug: str, org_id: str) -> dict[str, str]:
    if not template_access(name, template, org_slug):
        raise ValueError(f"template '{name}' is not available to this organization")
    env = {k: os.environ[k] for k in NETWORK_ENV if k in os.environ}
    if config:
        check_config(template.settings, config, org_slug)
        env |= {k: v for k, v in config.items() if v}
    elif may_share(org_slug) or template.organizations is not None:
        env |= {k: os.environ[k] for k in template.pass_env if k in os.environ}
    elif template.settings:
        raise ValueError("this organization has to supply its own connection settings")
    if template.private_folder:
        folder = get_settings().data_dir / "tenants" / org_id
        folder.mkdir(parents=True, exist_ok=True)
        env["NEXUS_DATA_DIR"] = str(folder)
    return env | template.env


def spec_for(server: MCPServer, org_slug: str) -> ConnectionSpec:
    """Build the launch spec now, from current configuration, so withdrawing access takes effect on the next connection."""
    s = get_settings()
    config = server.config or None
    if server.transport == "http":
        check_remote_url(server.url or "", org_slug)
        token = (config or {}).get(REMOTE_TOKEN)
        if server.auth_env and not token:
            if not may_share(org_slug):
                raise ValueError("this organization may not use the deployment's secrets")
            token = os.environ.get(server.auth_env)
            if not token:
                raise ValueError(f"{server.auth_env} is not set")
        return ConnectionSpec(name=server.name, url=server.url, token=token)

    if server.template:
        template = templates().get(server.template)
        if template is None:
            raise ValueError(f"template '{server.template}' is no longer in the catalog")
        env = _template_env(server.template, template, config, org_slug, server.org_id)
        command, args = template.command, template.args
    else:
        if not s.allow_raw_commands:
            raise ValueError("raw commands are disabled (NEXUS_ALLOW_RAW_COMMANDS)")
        check_command(server.command or "")
        command, args, env = server.command, server.args, {}
    wrapper = ["-m", "nexus.registry.sandbox", "--memory-mb", str(s.server_memory_mb)]
    if uid := os.environ.get("NEXUS_SANDBOX_UID"):
        wrapper += ["--uid", uid]
    return ConnectionSpec(
        name=server.name, command=sys.executable, args=[*wrapper, "--", command, *args], env=env, cwd=str(BACKEND_DIR)
    )


def baseline(server_template: str | None) -> tuple[str, bool]:
    """The operator's classification. A server nobody has classified counts as production."""
    template = templates().get(server_template) if server_template else None
    return (template.environment, template.sensitive) if template else ("production", False)


def weakens(template: str | None, environment: str | None, sensitive: bool | None) -> bool:
    base_environment, base_sensitive = baseline(template)
    return (environment == "development" and base_environment == "production") or (sensitive is False and base_sensitive)


def check_command(command: str) -> None:
    allowed = get_settings().allowed_commands
    if command not in allowed:
        raise ValueError(f"command '{command}' is not in NEXUS_ALLOWED_COMMANDS (exact match required)")
