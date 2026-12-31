"""
Runtime configuration.

Everything is read from the environment once, in `Settings.from_env()`, and
every default is the safe one. With `NEXUS_ENV=production` the process refuses
to start if an insecure setting is present (see `production_problems`).

Any secret can be supplied as `NAME` or as `NAME_FILE` (a path), which is how
Docker and Kubernetes mount secrets.
"""
from __future__ import annotations

import json
import os
import secrets
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from cryptography.fernet import Fernet

BACKEND_DIR = Path(__file__).resolve().parent.parent


class ConfigError(RuntimeError):
    pass


def _bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    return default if raw is None or raw == "" else raw.strip().lower() in ("1", "true", "yes", "on")


def _csv(name: str, default: str = "") -> list[str]:
    return [v.strip() for v in os.environ.get(name, default).split(",") if v.strip()]


def _secret(name: str) -> str | None:
    file_path = os.environ.get(f"{name}_FILE")
    if file_path:
        return Path(file_path).read_text().strip() or None
    return os.environ.get(name) or None


def write_private(path: Path, content: str) -> None:
    """Create or replace a file only its owner can read."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(content)
    path.chmod(0o600)


@dataclass
class Settings:
    env: str = "development"
    data_dir: Path = BACKEND_DIR / ".data"
    database_url: str = ""
    auto_migrate: bool = True
    redis_url: str | None = None

    demo_mode: bool = False
    allow_dynamic_servers: bool = False
    allow_raw_commands: bool = False
    allowed_commands: list[str] = field(default_factory=list)
    allowed_remote_hosts: list[str] = field(default_factory=list)
    connector_hosts: list[str] = field(default_factory=list)
    shared_connector_orgs: list[str] = field(default_factory=lambda: ["default"])
    server_catalog_path: str | None = None

    allowed_origins: list[str] = field(default_factory=list)

    admin_api_key: str | None = None
    encryption_keys: list[str] = field(default_factory=list)
    audit_key: str = ""
    audit_checkpoint_path: Path | None = None
    metrics_token: str | None = None
    bootstrap_email: str | None = None
    bootstrap_password: str | None = None

    session_ttl_seconds: int = 8 * 3600
    oidc_issuer: str | None = None
    oidc_audience: str | None = None
    oidc_jwks_url: str | None = None
    oidc_discovery_url: str | None = None
    oidc_client_id: str | None = None
    oidc_client_secret: str | None = None
    oidc_role_claim: str = "nexus_role"
    oidc_org_claim: str = "nexus_org"

    connect_timeout: float = 20.0
    tool_timeout: float = 30.0
    health_interval: float = 30.0
    worker_interval: float = 5.0
    reconnect_base_delay: float = 1.0
    reconnect_max_delay: float = 60.0
    server_memory_mb: int = 1024

    approval_ttl_seconds: int = 3600
    critical_approvals: int = 2
    approval_webhook_url: str | None = None
    payload_retention_days: int = 0

    anthropic_api_key: str | None = None
    copilot_model: str = "claude-sonnet-5-6"

    @property
    def production(self) -> bool:
        return self.env == "production"

    @classmethod
    def from_env(cls) -> Settings:
        data_dir = Path(os.environ.get("NEXUS_DATA_DIR") or BACKEND_DIR / ".data").resolve()
        checkpoint = os.environ.get("NEXUS_AUDIT_CHECKPOINT_PATH")
        s = cls(
            env=os.environ.get("NEXUS_ENV", "development").strip().lower(),
            data_dir=data_dir,
            database_url=_secret("DATABASE_URL") or f"sqlite:///{data_dir / 'nexus.db'}",
            auto_migrate=_bool("NEXUS_AUTO_MIGRATE", True),
            redis_url=_secret("REDIS_URL"),
            demo_mode=_bool("NEXUS_DEMO_MODE"),
            allow_dynamic_servers=_bool("NEXUS_ALLOW_DYNAMIC_SERVERS"),
            allow_raw_commands=_bool("NEXUS_ALLOW_RAW_COMMANDS"),
            allowed_commands=_csv("NEXUS_ALLOWED_COMMANDS"),
            allowed_remote_hosts=_csv("NEXUS_ALLOWED_REMOTE_HOSTS"),
            connector_hosts=_csv("NEXUS_CONNECTOR_HOSTS"),
            shared_connector_orgs=_csv("NEXUS_SHARED_CONNECTOR_ORGS", "default"),
            server_catalog_path=os.environ.get("NEXUS_SERVER_CATALOG") or None,
            allowed_origins=_csv(
                "NEXUS_ALLOWED_ORIGINS",
                "http://127.0.0.1:3000,http://localhost:3000,http://127.0.0.1:8080,http://localhost:8080",
            ),
            admin_api_key=_secret("NEXUS_ADMIN_API_KEY"),
            encryption_keys=[k.strip() for k in (_secret("NEXUS_ENCRYPTION_KEY") or "").split(",") if k.strip()],
            audit_key=_secret("NEXUS_AUDIT_KEY") or "",
            audit_checkpoint_path=Path(checkpoint) if checkpoint else data_dir / "audit-checkpoints.jsonl",
            metrics_token=_secret("NEXUS_METRICS_TOKEN"),
            bootstrap_email=os.environ.get("NEXUS_BOOTSTRAP_ADMIN_EMAIL") or None,
            bootstrap_password=_secret("NEXUS_BOOTSTRAP_ADMIN_PASSWORD"),
            session_ttl_seconds=int(os.environ.get("NEXUS_SESSION_TTL_SECONDS", 8 * 3600)),
            oidc_issuer=os.environ.get("NEXUS_OIDC_ISSUER") or None,
            oidc_audience=os.environ.get("NEXUS_OIDC_AUDIENCE") or None,
            oidc_jwks_url=os.environ.get("NEXUS_OIDC_JWKS_URL") or None,
            oidc_discovery_url=os.environ.get("NEXUS_OIDC_DISCOVERY_URL") or None,
            oidc_client_id=os.environ.get("NEXUS_OIDC_CLIENT_ID") or None,
            oidc_client_secret=_secret("NEXUS_OIDC_CLIENT_SECRET"),
            oidc_role_claim=os.environ.get("NEXUS_OIDC_ROLE_CLAIM", "nexus_role"),
            oidc_org_claim=os.environ.get("NEXUS_OIDC_ORG_CLAIM", "nexus_org"),
            connect_timeout=float(os.environ.get("NEXUS_CONNECT_TIMEOUT_SECONDS", 20)),
            tool_timeout=float(os.environ.get("NEXUS_TOOL_TIMEOUT_SECONDS", 30)),
            health_interval=float(os.environ.get("NEXUS_HEALTH_CHECK_INTERVAL_SECONDS", 30)),
            worker_interval=float(os.environ.get("NEXUS_WORKER_INTERVAL_SECONDS", 5)),
            reconnect_base_delay=float(os.environ.get("NEXUS_RECONNECT_BASE_SECONDS", 1)),
            reconnect_max_delay=float(os.environ.get("NEXUS_RECONNECT_MAX_SECONDS", 60)),
            server_memory_mb=int(os.environ.get("NEXUS_SERVER_MEMORY_MB", 1024)),
            approval_ttl_seconds=int(os.environ.get("NEXUS_APPROVAL_TTL_SECONDS", 3600)),
            critical_approvals=max(1, int(os.environ.get("NEXUS_CRITICAL_APPROVALS", 2))),
            approval_webhook_url=_secret("NEXUS_APPROVAL_WEBHOOK_URL"),
            payload_retention_days=int(os.environ.get("NEXUS_PAYLOAD_RETENTION_DAYS", 0)),
            anthropic_api_key=_secret("ANTHROPIC_API_KEY"),
            copilot_model=os.environ.get("NEXUS_COPILOT_MODEL", "claude-sonnet-5-6"),
        )
        s.finalise()
        return s

    def production_problems(self) -> list[str]:
        problems = []
        if self.demo_mode:
            problems.append("NEXUS_DEMO_MODE must be false")
        if self.allow_raw_commands:
            problems.append("NEXUS_ALLOW_RAW_COMMANDS must be false (use the server catalog)")
        if "*" in self.allowed_origins:
            problems.append("NEXUS_ALLOWED_ORIGINS must not contain '*'")
        if not self.encryption_keys:
            problems.append("NEXUS_ENCRYPTION_KEY is required")
        if len(self.audit_key) < 32:
            problems.append("NEXUS_AUDIT_KEY is required (32+ characters)")
        if self.admin_api_key and len(self.admin_api_key) < 32:
            problems.append("NEXUS_ADMIN_API_KEY must be at least 32 characters")
        if self.database_url.startswith("sqlite"):
            problems.append("DATABASE_URL must point at PostgreSQL")
        return problems

    def finalise(self) -> None:
        if self.env not in ("development", "production"):
            raise ConfigError("NEXUS_ENV must be 'development' or 'production'")
        if self.oidc_issuer and not (self.oidc_audience or self.oidc_client_id):
            raise ConfigError("NEXUS_OIDC_ISSUER needs NEXUS_OIDC_CLIENT_ID (dashboard sign-in) or NEXUS_OIDC_AUDIENCE (API tokens)")
        if self.oidc_issuer and self.production and not self.oidc_issuer.startswith("https://"):
            raise ConfigError("NEXUS_OIDC_ISSUER must use https in production")
        if self.production:
            problems = self.production_problems()
            if problems:
                raise ConfigError("refusing to start in production:\n  - " + "\n  - ".join(problems))
        self.data_dir.mkdir(parents=True, exist_ok=True)
        if not self.production:
            self._load_dev_secrets()
        for key in self.encryption_keys:
            try:
                Fernet(key)
            except ValueError as exc:
                raise ConfigError("NEXUS_ENCRYPTION_KEY must be Fernet key(s); run `python -m nexus.cli gen-keys`") from exc

    def _load_dev_secrets(self) -> None:
        """Development only: keep generated keys in a private file so restarts can still decrypt."""
        if self.encryption_keys and self.audit_key:
            return
        path = self.data_dir / "dev-secrets.json"
        stored = json.loads(path.read_text()) if path.exists() else {}
        if not stored:
            stored = {"encryption_key": Fernet.generate_key().decode(), "audit_key": secrets.token_urlsafe(48)}
            write_private(path, json.dumps(stored))
        self.encryption_keys = self.encryption_keys or [stored["encryption_key"]]
        self.audit_key = self.audit_key or stored["audit_key"]


@lru_cache
def get_settings() -> Settings:
    return Settings.from_env()
