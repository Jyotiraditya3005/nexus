# NEXUS

A security gateway and control plane for AI agents that use tools through the
[Model Context Protocol](https://modelcontextprotocol.io).

Agents connect to NEXUS instead of to MCP servers directly. For every tool call,
NEXUS checks who is asking, what policy allows, and how risky the call is. It
runs the call, refuses it, or holds it until people approve, and records what
happened in a tamper-evident log.

```
MCP client ──/mcp──┐
REST client ─/api──┤   identity → policy → risk ─┬─ deny
Dashboard ─────────┘   (scopes)  (context) (score) ├─ hold → approval → recheck ─┐
                                                   └─ allow ─────────────────────┴→ MCP server → audit log
```

![The path of one approved call](docs/images/gateway.png)

## Try it

Needs Python 3.12+ and Node 20.9+.

```bash
./run.sh --demo
```

Open http://127.0.0.1:3000 and pick a demo sign-in. A good first tour:

1. **Gateway**: call `postgres.execute` as `devops-agent`. It is critical, so it is held.
2. Sign in as `approver@demo.local`, then as `approver2@demo.local`, and approve it. One person is not enough.
3. **Gateway** again: the call has run, and its whole path can be replayed.
4. **Policies**: build a rule without writing JSON, and simulate it against recent real calls before saving.
5. Let an agent try something forbidden three times, then open **Incidents** and stop it from there.
6. **Audit log**: verify the hash chain.

`./run.sh` without `--demo` starts empty. `./run.sh --demo --lite` serves a small dashboard that needs no Node.

### Connect an MCP client

Point any client that supports Streamable HTTP at `http://127.0.0.1:8000/mcp`, with an agent's
API key as the bearer token. (Demo keys are in `backend/.data-demo/demo-credentials.json`.)

```python
import asyncio, httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

async def main():
    async with httpx2.AsyncClient(headers={"Authorization": "Bearer nexus_..."}) as http:
        async with Client(streamable_http_client("http://127.0.0.1:8000/mcp", http_client=http)) as nexus:
            print([t.name for t in (await nexus.list_tools()).tools])        # only what this agent may use
            print(await nexus.call_tool("docs__search_docs", {"query": "fraud"}))

asyncio.run(main())
```

A held call returns `awaiting_approval` with an `execution_id`; the agent follows it with `nexus__get_execution`.

## What it does

| Area | Behaviour |
|---|---|
| **MCP gateway** | One authenticated Streamable HTTP endpoint in front of every upstream server. `tools/list` is filtered per agent; `tools/call` runs the full pipeline. |
| **Policy** | Role, server and tool rules with conditions on arguments, environment, operation, time and risk. Deterministic precedence, denied by default. Per-agent rate limits and daily budgets. Versions, rollback, conflict detection, simulation against real history. |
| **Risk** | One engine scores every call and explains the score. High risk needs approval even where policy allows. A low score never overrides a denial. |
| **Approvals** | Only signed-in people decide, never the requester, and critical calls need two. Requests expire. Identity, policy, server and tool definition are all checked again after approval, and a call that became riskier in the meantime needs approving again. |
| **Execution** | At most once. Approved calls survive a crash; calls with an unknown outcome are marked `interrupted` and never retried. Idempotency keys. No database connection is held during upstream calls. |
| **Identity** | Password sign-in or single sign-on (OpenID Connect with PKCE) for people, in four roles. Per-agent keys with scopes, expiry, rotation and revocation. Organizations are isolated from each other, including their upstream credentials, hosts and files. |
| **Audit** | HMAC hash chain per organization, signed checkpoints outside the database, search, CSV/JSON export, and a live stream that resumes without gaps. |
| **Registry** | Trusted server catalog, supervised connections with backoff. A tool that changes, appears later, or has a schema that cannot check arguments is quarantined, also while connected. |
| **Security** | Incidents group an agent's suspicious calls for investigation and containment. A copilot gives rule-based findings with evidence and simulatable policy fixes. Claude can write the summary; it cannot add findings or change anything. |
| **Operations** | PostgreSQL (as a role that cannot alter the schema or the audit history) or SQLite, with migrations; Redis for shared limits, Prometheus metrics, OpenTelemetry traces, JSON logs with request ids. |

Bundled MCP servers: `docs`, `postgres` (a SQLite demo), `github` (simulated), and for real systems
`postgresql` and `github-api`.

## What has and has not been verified

Tested on this code:

- **299 backend tests** on PostgreSQL 16 and Redis 7 (285 on SQLite), against a real server and real MCP subprocesses. Coverage 93%.
- **28 dashboard tests and 5 browser tests**, including the two-person approval above.
- **Single sign-on against a real Keycloak 26**, in a browser: roles, organizations, and refusal without a role.
- **The proxy configuration in real nginx**, and the Prometheus configuration and alerts with `promtool`.
- **The Compose stack, demo and production**: images built from these Dockerfiles, migration, restricted database role, network
  isolation of the MCP container, browser tests through the proxy, and recovery from `kill -9`. One caveat: Docker Hub could not be
  reached, so the official base images were replaced by stand-ins made from Ubuntu packages. CI runs the same checks on the real ones.

Not verified, so treat with care:

- **The CI workflow has not run on GitHub yet.** That is also the first build on the official base images.
- **`github-api` has only been tested against a mock.** To check it against your own repository (reads only):
  `NEXUS_TEST_GITHUB_TOKEN=... NEXUS_TEST_GITHUB_REPO=owner/repo pytest tests/test_github_live.py`
- **The Claude summary was tested with a stub**, not a live API call. The Grafana dashboard has not been opened.

Known limits:

- Stdio MCP servers run with resource limits, a clean environment and no privilege escalation, but they are not containers: they share the host's network and readable files. Run anything you do not trust in its own container and register its URL (`mcp-docs` in the Compose file shows how).
- Redaction is pattern matching and can miss unusual secrets.
- A tool that changes its definition is noticed at once if the server announces it, otherwise at the next health check (30 seconds), and always right before a call that needed approval. A low-risk call in that gap can still reach the changed tool.
- Not built: Kubernetes manifests and Helm, Vault, S3/Slack/Jira servers, MCP resources and prompts (only tools are proxied).

[docs/REVIEW_STATUS.md](docs/REVIEW_STATUS.md) goes through the project review item by item.
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) lists what is defended against, and what is not.

## Performance

`scripts/benchmark.py`, 1000 real MCP calls, PostgreSQL and Redis, one process, on a 2-core ARM machine that also ran the
databases and the load generator:

| Milliseconds | p50 | p95 | p99 |
|---|---|---|---|
| Added by NEXUS (policy, risk, audit), one caller | 4.3 | 4.6 | 5.5 |
| End to end, one caller | 14.7 | 16.1 | 17.6 |
| End to end, ten callers | 156.3 | 251.3 | 322.8 |

Throughput was about 65 calls per second and did not rise with more callers: this setup is CPU-bound. The audit chain also
makes writes within one organization take turns. Measure on your own hardware before quoting numbers.

## Deploying

```bash
cp .env.example .env
(cd backend && python3 -m nexus.cli gen-keys) >> .env    # needs nothing installed
docker compose up --build                       # demo data, http://127.0.0.1:3000
docker compose --profile monitoring up          # plus Prometheus and Grafana (:3001)
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build    # production settings
```

With `NEXUS_ENV=production`, NEXUS refuses to start with demo mode, raw commands, wildcard CORS, SQLite, a database superuser, or
missing keys. In Compose, a separate one-shot service migrates the schema; the backend never sees that password.
Put TLS in front. Keep `NEXUS_ENCRYPTION_KEY` and `NEXUS_AUDIT_KEY` backed up apart from the database: without the first,
stored arguments cannot be read; without the second, the log cannot be verified.

### Single sign-on

Works with any OpenID Connect provider. To try it with the bundled Keycloak realm, uncomment the four Keycloak lines in `.env`,
set `KEYCLOAK_ADMIN_PASSWORD`, and run `docker compose --profile sso up`. At http://localhost:8180, add a user to the `nexus` realm
with a verified email address, and give them one of the realm roles `super_admin`, `org_admin`, `security_analyst` or `approver`.
Someone without a role cannot sign in. An optional user attribute `nexus_org` picks their organization.

For your own provider, register a client with PKCE and the redirect address `https://<dashboard>/callback/`, and set
`NEXUS_OIDC_ISSUER`, `NEXUS_OIDC_CLIENT_ID` and, for a confidential client, `NEXUS_OIDC_CLIENT_SECRET`.

### Who may use which connection

Credentials in the NEXUS environment (`MCP_*`) serve only the organizations in `NEXUS_SHARED_CONNECTOR_ORGS`, by default just
`default`. Every other organization enters its own in the registry. They are stored encrypted, never shown again, and never mixed
with the deployment's. Hosts are allowed per organization:

```bash
NEXUS_CONNECTOR_HOSTS=acme@db.acme.example:5432,*@shared-db.example
NEXUS_ALLOWED_REMOTE_HOSTS=acme@tools.acme.example
```

An entry without `org@` applies to the shared organizations only. Organization administrators can mark a server as more sensitive
than the operator's catalog says, but not less.

### Connecting real systems

**PostgreSQL**: create the roles in `deploy/postgres/roles.sql`, set `MCP_POSTGRES_READ_DSN` (and
`MCP_POSTGRES_WRITE_DSN` if agents may write), then add the `postgresql` template in the registry. It refuses to start
with a superuser, or with a read role that can write.

**GitHub**: set `MCP_GITHUB_REPOS=owner/repo,...` and either a GitHub App (`MCP_GITHUB_APP_ID`,
`MCP_GITHUB_INSTALLATION_ID`, `MCP_GITHUB_PRIVATE_KEY_FILE`) or a fine-grained `MCP_GITHUB_TOKEN`, then add `github-api`.

**Your own server**: list it in a JSON file and set `NEXUS_SERVER_CATALOG`:

```json
{"billing": {"command": "/opt/billing/server", "args": [], "pass_env": ["BILLING_TOKEN"], "environment": "production", "sensitive": true}}
```

or run it elsewhere, allow its host in `NEXUS_ALLOWED_REMOTE_HOSTS`, and register its URL.

### Settings

| Variable | Default | |
|---|---|---|
| `NEXUS_ENV` | `development` | `production` turns on the startup checks |
| `DATABASE_URL` | SQLite in the data directory | `postgresql+psycopg://...` |
| `REDIS_URL` | none | Shares rate limits between replicas. If it is set but down, limited calls are refused. |
| `NEXUS_ENCRYPTION_KEY`, `NEXUS_AUDIT_KEY` | generated in development | From `gen-keys`. Several encryption keys, comma-separated, allow rotation. |
| `NEXUS_DEMO_MODE` | `false` | Sample data and sign-ins |
| `NEXUS_ALLOW_DYNAMIC_SERVERS` | `false` | Allow adding servers through the API |
| `NEXUS_ALLOW_RAW_COMMANDS`, `NEXUS_ALLOWED_COMMANDS` | `false`, none | Development only: register a command by exact path |
| `NEXUS_ALLOWED_REMOTE_HOSTS`, `NEXUS_CONNECTOR_HOSTS` | none | Hosts for remote servers and for organizations' own databases, as `org@host[:port]` |
| `NEXUS_SHARED_CONNECTOR_ORGS` | `default` | Organizations that may use this deployment's `MCP_*` credentials |
| `NEXUS_AUTO_MIGRATE`, `NEXUS_MIGRATION_DATABASE_URL` | `true`, none | Set to `false` to run as a restricted role, and migrate separately as the owner |
| `NEXUS_ALLOWED_ORIGINS` | local dashboards | CORS |
| `NEXUS_ADMIN_API_KEY` | none | For automation. Cannot decide approvals. |
| `NEXUS_BOOTSTRAP_ADMIN_EMAIL`, `_PASSWORD` | none | Creates the first administrator |
| `NEXUS_OIDC_ISSUER`, `_CLIENT_ID`, `_CLIENT_SECRET`, `_DISCOVERY_URL` | none | Single sign-on for the dashboard |
| `NEXUS_OIDC_AUDIENCE`, `_JWKS_URL`, `_ROLE_CLAIM`, `_ORG_CLAIM` | none, none, `nexus_role`, `nexus_org` | Also accept the provider's access tokens on the API; claim names (dotted paths work) |
| `NEXUS_APPROVAL_TTL_SECONDS`, `NEXUS_CRITICAL_APPROVALS` | `3600`, `2` | |
| `NEXUS_APPROVAL_WEBHOOK_URL` | none | Slack-compatible. Arguments are never included. |
| `NEXUS_PAYLOAD_RETENTION_DAYS` | `0` (keep) | Erase stored arguments and results after this long |
| `NEXUS_AUDIT_CHECKPOINT_PATH` | data directory | Put it on write-once storage |
| `NEXUS_TOOL_TIMEOUT_SECONDS`, `NEXUS_SERVER_MEMORY_MB` | `30`, `1024` | |
| `NEXUS_METRICS_TOKEN` | none | Required for `/metrics` in production |
| `ANTHROPIC_API_KEY`, `NEXUS_COPILOT_MODEL` | none, `claude-sonnet-5-6` | Written summaries in the copilot |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | none | Turns on tracing |

## Development

```bash
python3.12 -m venv backend/venv && backend/venv/bin/pip install --require-hashes -r backend/requirements-dev.txt
backend/venv/bin/pytest                                    # SQLite
NEXUS_TEST_POSTGRES=postgresql://postgres:pw@127.0.0.1:5432/postgres \
NEXUS_TEST_REDIS=redis://127.0.0.1:6379/0 backend/venv/bin/pytest      # throwaway servers only
cd frontend && npm ci && npm test && npm run lint && npm run build
npm run e2e                                                # with ./run.sh --demo running
```

```
backend/nexus/
  gateway/     core.py (the pipeline), mcp_ingress.py (/mcp), events.py (live stream), notify.py
  policy/      engine, conditions, limits, versions and simulation
  risk/        the one risk engine
  registry/    connections, trusted catalog, sandbox wrapper, tool sync
  audit/       hash chain and redaction
  security/    incidents and copilot
  api/         auth and routes
  mcp_servers/ docs, github (simulated, live), postgres (demo, live)
backend/migrations/   frontend/   frontend-lite/   deploy/   tests/   scripts/
```

After changing `db/models.py`, run `alembic revision --autogenerate -m "..."` in `backend/`; a test fails if you forget.

**Upgrading**: a 2.0 database is migrated automatically. Things that changed since: connectors in organizations other than `default`
need their own credentials; bundled demo files moved to a folder per organization; Compose needs the new passwords in `.env` and a
fresh PostgreSQL volume, because roles are created only when it is first set up. Databases from before 2.0 are not converted, and
NEXUS stops with a message if it finds one.
