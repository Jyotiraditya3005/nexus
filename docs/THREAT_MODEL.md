# Threat model

## What NEXUS trusts

The operator, the host it runs on, its database's availability, and the keys in its environment.
It does **not** trust agents, tool arguments, MCP servers, tool descriptions, tool results, or browsers.

## Defended

| Threat | Defence | Tests |
|---|---|---|
| An agent acts as another agent | Identity comes only from the API key, stored hashed | `test_identity.py` |
| An agent reads other agents' data | Every read is scoped to the agent; the control plane refuses agent keys | `test_identity.py` |
| One tenant reaches another | Every query filters by organization; foreign ids answer 404 | `test_tenants_are_isolated` |
| One tenant reaches another's upstream systems | Credentials, hosts and folders belong to an organization; the deployment's own are limited to named ones | `test_connectors.py` |
| A connector is pointed at an internal address | Hosts are allowlisted per organization; connection options that read local files are refused | `test_connectors.py` |
| An organization admin makes a dangerous connector look harmless | The operator's classification is a floor | `test_connectors.py` |
| A hijacked agent calls dangerous tools | Denied by default, risk-based approval, scopes, limits | `test_gateway.py`, `test_policy_engine.py` |
| Someone approves their own action, or twice | Requester excluded, one vote per person (unique constraint), two people for critical calls | `test_approvals.py` |
| Concurrent approvals run a call twice | Atomic state change decides one winner | `test_simultaneous_decisions_run_the_call_exactly_once` |
| A call gets riskier after approval | Risk is assessed again; if it rose, earlier votes lapse | `test_a_call_that_became_more_dangerous_needs_approval_again` |
| An approval outlives the permission behind it | Everything is checked again before running; approvals expire | `test_everything_is_checked_again_after_approval` |
| A server swaps a reviewed tool, or adds one later | Definitions are compared on live connections and before approved calls; changed and new tools are quarantined | `test_registry.py`, `test_registry_alone.py` |
| A tool publishes a schema that disables checking, fetches URLs, or stalls the gateway | Unusable schemas are quarantined; references stay inside; matching is time-limited | `test_schemas.py` |
| A server lies about a tool being harmless | Hints from servers outside the catalog can only raise risk | `test_units.py` |
| Registering a server runs arbitrary code | Off by default, catalog only, remote hosts allowlisted; raw commands impossible in production | `test_registry.py` |
| An MCP server reads NEXUS's secrets | It receives only the variables its catalog entry names | `test_servers_do_not_inherit_nexus_secrets` |
| Reading files outside the docs folder | Plain names only, resolved path checked, symlinks refused | `test_mcp_servers.py` |
| Writing through a "read-only" SQL tool | Enforced by the database: read-only connection and authorizer, or a read-only role and transaction | `test_mcp_servers.py`, `test_database.py` |
| Editing or deleting audit events | Keyed hash chain, signed checkpoints; the application's database role cannot do it at all | `test_audit.py`, `test_database.py` |
| Secrets in logs, responses or URLs | Redaction, encryption at rest, no credentials in URLs | `test_gateway.py`, `test_audit.py` |
| A forged or replayed single sign-on answer | PKCE, state, nonce, signature, issuer, audience; verified email; no role means no access | `test_oidc.py`, `builder.test.ts` |
| Password guessing | scrypt, limits per account and address, uniform answers | `test_identity.py` |
| Script injection through tool data | React escaping, a content security policy | `app.test.tsx` |

## Not defended

- **Somebody who controls the NEXUS host or its environment.** They have the keys. Checkpoints copied elsewhere still reveal past tampering.
- **A malicious stdio MCP server.** Resource limits and a clean environment are not isolation: it can use the network and read files its user can read. Use a container and a URL.
- **A low-risk call in the seconds after a tool changes silently.** Changes are noticed when announced, at each health check, and before approved calls.
- **An allowed tool used within its limits for a bad purpose.** Policy conditions narrow this; they cannot judge intent.
- **Prompt injection itself.** NEXUS limits what an injected agent can do, and flags suspicious tool descriptions. It does not inspect tool results for injected instructions.
- **Secrets that match no pattern.** Redaction is best effort.
- **Denial of service** beyond per-agent limits and size and time caps. Put a rate-limiting proxy in front if exposed.
- **Sign-in limits behind a proxy** count the proxy's address, unless uvicorn is told to trust its forwarded headers. The per-account limit still applies.
- **The dashboard's session token** is in `sessionStorage`, so a script injection would expose it for up to 8 hours. There is no multi-factor sign-in for local accounts; use an identity provider.
