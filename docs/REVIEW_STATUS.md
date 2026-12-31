# Status against the project reviews

## Second review: remaining issues

| Priority | Issue | Status |
|---|---|---|
| P0 | Tenant isolation at upstream resources | Done. Each organization has its own credentials (encrypted), allowed hosts and folders. The deployment's credentials serve only named organizations. |
| P0 | Tool definition changes during active connections | Done. Checked when the server announces a change, at every health check, and right before an approved call. Tools that appear later are quarantined too. |
| P0 | Risk changes after approval | Done. If the level rose, earlier votes lapse and the call needs approving again under the new rules. |
| P0 | Invalid upstream schemas fail open | Done. They are quarantined and cannot be accepted. References to URLs, runaway patterns and multiplying references are also stopped. |
| P1 | Approval notifications for MCP requests | Done. Sent from the shared pipeline, whatever the entrance. |
| P1 | Organization admins weakening classification | Done. The operator's catalog is a floor; only a super admin may go below it. |
| P1 | Restricted PostgreSQL role | Done. The application cannot change the schema, or edit or delete audit events. Production refuses to start as a superuser. |
| P1 | Execute the Docker and CI pipeline | Mostly. The Compose stack was built and tested in both modes, on stand-in base images because Docker Hub was unreachable. **For you:** push, and let CI build on the official ones. |

| Suggested addition | Status |
|---|---|
| Keycloak sign-in for the dashboard | Done, and tested in a browser against a real Keycloak 26. A ready-made realm is included. |
| Overview analytics, visual policy builder, incident page | Done |
| Mobile layout | Every page is tested at 380 pixels wide |
| GitHub against a real repository | **For you:** one command, in the README. It needs your token. |
| Public demo, walkthrough video | **For you** |
| Kubernetes and Helm, S3, Vault | Not built. The review called them optional and advised against adding more infrastructure now. |

Found and fixed along the way, by running things for real: nginx redirected a refresh to the container's internal port and dropped security headers on static files; Redis had no password; successful sign-ins counted towards the lockout; a Redis outage was reported as "too many attempts".

## First review

Every critical and high finding is done, as are sections 3, 5 to 11 and 13. What is still open from it: OPA (optional), email notifications and escalation, S3, Slack, Jira and Kubernetes connectors, automated backups, Vault, Kubernetes and Helm.

Two notes on choices: the job queue is a status column and the event outbox is the audit table, so separate tables and Redis Streams were not needed. A missing justification is shown to reviewers rather than refused, because most MCP clients cannot send one.

## For the resume

You can say: MCP-native gateway, contextual policy, risk scoring, two-person approvals, crash-safe execution, multi-tenancy with isolated connectors, PostgreSQL, Redis rate limiting, tamper-evident audit, single sign-on with Keycloak, tracing and metrics.

Wait for CI to pass before claiming a tested container pipeline. Do not claim Kubernetes or Vault.
Run the tests and the benchmark yourself before quoting them, and be ready to explain them: 4.3 ms is NEXUS's own median overhead for one caller on two cores. End to end it is 14.7 ms.
