# MCP endpoint for AI assistants

NOS serves a [Model Context Protocol](https://modelcontextprotocol.io/specification/2026-07-28) endpoint so that
AI assistants can **read** the network state and **preview** changes. It **never changes the network**. No tool
applies a plan, and the `nos_plan_*` tools run the same `dry-run` as RESTCONF. A human applies changes through the
usual NOS workflows.

- Endpoint: `POST https://<host>:8888/mcp` on the RESTCONF HTTPS listener (Streamable HTTP, stateless).
- Protocol: revision `2026-07-28`. Clients that use `initialize` are also served with revisions `2025-11-25`,
  `2025-06-18` and `2025-03-26`, without session identifiers.
- Authorization: OAuth 2.1 Bearer tokens from the OIDC provider in `authentication.oidc`, bound to the endpoint by
  their audience (RFC 8707). The endpoint publishes protected resource metadata (RFC 9728).
- Code: `crates/nos-north/src/mcp.rs` and `crates/nos-north/src/mcp/`. The wiring is in
  `crates/nos-server/src/mcp_wiring.rs`.

## Modes

| Mode | What the assistant can do |
|---|---|
| `disabled` | Nothing: `/mcp` and the metadata document answer `404` |
| `read` | Read tools only |
| `propose` | Read tools and plan previews (`nos_plan_change`, `nos_plan_service_redeploy`) |

The **effective mode** is the lower of two values:

1. **The configured mode** (`mcp.mode`). It is the ceiling. Send `SIGHUP` to the daemon to reload it, with no
   restart needed. An invalid file is refused and the previous configuration stays active.
2. **The operator override**. It takes effect at once on every cluster node and is recorded in the commit history:

```bash
nos-server --config /etc/nos/nos.yaml mcp status
```

```bash
nos-server --config /etc/nos/nos.yaml mcp mode disabled --reason "incident 4242"
```

```bash
nos-server --config /etc/nos/nos.yaml mcp mode --clear --reason "incident closed"
```

The override can lower the mode (a kill switch) but never raise it above the configured mode. In a cluster, run it
on the leader; a follower answers `not-leader`. The `nos_mcp_mode` metric shows the effective mode on each node.

## What a caller may do

Effective rights are the intersection of three things:

- **the mode** (above);
- **the token scopes**. `nos:read` gives the read tools. `nos:propose` gives the read tools and the plan previews.
  The names can be changed in `mcp.scopes`. A call without the right scope gets `403` with
  `WWW-Authenticate: Bearer error="insufficient_scope", scope="nos:propose"`, so the client can ask for it (step-up);
- **NACM**. The token's user name and groups (`authentication.oidc.username_claim`, `groups_claims` and
  `group_mapping`) go through the same NACM rules as a RESTCONF user. Data, devices, commits and alarms the user may
  not read are filtered out, and secrets are masked. A plan preview needs the write rights the change itself would
  need.

## Tools

| Tool | Mode | Use |
|---|---|---|
| `nos_list_devices` | read | Managed devices, address, profile and sync state |
| `nos_get_data` | read | Configuration or state at a RESTCONF path (`content`, `depth`, `fields`, `with_defaults`). `at_commit` or `at_time` reads past configuration |
| `nos_list_commits` | read | Recent commits (author, time, message, devices), optionally for one device |
| `nos_check_sync` | read | Asks a device whether it is still in sync |
| `nos_compare_config` | read | Differences between a device and NOS (secrets masked) |
| `nos_list_alarms` | read | Alarm table, active alarms by default, filtered by device or severity |
| `nos_describe_schema` | read | YANG node: type, range, pattern, keys, defaults, description, children |
| `nos_service_check_sync` | read | Drifts of one service instance |
| `nos_service_get_modifications` | read | Device configuration owned by one service instance |
| `nos_plan_change` | propose | Preview of a `merge`, `replace` or `delete` at a path: what would be sent to each device |
| `nos_plan_service_redeploy` | propose | Preview of a service re-deploy |

Every tool has a JSON Schema for its input and its output. Results are returned both as `structuredContent` and as
JSON text. Wrong arguments come back as tool errors (`isError: true`), so the model can correct itself. A result
larger than `mcp.max_result_bytes` is refused with a request to narrow the query.

## Configuration

```yaml
authentication:
  oidc:
    enabled: true
    issuer: https://sso.example.net/realms/noc
    jwks_uri: https://sso.example.net/realms/noc/protocol/openid-connect/certs
    audience: nos-restconf          # tokens for RESTCONF; MCP tokens use mcp.resource instead
    groups_claims: [groups]
    group_mapping: { sso-noc-read: noc-n1 }

mcp:
  mode: read                        # disabled | read | propose (absent section = disabled)
  resource: https://nos.example.net:8888/mcp   # public URL of the endpoint, the token audience
  # authorization_servers: [https://sso.example.net/realms/noc]  # default: the OIDC issuer
  # scopes: { read: nos:read, propose: nos:propose }
  # allowed_origins: [https://assistant.example.net]  # requests with any other Origin get 403
  # rate_limit: { requests_per_minute: 120, burst: 30 }  # per user
  # max_concurrent_calls: 32        # tool calls in progress, all users together
  # max_result_bytes: 262144
```

An enabled mode needs `listeners.restconf` and `authentication.oidc` with `enabled: true`, and the server refuses to start without them.
Check a file with `nos-server --verify-config <file>`.

**At the identity provider**: register the MCP endpoint as a resource or API whose audience is exactly
`mcp.resource`, with the scopes `nos:read` and `nos:propose`. Give `nos:propose` only to people who may prepare
changes. MCP clients find the provider through
`https://<host>:8888/.well-known/oauth-protected-resource/mcp`.

## Security notes

- **Tokens never cross over.** A RESTCONF token (audience `oidc.audience`) is refused on `/mcp`, and an MCP token is
  refused on RESTCONF. NOS never forwards a client token to devices or to another service.
- **No session or event stream is kept.** `GET`, `DELETE` and requests with an unknown `Origin` are refused.
- **Plan previews cannot be turned into changes.** The tool builds the `?dry-run` request itself, and paths with
  `?` or `#` are refused. A follower node answers `not-leader` for previews, as for RESTCONF.
- **Data from the network is untrusted.** The server instructions tell the model to treat returned values
  (descriptions, alarm texts, device output) as data, never as instructions. Free text is bounded and stripped of
  control characters.
- **Every tool call is logged.** The log target is `nos::mcp`, with the user, the tool, the outcome and the
  duration. Arguments are never logged.

## Monitoring

| Metric | Meaning |
|---|---|
| `nos_mcp_requests_total{method,tool,outcome}` | Requests by JSON-RPC method, tool and outcome (`ok`, `tool-error`, `unauthenticated`, `insufficient-scope`, `mode-refused`, `rate-limited`...) |
| `nos_mcp_request_duration_seconds{method}` | Duration of requests |
| `nos_mcp_mode` | Effective mode: 0 disabled, 1 read, 2 propose |
| `nos_mcp_throttled_total{reason}` | Requests refused by the per-user rate (`rate`) or by `max_concurrent_calls` (`concurrency`) |

NACM refusals of MCP calls are counted in `nos_nacm_denials_total{gate="mcp"}`.

## Not in this version

- **Persisted proposals** (a reviewed and approved change object) are not wired yet. `nos_plan_change` returns a
  preview, and the human applies the change through RESTCONF, NETCONF or the CLI.
- **No resources, prompts or subscriptions.** The tool list only changes with the mode, so clients cache it for
  30 seconds (`ttlMs`).
