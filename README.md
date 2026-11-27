# IPaOpenProject-MCP

Read-only [Model Context Protocol](https://modelcontextprotocol.io) server for **OpenProject Community**
(API v3), served over Streamable HTTP and protected by its **own OAuth 2.1 authorization server**
(authorization code + PKCE S256). OpenProject Community has no built-in MCP, so this service sits next to
it on the same domain behind the existing nginx, routed by path.

```
MCP client ──Bearer opmcp_at_…──▶ nginx ─/ipabot-openproject-mcp/──────▶ openproject-mcp ──Bearer (upstream token)──▶ OpenProject /api/v3
     │                                   ─/ipabot-openproject-mcp-auth/─▶   (OAuth AS)    ──/oauth/token (confidential)─▶ OpenProject OAuth
     └─ browser: consent page → OpenProject login/authorize → /ipabot-openproject-mcp-auth/callback → client redirect
```

## Security model

- The MCP server issues and validates **its own** opaque tokens (`opmcp_at_…`, `opmcp_rt_…`), stored only as
  SHA-256 hashes, bound to client, user, scope and resource (`<PUBLIC_BASE_URL><MCP_PATH>/`).
  **MCP tokens are never passed to OpenProject.**
- Upstream OpenProject access/refresh tokens are obtained per user through a confidential OAuth application
  (PKCE as well), encrypted at rest with AES-256-GCM (`TOKEN_ENCRYPTION_KEY`, AAD bound to the user id), and
  never returned to MCP clients. A dead upstream refresh token revokes that user's MCP tokens (forces re-auth).
- Explicit consent page (CSRF cookie bound, `frame-ancestors 'none'`) before redirecting to OpenProject.
- Dynamic Client Registration (RFC 7591) with redirect URI policy: `https`, loopback `http`, or native
  private-use schemes; optional strict prefix allowlist (`REDIRECT_URI_ALLOWLIST`); can be disabled.
- Refresh token rotation with reuse detection (family revocation), single-use auth codes, token revocation
  (RFC 7009), `iss` in authorization responses (RFC 9207), Host allowlist (DNS rebinding), optional Origin
  allowlist, rate limits on auth endpoints.
- Minimal scope: one MCP scope `openproject:read`; upstream scope `api_v3`. **Only GET** requests are issued
  against the API. No write tools exist in this release.

## Tools (all `readOnlyHint: true`)

| tool | OpenProject API |
| --- | --- |
| `get_current_user` | `GET /api/v3/users/me` |
| `list_projects` | `GET /api/v3/projects` (name/identifier search, archived filter, paging) |
| `get_project` | `GET /api/v3/projects/{id}` |
| `search_work_packages` | `GET /api/v3/work_packages` or `/projects/{id}/work_packages` (status open/closed/all, assignee, text, sort, paging) |
| `get_work_package` | `GET /api/v3/work_packages/{id}` |
| `list_work_package_activities` | `GET /api/v3/work_packages/{id}/activities` |

## Endpoints

The production-safe defaults are `MCP_PATH=/ipabot-openproject-mcp` and
`AUTH_PATH=/ipabot-openproject-mcp-auth`; `/mcp` remains reserved for OpenProject's native MCP route:

| path | purpose |
| --- | --- |
| `POST /ipabot-openproject-mcp/` (and `/ipabot-openproject-mcp`) | MCP Streamable HTTP endpoint (stateless, JSON responses). 401 + `WWW-Authenticate: Bearer resource_metadata=…` without a token |
| `/ipabot-openproject-mcp-auth/.well-known/oauth-protected-resource`, `/.well-known/oauth-protected-resource/ipabot-openproject-mcp` | RFC 9728 metadata |
| `/ipabot-openproject-mcp-auth/.well-known/oauth-authorization-server`, `/.well-known/oauth-authorization-server/ipabot-openproject-mcp-auth` | RFC 8414 metadata (issuer `…/ipabot-openproject-mcp-auth`) |
| `/ipabot-openproject-mcp-auth/register`, `/authorize`, `/authorize/decision`, `/callback`, `/token`, `/revoke` | OAuth AS |
| `/ipabot-openproject-mcp-auth/healthz`, `/healthz` | liveness |
| `/ipabot-openproject-mcp-auth/readyz`, `/readyz` (`?deep=1` also probes OpenProject) | readiness: DB + upstream OAuth client configured |

## Configuration

Environment only — see [`.env.example`](.env.example). Nothing (domain, prefixes, hosts, secrets) is hard-coded.
Secrets also accept `<NAME>_FILE`. Required: `PUBLIC_BASE_URL`, `OPENPROJECT_BASE_URL`, `TOKEN_ENCRYPTION_KEY`.
Without `OPENPROJECT_OAUTH_CLIENT_ID/SECRET` the service runs (health OK, readiness 503, `/authorize` answers
`temporarily_unavailable`).

### OpenProject OAuth application (admin, one-time)

*Administration → Authentication → OAuth applications → + Add*

- Name: `MCP` (any)
- Redirect URI: `<PUBLIC_BASE_URL><AUTH_PATH>/callback` (e.g. `https://openproject.example.com/ipabot-openproject-mcp-auth/callback`)
- Scopes: `api_v3`
- Confidential: **yes**; client credentials user: none

Put the resulting Client ID / Secret into the server `.env` and restart the container.

## Development

```sh
npm ci
npm test          # typecheck + end-to-end tests against a mock OpenProject
npm run build && node dist/server.js
```

## Deployment

See [`deploy/futron/DEPLOY.md`](deploy/futron/DEPLOY.md).
