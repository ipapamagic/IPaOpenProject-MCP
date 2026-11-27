# IPaOpenProject-MCP

[Model Context Protocol](https://modelcontextprotocol.io) server for **OpenProject Community**
(API v3), served over Streamable HTTP and protected by its **own OAuth 2.1 authorization server**
(authorization code + PKCE S256). It reads, and — when the user grants `openproject:write` — changes
OpenProject data strictly **as the connected user**, with that user's OpenProject permissions. OpenProject Community has no built-in MCP, so this service sits next to
it on the same domain behind the existing nginx, routed by path.

```
MCP client ──Bearer opmcp_at_…──▶ nginx ─/custom-mcp/──────▶ openproject-mcp ──Bearer (upstream token)──▶ OpenProject /api/v3
     │                                   ─/custom-mcp-auth/─▶   (OAuth AS)    ──/oauth/token (confidential)─▶ OpenProject OAuth
     └─ browser: consent page → OpenProject login/authorize → /custom-mcp-auth/callback → client redirect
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
- Scopes: see [Scopes and authorization](#scopes-and-authorization). Upstream OpenProject scope is `api_v3`.

## Scopes and authorization

| MCP scope | grants | upstream calls |
| --- | --- | --- |
| `openproject:read` | always included; read/discovery tools | `GET` only |
| `openproject:write` | implies read; adds the mutation tools below | `GET`, `POST`, `PATCH`, `DELETE` (+ `POST …/form` validation) |

- **The user decides on the consent page.** A "也允許寫入" checkbox is pre-ticked only when the client requested
  `openproject:write`; unticking it issues a read-only grant, ticking it lets a client that asked only for read
  (or omitted `scope`) get write. The granted scope is returned in the token response. Omitted `scope` = read.
- Tools are registered **per token**: a read-only token does not even see write tools, and a read-only token
  only ever causes `GET` requests upstream (covered by tests).
- **No privilege escalation.** Every call uses the connected user's own OpenProject OAuth token (no service
  account, no admin token, no retry with other credentials). OpenProject's 403/404/422 answers are returned as
  tool errors verbatim (e.g. "OpenProject denied this action for your account (HTTP 403)").
- Upstream scope stays `api_v3`: OpenProject has no finer OAuth scope, and `api_v3` already acts with exactly
  the user's permissions. **No change to the OpenProject OAuth application is needed.**
- Existing connections keep their read-only grant; users reconnect (re-authorize) to opt into writes.
  A refresh can narrow but never widen a grant. `ENABLE_WRITE_TOOLS=false` removes the write scope from
  metadata, rejects it at `/authorize`, ignores a forged consent checkbox, and hides write tools even for
  previously issued write tokens.
- **Full API v3 coverage** comes from dedicated tools for the common workflows plus two generic tools
  (`openproject_api_get`, `openproject_api_write`) for every other API v3 endpoint — still with the user's
  own token and under the path policy below.
- **Never offered:** deleting whole projects, users or groups; user/group/OAuth/backup administration unless
  `ENABLE_ADMIN_API_PATHS=true` (and then only with an exact confirm phrase and the user's own admin rights);
  binary file downloads; multipart uploads other than `upload_work_package_attachment`.

## Tools

### Read / discovery (`openproject:read`, `readOnlyHint: true`, `GET` only)

| tool | OpenProject API |
| --- | --- |
| `get_current_user` | `GET /users/me` |
| `list_projects`, `get_project` | `GET /projects`, `/projects/{id}` |
| `search_work_packages` | `GET /work_packages` or `/projects/{id}/work_packages` (status, assignee, text, sort, paging) |
| `get_work_package` | `GET /work_packages/{id}` — includes `lockVersion` and ids of status/type/priority/assignee/version/category |
| `list_work_package_activities` | `GET /work_packages/{id}/activities` |
| `list_work_package_watchers` | `GET /work_packages/{id}/watchers` |
| `list_work_package_relations` | `GET /relations?filters=[involved = id]` |
| `list_work_package_attachments` | `GET /work_packages/{id}/attachments` (metadata only; download URLs omitted) |
| `list_statuses`, `list_priorities`, `list_types` | `GET /statuses`, `/priorities`, `/types` or `/projects/{id}/types` |
| `list_project_versions`, `list_project_categories` | `GET /projects/{id}/versions`, `/projects/{id}/categories` |
| `list_available_assignees` | `GET /projects/{id}/available_assignees` |
| `search_principals` | `GET /principals` (name, project member filter) |
| `list_project_members`, `list_roles` | `GET /memberships?filters=[project]`, `GET /roles` |
| `list_time_entries` | `GET /time_entries` (project, work package, user, date range) |
| `list_notifications` | `GET /notifications` (unread only by default, optional project) |
| `openproject_api_get` | `GET /api/v3/<any path>` with optional query (filters, sortBy, select, pageSize…) — raw HAL, size-capped, signed URLs stripped, no binary content |

### Write (`openproject:write`; strict schemas, unknown keys rejected)

| tool | OpenProject API | concurrency / safety |
| --- | --- | --- |
| `get_work_package_allowed_values` | `POST /work_packages/{id}/form` (validation only) | allowed statuses (workflow), types, priorities, versions, categories |
| `create_work_package` | `POST /projects/{id}/work_packages` | `notify` |
| `update_work_package` | `PATCH /work_packages/{id}` | **`lockVersion` required** (status/assignee excluded: dedicated tools) |
| `change_work_package_status` | `PATCH /work_packages/{id}` (+ optional comment) | `lockVersion`; workflow enforced by OpenProject |
| `assign_work_package` | `PATCH /work_packages/{id}` | `lockVersion`; assignee/responsible, `null` clears |
| `add_work_package_comment` / `update_work_package_comment` | `POST /work_packages/{id}/activities` / `PATCH /activities/{id}` | |
| `add_work_package_watcher` / `remove_work_package_watcher` | `POST /work_packages/{id}/watchers` / `DELETE …/watchers/{user}` | |
| `create_work_package_relation` / `delete_work_package_relation` | `POST /work_packages/{id}/relations` / `DELETE /relations/{id}` | no self-relations |
| `upload_work_package_attachment` | `POST /work_packages/{id}/attachments` (multipart) | inline base64 only, `MAX_ATTACHMENT_BYTES` |
| `list_time_entry_activities` | `POST /time_entries/form` (validation only) | |
| `create_time_entry` / `update_time_entry` | `POST /time_entries` / `PATCH /time_entries/{id}` | update: **`expectedUpdatedAt` precondition** |
| `create_version` / `update_version` | `POST /versions` / `PATCH /versions/{id}` | update: `expectedUpdatedAt`; sharing ≠ `system` |
| `add_project_member` / `update_project_member_roles` | `POST /memberships` / `PATCH /memberships/{id}` | project memberships only; update: `expectedUpdatedAt` |
| `create_project` / `update_project` | `POST /projects` / `PATCH /projects/{id}` | update: `expectedUpdatedAt`; archive/delete not offered here |
| `set_notification_read` | `POST /notifications/{id}/read_ian` / `unread_ian` | own notifications, reversible |
| `openproject_api_write` | `POST` / `PATCH` (and `DELETE` when deletes are enabled) on any API v3 path | generic escape hatch; see policy below |

### Generic API v3 tools (`ENABLE_GENERIC_API_TOOLS`, default on)

- Paths are confined to `/api/v3`: 1–8 segments of `[A-Za-z0-9_.-]`, no `.`/`..`, no query string, fragment,
  host, scheme, backslash or percent-encoding (query parameters go in `query`). Unknown arguments are rejected.
- `openproject_api_get` issues `GET` only and is available to read-only tokens. `…/content` / `…/download`
  (binary) are refused. Responses over 200 000 chars are truncated with a note.
- `openproject_api_write` requires `openproject:write`. Mutations accept no query parameters except `notify`
  (so filter-driven bulk endpoints cannot be steered), bodies ≤ 256 KiB, work package `PATCH` must carry
  `lockVersion`.
- **Confirm phrase** `confirm = "<METHOD> /api/v3<path>"` (exact) is required for high-impact targets:
  creating/updating/archiving projects (`/projects`, `/projects/{id}`, also `workspaces`/`programs`/`portfolios`),
  `/memberships…`, bulk notification marking (`/notifications/read_ian`), admin paths, and every `DELETE`.
- `DELETE` only exists when `ENABLE_DESTRUCTIVE_TOOLS=true`, only on a single resource (last segment numeric),
  never on whole projects/users/groups, never on memberships (use `remove_project_member`).
- Admin collections (`users`, `groups`, `placeholder_users`, `backups`, `oauth_applications`,
  `oauth_client_credentials`) are refused unless `ENABLE_ADMIN_API_PATHS=true` (default **off**).
- Audited like every mutation: `target = {method, path}`, `fields` = body keys / `_links.*` names only.

### Irreversible (only with `ENABLE_DESTRUCTIVE_TOOLS=true`, default **off**)

`delete_work_package` (`lockVersion` re-checked), `delete_attachment`, `delete_time_entry`, `delete_version`,
`remove_project_member` (never your own, never global memberships). Each also needs an exact `confirm` phrase,
e.g. `"delete work package #123"`, and `expectedUpdatedAt` where the resource has no `lockVersion`.

### Mutation safety

- **Optimistic concurrency.** Work package changes send the caller's `lockVersion`; OpenProject's 409
  `UpdateConflict` becomes `Conflict: the resource was modified by someone else since you read it …` and nothing
  is overwritten. Resources without `lockVersion` (time entries, versions, memberships) are re-read and the
  change is refused unless `updatedAt` equals `expectedUpdatedAt` (best effort; a narrow race remains, as
  OpenProject offers no conditional request for them).
- **Validation before any upstream call:** positive integer ids, project identifiers `[A-Za-z0-9_-]`, calendar
  dates, start ≤ due, hours 0–24 per entry, text length limits (subject 255, description 64 KiB, comment 32 KiB),
  no control characters, enum relation types / version status / sharing, role lists 1–20.
- **Attachments / SSRF:** content is accepted only as inline base64 — the server never fetches a URL. File names
  without path separators/control chars, MIME type syntax checked, decoded size ≤ `MAX_ATTACHMENT_BYTES`
  (default 5 MiB, max 25 MiB). Upstream requests go only to `OPENPROJECT_API_BASE_URL` with paths assembled from
  validated parts; redirects are never followed (a 3xx is an error), so neither requests nor tokens can be
  steered elsewhere. Attachment download URLs (pre-signed with remote storage) are never returned.
- **Rate limit:** `WRITE_RATE_LIMIT_PER_MINUTE` mutations per user (default 60).
- **Audit log:** one JSON line per mutation, `msg: "audit"`, with `tool`, `user_id`, `client_id`, `target` ids,
  changed field **names**, `outcome` (`ok` / `conflict` / `rejected` / `error` / `auth_error` / `rate_limited`),
  upstream `status` and `error_id`, and duration. Never values, comments, descriptions, file content or tokens
  (asserted in tests).

## Endpoints

The production-safe defaults are `MCP_PATH=/custom-mcp` and
`AUTH_PATH=/custom-mcp-auth`; `/mcp` remains reserved for OpenProject's native MCP route:

| path | purpose |
| --- | --- |
| `POST /custom-mcp/` (and `/custom-mcp`) | MCP Streamable HTTP endpoint (stateless, JSON responses). 401 + `WWW-Authenticate: Bearer resource_metadata=…, scope="openproject:read openproject:write"` without a token |
| `/custom-mcp-auth/.well-known/oauth-protected-resource`, `/.well-known/oauth-protected-resource/custom-mcp` | RFC 9728 metadata |
| `/custom-mcp-auth/.well-known/oauth-authorization-server`, `/.well-known/oauth-authorization-server/custom-mcp-auth` | RFC 8414 metadata (issuer `…/custom-mcp-auth`) |
| `/custom-mcp-auth/register`, `/authorize`, `/authorize/decision`, `/callback`, `/token`, `/revoke` | OAuth AS |
| `/custom-mcp-auth/healthz`, `/healthz` | liveness |
| `/custom-mcp-auth/readyz`, `/readyz` (`?deep=1` also probes OpenProject) | readiness: DB + upstream OAuth client configured |

## Configuration

Environment only — see [`.env.example`](.env.example). Nothing (domain, prefixes, hosts, secrets) is hard-coded.
Secrets also accept `<NAME>_FILE`. Required: `PUBLIC_BASE_URL`, `OPENPROJECT_BASE_URL`, `TOKEN_ENCRYPTION_KEY`.
Without `OPENPROJECT_OAUTH_CLIENT_ID/SECRET` the service runs (health OK, readiness 503, `/authorize` answers
`temporarily_unavailable`).

Write-related settings: `ENABLE_WRITE_TOOLS` (default `true`), `ENABLE_DESTRUCTIVE_TOOLS` (default `false`),
`ENABLE_GENERIC_API_TOOLS` (default `true`), `ENABLE_ADMIN_API_PATHS` (default `false`),
`MAX_ATTACHMENT_BYTES` (default 5242880, ≤ 25 MiB; the MCP JSON body limit follows it), and
`WRITE_RATE_LIMIT_PER_MINUTE` (default 60).

### OpenProject OAuth application (admin, one-time)

*Administration → Authentication → OAuth applications → + Add*

- Name: `MCP` (any)
- Redirect URI: `<PUBLIC_BASE_URL><AUTH_PATH>/callback` (e.g. `https://openproject.example.com/custom-mcp-auth/callback`)
- Scopes: `api_v3` (sufficient for every read and write — no change needed when enabling write tools;
  `OPENPROJECT_OAUTH_SCOPE` must include `api_v3`, the service refuses to start otherwise)
- Confidential: **yes**; client credentials user: none (never configure one: this service must act only as users)

Put the resulting Client ID / Secret into the server `.env` and restart the container.

## Development

```sh
npm ci
npm test          # typecheck + end-to-end tests (OAuth, routing, read and write tools) against a mock OpenProject
npm run build && node dist/server.js
```

## Deployment

See [`deploy/futron/DEPLOY.md`](deploy/futron/DEPLOY.md).
