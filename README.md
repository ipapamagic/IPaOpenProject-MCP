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
- **Project / work package operations** come from dedicated tools for the common workflows plus, when
  `ENABLE_GENERIC_API_TOOLS=true` (default **off**), two generic tools: `openproject_api_get` (any API v3 GET)
  and `openproject_api_write` (an **explicit allowlist** of project/work-package endpoints; everything else is
  refused) — still with the user's own token.
- **Two-phase confirmation for high-impact writes** (server-issued `confirm_token`, see below). There is no
  fixed or derivable confirm phrase any more.
- **Never offered:** deleting whole projects, users or groups; any administration or global resource (users,
  groups, placeholder users, roles, custom fields, storages, project storages, working/non-working days,
  backups, OAuth apps, configuration, statuses/types/priorities); binary file downloads; multipart uploads
  other than `upload_work_package_attachment`. `ENABLE_ADMIN_API_PATHS` was removed (setting it to `true` now
  fails startup).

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
| `add_work_package_watcher` / `remove_work_package_watcher` | `POST /work_packages/{id}/watchers` / `DELETE …/watchers/{user}` | remove: **two-phase** |
| `create_work_package_relation` / `delete_work_package_relation` | `POST /work_packages/{id}/relations` / `DELETE /relations/{id}` | no self-relations; delete: **two-phase** |
| `upload_work_package_attachment` | `POST /work_packages/{id}/attachments` (multipart) | inline base64 only, `MAX_ATTACHMENT_BYTES` |
| `list_time_entry_activities` | `POST /time_entries/form` (validation only) | |
| `create_time_entry` / `update_time_entry` | `POST /time_entries` / `PATCH /time_entries/{id}` | update: **`expectedUpdatedAt` precondition** |
| `create_version` / `update_version` | `POST /versions` / `PATCH /versions/{id}` | update: `expectedUpdatedAt`; sharing ≠ `system`; create with sharing ≠ `none` or any sharing change: **two-phase** |
| `add_project_member` / `update_project_member_roles` | `POST /memberships` / `PATCH /memberships/{id}` | **two-phase**; project memberships only; update: `expectedUpdatedAt` |
| `create_project` / `update_project` | `POST /projects` / `PATCH /projects/{id}` | **two-phase**; update: `expectedUpdatedAt`; archive/delete not offered here |
| `set_notification_read` | `POST /notifications/{id}/read_ian` / `unread_ian` | own notifications, reversible |
| `openproject_api_write` | allowlisted `POST` / `PATCH` (and `DELETE` when deletes are enabled) | only with `ENABLE_GENERIC_API_TOOLS=true`; see policy below |

### Two-phase confirmation (`confirm_token`)

High-impact changes never execute on the first call:

1. **Phase 1** — call the tool **without** `confirm_token`. The server validates the request, runs the same
   read-only precondition checks as execution (e.g. `expectedUpdatedAt`, `lockVersion`, "project membership,
   not global", "not your own membership"), performs **no** upstream mutation, and returns
   `status: "confirmation_required"`, the exact upstream `request` (method, path, body), a human `summary`,
   and a server-issued `confirm_token` (`opmcp_ct_…`, 256-bit random).
2. **Phase 2** — repeat the call with **identical** arguments plus that `confirm_token`. The server re-runs the
   checks, then executes only if the token was issued to the **same authenticated OpenProject user**, for the
   **same tool, HTTP method, normalized API path and canonical body hash** (tool arguments + upstream body +
   `notify`), is not expired (`CONFIRM_TOKEN_TTL_SECONDS`, default 300, 30–1800) and has **not been used**.

Tokens are single use: a presented token is spent on every attempt, matching or not. Refusals are generic
("invalid, expired, already used, or issued for a different request") and never reveal the expected binding or
a substitute value. Only a SHA-256 of each token is held, in process memory (a restart invalidates outstanding
tokens); tokens are never logged. Audit lines record phase 1 as `outcome: "preview"`.

Two-phase tools: `create_project`, `update_project`, `add_project_member`, `update_project_member_roles`,
`remove_work_package_watcher`, `delete_work_package_relation`, `create_version`/`update_version` when they set or
change version sharing, every destructive tool, and the generic tool's high-impact targets (project
create/update/archive/visibility, **project copy**, memberships, bulk notification marking, version `sharing`,
query `public`, every `DELETE`). Other low-impact project/work-package changes (work packages, comments, adding
watchers/relations, attachments, time entries, versions, news, queries, own single notifications) execute
directly; the MCP client's own tool-approval UI is their only confirmation. Passing a `confirm_token` to a
low-impact call is refused rather than ignored.

**What this does and does not guarantee.** The token proves that a preview of *exactly this* request was
produced by the server shortly before, for this user, and it makes invented, guessed, replayed or
"retargeted" confirmations useless (a prompt-injected instruction cannot carry a valid token for a different
request). It is **not** proof that a human approved: an MCP client that auto-approves tool calls can still run
both phases. Keep the client's per-call approval on for this server's write tools and read the phase-1 summary
before approving phase 2.

### Generic API v3 tools (`ENABLE_GENERIC_API_TOOLS`, default **off**)

- Paths are confined to `/api/v3`: 1–8 segments of `[A-Za-z0-9_.-]`, no `.`/`..`, no query string, fragment,
  host, scheme, backslash or percent-encoding (query parameters go in `query`). Unknown arguments are rejected.
- `openproject_api_get` issues `GET` only and is available to read-only tokens. `…/content` / `…/download`
  (binary) are refused. Responses over 200 000 chars are truncated with a note.
- `openproject_api_write` requires `openproject:write`. Mutations accept no query parameters except `notify`
  (so filter-driven bulk endpoints cannot be steered), bodies ≤ 256 KiB, work package `PATCH` must carry
  `lockVersion`.
- **Default deny.** Only these (method, path shape) pairs are executed (`GENERIC_WRITE_ALLOWLIST` in
  `src/api-tools.ts`; `{id}` numeric, `{ref}` project id/identifier); anything else is refused before any
  upstream call. Any dotted segment / format suffix (`users.json`, `work_packages/7.json`, …) is refused
  outright:

  | impact | allowed |
  | --- | --- |
  | low (direct) | `POST work_packages[/form]`, `POST projects/{ref}/work_packages[/form]`, `PATCH work_packages/{id}` (lockVersion), `POST work_packages/{id}/form\|activities\|watchers\|relations\|file_links`, `PATCH activities/{id}`, `PATCH relations/{id}`, `POST time_entries[/form]`, `PATCH time_entries/{id}`, `POST time_entries/{id}/form`, `POST versions[/form]`, `PATCH versions/{id}`, `POST versions/{id}/form` (never `sharing: system`; a body setting `sharing` ≠ `none` on create, or any `sharing` on PATCH, is high), `POST news`, `PATCH news/{id}`, `POST queries[/form]`, `PATCH queries/{id}[/star\|/unstar]` (a body with `public` is high), `POST notifications/{id}/read_ian\|unread_ian`, `POST projects/form`, `POST projects/{ref}/form`, `POST projects/{ref}/copy/form` |
  | high (two-phase) | `POST projects`, `PATCH projects/{ref}` (incl. archive), `POST projects/{ref}/copy`, `POST memberships` (body must link a project), `PATCH memberships/{id}` (re-read: project memberships only), `POST notifications/read_ian\|unread_ian` (bulk) |
  | high, only with `ENABLE_DESTRUCTIVE_TOOLS=true` | `DELETE work_packages/{id}`, `relations/{id}`, `time_entries/{id}`, `versions/{id}`, `attachments/{id}`, `news/{id}`, `queries/{id}`, `work_packages/{id}/watchers/{id}`, `file_links/{id}` |

- Never writable through MCP: `users`, `groups`, `placeholder_users`, `roles`, `custom_fields`,
  `custom_options`, `storages` (incl. OAuth credentials), `project_storages`, `days` / `working_days`,
  `backups`, `oauth_*`, `configuration`, `statuses` / `types` / `priorities` / `principals`,
  `workspaces` / `programs` / `portfolios`, and `DELETE` of projects or memberships. Adding any of these
  would need a separate, explicitly designed admin feature.
- Audited like every mutation: `target = {method, path}`, `fields` = body keys / `_links.*` names only.

### Irreversible (only with `ENABLE_DESTRUCTIVE_TOOLS=true`, default **off**)

`delete_work_package` (`lockVersion` re-checked), `delete_attachment`, `delete_time_entry`, `delete_version`,
`remove_project_member` (never your own, never global memberships). Each is **two-phase** (`confirm_token`)
and needs `expectedUpdatedAt` where the resource has no `lockVersion`.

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
  changed field **names**, `outcome` (`ok` / `preview` / `conflict` / `rejected` / `error` / `auth_error` / `rate_limited`),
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
`ENABLE_GENERIC_API_TOOLS` (default `false`), `CONFIRM_TOKEN_TTL_SECONDS` (default 300, 30–1800),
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
