# Futron deployment

## Topology (as found 2026-11-27)

```
Cloudflare Tunnel (openproject.<domain>) ─▶ Futron 127.0.0.1:8081
  └─ nginx stream mux (stream-conf.d/tzuchi-8081-mux.conf): plain HTTP ─▶ 127.0.0.1:18081
       └─ /etc/nginx/conf.d/openproject.conf  (server_name openproject.<domain>, listen 18081)
            ├─ include snippets/openproject-mcp.locations.conf   ◀── added by this deploy
            │     /custom-mcp, /custom-mcp/, /custom-mcp-auth, /custom-mcp-auth/, exact corresponding /.well-known paths ─▶ 127.0.0.1:18086
            └─ location /  ─▶ 127.0.0.1:18084 (openproject-web-1, untouched)
```

Not touched: Cloudflare Tunnel, the 8081 stream mux, `/srv/openproject` (OpenProject containers/compose),
OpenProject's `location /` (so `/`, `/login`, `/oauth/*` keep reaching OpenProject).

## Server layout

```
/srv/openproject-mcp/
  compose.yml            # from deploy/futron/compose.yml
  .env                   # 600; runtime config + secrets (TOKEN_ENCRYPTION_KEY generated on host at first deploy)
  release.env            # IMAGE_TAG / HOST_PORT used for compose interpolation
  data/                  # SQLite (uid 1000), encrypted upstream refresh tokens
  releases/<tag>/        # uploaded image tar, rendered nginx snippets, scripts
  backups/               # previous release.env, nginx snippet copies, last-nginx-backup pointer
/etc/nginx/conf.d/openproject.conf.bak-openproject-mcp-<UTC>   # site backup per deploy
/etc/nginx/snippets/openproject-mcp.{locations,proxy-params}.conf
```

Container: `openproject-mcp`, `127.0.0.1:18086->8080`, read-only rootfs, `cap_drop: ALL`,
`no-new-privileges`, 256 MB memory limit.

## Deploy

```sh
cp deploy/futron/deploy.env.example deploy/futron/deploy.env   # set PUBLIC_BASE_URL etc. (not committed)
WORK_DIR=/path/to/scratch deploy/futron/deploy.sh
```

Steps: clean-tree check → `docker buildx --platform linux/amd64` → `docker save | gzip` → scp →
`docker load` → `.env` created only if missing → `docker compose up -d` → wait `/healthz` →
record baseline status of `/`, `/login`, `/oauth/authorize` → back up nginx site → install snippets →
patch site (adds the managed include; it never claims `/mcp`, which belongs to OpenProject) → `nginx -t` →
reload → verify (baseline unchanged, health 200, metadata 200, unauthenticated `POST /mcp/` = 401 with
`resource_metadata`) → **automatic nginx restore on any failure**.

## Enabling OAuth (needs an OpenProject admin)

1. OpenProject → Administration → Authentication → OAuth applications → New:
   redirect URI `https://openproject.<domain>/custom-mcp-auth/callback`, scope `api_v3`, confidential.
2. On Futron edit `/srv/openproject-mcp/.env`: set `OPENPROJECT_OAUTH_CLIENT_ID` and
   `OPENPROJECT_OAUTH_CLIENT_SECRET`.
3. `cd /srv/openproject-mcp && sudo docker compose --env-file release.env up -d --force-recreate`
4. `curl -s -H 'Host: openproject.<domain>' http://127.0.0.1:18081/custom-mcp-auth/readyz?deep=1` → `ready`.
5. Add `https://openproject.<domain>/custom-mcp/` as a remote MCP server in the client.

## Write tools (v0.2.0)

- No OpenProject-side change: the existing OAuth application with scope `api_v3` already acts with the
  user's own permissions. Do **not** add a "client credentials user" to it.
- New optional `.env` keys (defaults shown): `ENABLE_WRITE_TOOLS=true`, `ENABLE_DESTRUCTIVE_TOOLS=false`,
  `MAX_ATTACHMENT_BYTES=5242880`, `WRITE_RATE_LIMIT_PER_MINUTE=60`. Leaving them unset is the intended
  production setting. To ship v0.2.0 read-only, set `ENABLE_WRITE_TOOLS=false` before recreating.
- nginx: the MCP locations now set `client_max_body_size 8m` (base64 attachments); auth/discovery locations
  keep `1m`. The directive moved from the shared proxy-params snippet into each location, so redeploy both
  snippets together (deploy.sh does). If `MAX_ATTACHMENT_BYTES` is raised, raise the MCP limit to at least
  `ceil(MAX_ATTACHMENT_BYTES/3)*4 + 256k`.
- Existing MCP connections stay read-only; users reconnect and tick "也允許寫入" on the consent page.
- Audit: `docker logs openproject-mcp | grep '"msg":"audit"'` (ids, field names and outcome only).

## Full operations (v0.3.0)

Deployment requirements for the later deploy stage (nothing here was applied to Futron by this change):

- **OpenProject OAuth application: no change.** Keep scope `api_v3`, confidential, no client-credentials
  user. `api_v3` is OpenProject's only API scope and already carries exactly the user's own permissions.
- **`.env`: no change required.** New optional keys (defaults are the intended production setting):
  `ENABLE_GENERIC_API_TOOLS=true` (generic `openproject_api_get` / `openproject_api_write`),
  `ENABLE_ADMIN_API_PATHS=false` (keep off: no user/group administration through MCP).
  `ENABLE_DESTRUCTIVE_TOOLS` stays `false` unless IPa explicitly wants deletes.
  `OPENPROJECT_OAUTH_SCOPE`, if set, must include `api_v3` (startup fails otherwise).
- **nginx: no change** (generic bodies are capped at 256 KiB, below the existing 8m MCP limit). OpenProject's
  native `/mcp` stays untouched; only `/custom-mcp*` routes go to this service.
- Existing write-scoped connections pick up the new tools on the next `tools/list`; read-only connections
  get `list_notifications` and `openproject_api_get`.
- Post-deploy check: `tools/list` with a write token includes `openproject_api_write`; an unauthenticated
  `POST /mcp/` still reaches OpenProject (not this service).
- Superseded by v0.4.0 below: the generic tools are now **off by default** and `ENABLE_ADMIN_API_PATHS` is gone.

## Safety hardening (v0.4.0)

Deployment requirements (nothing here was applied to Futron by this change):

- **OpenProject OAuth application: no change. nginx: no change.** `/mcp` stays OpenProject's native route.
- **`.env` — check before recreating:**
  - Remove `ENABLE_ADMIN_API_PATHS` if present (`true` now **fails startup**; `false` is tolerated).
  - `ENABLE_GENERIC_API_TOOLS` now defaults to **`false`**. For the full operation set IPa asked for
    (allowlisted generic project/work-package writes incl. project copy/archive), set
    `ENABLE_GENERIC_API_TOOLS=true`. Leaving it unset keeps only the dedicated tools.
  - Full-write configuration: `ENABLE_WRITE_TOOLS=true` (default), `ENABLE_GENERIC_API_TOOLS=true`,
    optional `ENABLE_DESTRUCTIVE_TOOLS=true` only if IPa explicitly wants deletes,
    optional `CONFIRM_TOKEN_TTL_SECONDS` (default 300).
- **Behaviour change for clients:** `create_project`, `update_project`, `add_project_member`,
  `update_project_member_roles`, all deletes and the generic high-impact targets now answer the first call
  with a preview + `confirm_token`; the client repeats the identical call with the token. The old `confirm`
  argument no longer exists (strict schemas reject it).
- Tokens live in process memory: run a **single replica** (as today); a container restart invalidates
  outstanding previews (fail closed).
- Post-deploy check: `create_project` without `confirm_token` returns `status: "confirmation_required"` and
  creates nothing; `openproject_api_write` `POST /api/v3/storages` is refused with "not on this MCP server's
  write allowlist".

## Verify

```sh
H='Host: openproject.<domain>'; L=http://127.0.0.1:18081
curl -s -H "$H" $L/custom-mcp-auth/healthz
curl -s -H "$H" $L/custom-mcp-auth/readyz
curl -si -H "$H" -X POST -H 'content-type: application/json' -d '{}' $L/custom-mcp/ | grep -i www-authenticate   # scope="openproject:read openproject:write"
curl -s -H "$H" $L/.well-known/oauth-protected-resource/custom-mcp      # scopes_supported
curl -s -o /dev/null -w '%{http_code}\n' -H "$H" $L/login
```

## Rollback

```sh
deploy/futron/rollback.sh nginx    # restore nginx site from last backup, drop snippets (MCP paths → previous 503)
deploy/futron/rollback.sh image    # previous IMAGE_TAG
deploy/futron/rollback.sh remove   # nginx rollback + compose down (data/.env kept)
```

Manual equivalent: `sudo cp -p $(cat /srv/openproject-mcp/backups/last-nginx-backup) /etc/nginx/conf.d/openproject.conf`,
remove `/etc/nginx/snippets/openproject-mcp.*.conf`, `sudo nginx -t && sudo systemctl reload nginx`.
