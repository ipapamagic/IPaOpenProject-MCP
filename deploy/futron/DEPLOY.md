# Futron deployment

## Topology (as found 2026-11-27)

```
Cloudflare Tunnel (openproject.<domain>) ─▶ Futron 127.0.0.1:8081
  └─ nginx stream mux (stream-conf.d/tzuchi-8081-mux.conf): plain HTTP ─▶ 127.0.0.1:18081
       └─ /etc/nginx/conf.d/openproject.conf  (server_name openproject.<domain>, listen 18081)
            ├─ include snippets/openproject-mcp.locations.conf   ◀── added by this deploy
            │     /ipabot-openproject-mcp, /ipabot-openproject-mcp/, /ipabot-openproject-mcp-auth, /ipabot-openproject-mcp-auth/, exact corresponding /.well-known paths ─▶ 127.0.0.1:18086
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
   redirect URI `https://openproject.<domain>/ipabot-openproject-mcp-auth/callback`, scope `api_v3`, confidential.
2. On Futron edit `/srv/openproject-mcp/.env`: set `OPENPROJECT_OAUTH_CLIENT_ID` and
   `OPENPROJECT_OAUTH_CLIENT_SECRET`.
3. `cd /srv/openproject-mcp && sudo docker compose --env-file release.env up -d --force-recreate`
4. `curl -s -H 'Host: openproject.<domain>' http://127.0.0.1:18081/ipabot-openproject-mcp-auth/readyz?deep=1` → `ready`.
5. Add `https://openproject.<domain>/ipabot-openproject-mcp/` as a remote MCP server in the client.

## Verify

```sh
H='Host: openproject.<domain>'; L=http://127.0.0.1:18081
curl -s -H "$H" $L/ipabot-openproject-mcp-auth/healthz
curl -s -H "$H" $L/ipabot-openproject-mcp-auth/readyz
curl -si -H "$H" -X POST -H 'content-type: application/json' -d '{}' $L/ipabot-openproject-mcp/ | grep -i www-authenticate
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
