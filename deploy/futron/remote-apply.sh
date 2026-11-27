#!/usr/bin/env bash
# Runs ON Futron (invoked by deploy.sh). Requires passwordless sudo.
# Arg: <release-dir>; config via env: REMOTE_DIR IMAGE_TAG HOST_PORT NGINX_SITE NGINX_SNIPPET_DIR
#      PUBLIC_BASE_URL MCP_PATH AUTH_PATH PUBLIC_HOST [NGINX_LISTEN]
set -euo pipefail
REL="${1:?release dir}"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
: "${REMOTE_DIR:?}" "${IMAGE_TAG:?}" "${HOST_PORT:?}" "${NGINX_SITE:?}" "${NGINX_SNIPPET_DIR:?}"
: "${PUBLIC_BASE_URL:?}" "${MCP_PATH:?}" "${AUTH_PATH:?}" "${PUBLIC_HOST:?}"
# Plain-HTTP nginx listener of the OpenProject vhost (behind the 8081 stream mux / Cloudflare Tunnel).
LISTEN="${NGINX_LISTEN:-http://127.0.0.1:18081}"
SNIPPETS=(openproject-mcp.locations.conf openproject-mcp.proxy-params.conf)
log() { printf '[remote %s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
code() { curl -s -o /dev/null -w '%{http_code}' -H "Host: ${PUBLIC_HOST}" "$@"; }

log "loading image"
gunzip -c "$REL/openproject-mcp-${IMAGE_TAG}.tar.gz" | sudo -n docker load

# ---- service files ----
install -d -m 750 "$REMOTE_DIR/backups"
sudo -n install -d -o 1000 -g 1000 -m 700 "$REMOTE_DIR/data"   # container user is node (uid 1000)
install -m 640 "$REL/compose.yml" "$REMOTE_DIR/compose.yml"

if [ ! -f "$REMOTE_DIR/.env" ]; then
  log "creating .env (TOKEN_ENCRYPTION_KEY generated on host; upstream OAuth client left empty)"
  ( umask 077
    cat > "$REMOTE_DIR/.env" <<ENV
PUBLIC_BASE_URL=${PUBLIC_BASE_URL}
MCP_PATH=${MCP_PATH}
AUTH_PATH=${AUTH_PATH}
ALLOWED_HOSTS=${PUBLIC_HOST}
ALLOWED_ORIGINS=
TRUST_PROXY=loopback, uniquelocal
OPENPROJECT_BASE_URL=${PUBLIC_BASE_URL}
OPENPROJECT_OAUTH_CLIENT_ID=
OPENPROJECT_OAUTH_CLIENT_SECRET=
OPENPROJECT_OAUTH_SCOPE=api_v3
TOKEN_ENCRYPTION_KEY=$(openssl rand -base64 32)
ALLOW_DYNAMIC_CLIENT_REGISTRATION=true
REDIRECT_URI_ALLOWLIST=
LOG_LEVEL=info
ENV
  )
fi
# Keep public route configuration in sync while preserving the host-managed
# encryption key and OAuth credentials. This intentionally releases /mcp back
# to OpenProject when the configured independent prefix changes.
set_route_env() {
  local key="$1" value="$2" file="$REMOTE_DIR/.env" tmp
  tmp="$(mktemp "$REMOTE_DIR/.env.route.XXXXXX")"
  awk -v key="$key" -v value="$value" '
    index($0, key "=") == 1 { print key "=" value; seen=1; next }
    { print }
    END { if (!seen) print key "=" value }
  ' "$file" > "$tmp"
  chmod 600 "$tmp"
  mv "$tmp" "$file"
}
set_route_env MCP_PATH "$MCP_PATH"
set_route_env AUTH_PATH "$AUTH_PATH"
chmod 600 "$REMOTE_DIR/.env"

# ---- release pointer (previous kept for rollback) ----
if [ -f "$REMOTE_DIR/release.env" ]; then cp -p "$REMOTE_DIR/release.env" "$REMOTE_DIR/backups/release.env.$TS"; fi
printf 'IMAGE_TAG=%s\nHOST_PORT=%s\n' "$IMAGE_TAG" "$HOST_PORT" > "$REMOTE_DIR/release.env.new"
mv "$REMOTE_DIR/release.env.new" "$REMOTE_DIR/release.env"

log "starting container"
cd "$REMOTE_DIR"
sudo -n docker compose --env-file release.env up -d --remove-orphans
for i in $(seq 1 30); do
  [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${HOST_PORT}/healthz")" = "200" ] && break
  if [ "$i" = 30 ]; then log "container did not become healthy"; sudo -n docker logs --tail 50 openproject-mcp; exit 1; fi
  sleep 1
done
log "container healthy: $(curl -s "http://127.0.0.1:${HOST_PORT}/healthz")"

# ---- nginx ----
BEFORE_ROOT=$(code "$LISTEN/"); BEFORE_LOGIN=$(code "$LISTEN/login")
BEFORE_OAUTH=$(code "$LISTEN/oauth/authorize?client_id=probe&response_type=code")
log "baseline: / $BEFORE_ROOT, /login $BEFORE_LOGIN, /oauth/authorize $BEFORE_OAUTH"

# Backup name deliberately does not end in .conf so conf.d/*.conf never loads it.
BK="${NGINX_SITE}.bak-openproject-mcp-${TS}"
sudo -n cp -p "$NGINX_SITE" "$BK"
echo "$BK" > "$REMOTE_DIR/backups/last-nginx-backup"
for f in "${SNIPPETS[@]}"; do
  if [ -f "${NGINX_SNIPPET_DIR:?}/${f:?}" ]; then cp -p "${NGINX_SNIPPET_DIR:?}/${f:?}" "$REMOTE_DIR/backups/$f.$TS"; fi
done
log "nginx site backed up to $BK"

restore_nginx() {
  log "restoring nginx from $BK"
  sudo -n cp -p "$BK" "$NGINX_SITE"
  for f in "${SNIPPETS[@]}"; do
    if [ -f "$REMOTE_DIR/backups/$f.$TS" ]; then
      sudo -n cp -p "$REMOTE_DIR/backups/$f.$TS" "${NGINX_SNIPPET_DIR:?}/${f:?}"
    else
      sudo -n rm -f -- "${NGINX_SNIPPET_DIR:?}/${f:?}"
    fi
  done
  sudo -n nginx -t && sudo -n systemctl reload nginx
}

for f in "${SNIPPETS[@]}"; do sudo -n install -m 644 "$REL/$f" "${NGINX_SNIPPET_DIR:?}/${f:?}"; done
TMP_SITE="$(mktemp "$REL/site.XXXXXX")"
sudo -n cat "$NGINX_SITE" > "$TMP_SITE"
python3 "$REL/patch_nginx_site.py" "$TMP_SITE" "${NGINX_SNIPPET_DIR}/openproject-mcp.locations.conf" "$AUTH_PATH"
sudo -n tee "$NGINX_SITE" < "$TMP_SITE" > /dev/null
if ! sudo -n nginx -t; then log "nginx -t failed"; restore_nginx; exit 1; fi
sudo -n systemctl reload nginx
sleep 1

# ---- verification (auto-rollback of nginx on any failure) ----
fail=0
check() { if [ "$2" = "$1" ]; then log "OK   $3 -> $2"; else log "FAIL $3 -> $2 (want $1)"; fail=1; fi; }
check "$BEFORE_ROOT"  "$(code "$LISTEN/")" "/"
check "$BEFORE_LOGIN" "$(code "$LISTEN/login")" "/login"
check "$BEFORE_OAUTH" "$(code "$LISTEN/oauth/authorize?client_id=probe&response_type=code")" "/oauth/authorize"
check 200 "$(code "$LISTEN${AUTH_PATH}/healthz")" "${AUTH_PATH}/healthz"
check 200 "$(code "$LISTEN${AUTH_PATH}/.well-known/oauth-authorization-server")" "AS metadata"
check 200 "$(code "$LISTEN/.well-known/oauth-protected-resource${MCP_PATH}")" "PRM (path insertion)"
check 200 "$(code "$LISTEN/.well-known/oauth-authorization-server${AUTH_PATH}")" "AS metadata (path insertion)"
check 401 "$(code -X POST -H 'content-type: application/json' -d '{}' "$LISTEN${MCP_PATH}/")" "POST ${MCP_PATH}/ unauthenticated"
WWW=$(curl -s -D - -o /dev/null -X POST -H "Host: ${PUBLIC_HOST}" -H 'content-type: application/json' -d '{}' "$LISTEN${MCP_PATH}/" | tr -d '\r' | grep -i '^www-authenticate:' || true)
log "WWW-Authenticate: ${WWW#*: }"
case "$WWW" in *resource_metadata=*) ;; *) log "FAIL missing resource_metadata"; fail=1 ;; esac
if [ "$fail" != 0 ]; then log "verification failed -> rolling back nginx"; restore_nginx; exit 1; fi
log "readiness: $(curl -s -H "Host: ${PUBLIC_HOST}" "$LISTEN${AUTH_PATH}/readyz")"
log "deploy complete: ${IMAGE_TAG}"
