#!/usr/bin/env bash
# Rollback helper, run locally:  deploy/futron/rollback.sh [nginx|image|remove]
#   nginx  : restore the nginx site file saved by the last deploy and drop the MCP snippets
#            (OpenProject untouched; MCP paths return to the previous 503 placeholder)
#   image  : switch the container back to the previous IMAGE_TAG
#   remove : nginx rollback + stop the MCP container (data/ and .env are kept)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
if [ -f "$HERE/deploy.env" ]; then set -a; . "$HERE/deploy.env"; set +a; fi
: "${SSH_HOST:=Futron}" "${REMOTE_DIR:=/srv/openproject-mcp}" "${NGINX_SITE:=/etc/nginx/conf.d/openproject.conf}" "${NGINX_SNIPPET_DIR:=/etc/nginx/snippets}"
MODE="${1:-nginx}"
ssh "$SSH_HOST" REMOTE_DIR="$REMOTE_DIR" NGINX_SITE="$NGINX_SITE" NGINX_SNIPPET_DIR="$NGINX_SNIPPET_DIR" MODE="$MODE" bash -s <<'REMOTE'
set -euo pipefail
nginx_back() {
  BK="$(cat "$REMOTE_DIR/backups/last-nginx-backup")"
  echo "restoring $BK -> $NGINX_SITE"
  sudo -n cp -p "$BK" "$NGINX_SITE"
  sudo -n rm -f -- "${NGINX_SNIPPET_DIR:?}/openproject-mcp.locations.conf" "${NGINX_SNIPPET_DIR:?}/openproject-mcp.proxy-params.conf"
  sudo -n nginx -t && sudo -n systemctl reload nginx
}
case "$MODE" in
  nginx) nginx_back ;;
  image)
    PREV="$(ls -1t "$REMOTE_DIR"/backups/release.env.* 2>/dev/null | head -1 || true)"
    [ -n "$PREV" ] || { echo "no previous release recorded"; exit 1; }
    cp -p "$PREV" "$REMOTE_DIR/release.env"; cat "$REMOTE_DIR/release.env"
    cd "$REMOTE_DIR" && sudo -n docker compose --env-file release.env up -d ;;
  remove)
    nginx_back
    cd "$REMOTE_DIR" && sudo -n docker compose --env-file release.env down ;;
  *) echo "unknown mode: $MODE"; exit 2 ;;
esac
REMOTE
