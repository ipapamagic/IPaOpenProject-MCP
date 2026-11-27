#!/usr/bin/env bash
# Local amd64 build -> docker save -> upload -> docker load -> compose up -> nginx include -> verify.
# Usage: deploy/futron/deploy.sh      (reads deploy/futron/deploy.env, see deploy.env.example)
# Optional env: IMAGE_TAG, WORK_DIR (local scratch for the image tar), ALLOW_DIRTY=1
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
[ -f "$HERE/deploy.env" ] || { echo "missing $HERE/deploy.env (copy deploy.env.example)"; exit 2; }
set -a; . "$HERE/deploy.env"; set +a
: "${SSH_HOST:?}" "${REMOTE_DIR:?}" "${NGINX_SITE:?}" "${NGINX_SNIPPET_DIR:?}" "${PUBLIC_BASE_URL:?}" "${MCP_PATH:?}" "${AUTH_PATH:?}" "${HOST_PORT:?}"
: "${WORK_DIR:?set WORK_DIR to a local scratch directory}"
PUBLIC_HOST="$(python3 -c 'import sys,urllib.parse;print(urllib.parse.urlsplit(sys.argv[1]).netloc)' "$PUBLIC_BASE_URL")"

cd "$ROOT"
if [ -n "$(git status --porcelain)" ] && [ "${ALLOW_DIRTY:-0}" != 1 ]; then echo "working tree not clean; commit first"; exit 2; fi
SHA="$(git rev-parse --short=12 HEAD)"
IMAGE_TAG="${IMAGE_TAG:-$(date +%Y%m%d%H%M%S)-${SHA}}"
OUT="$WORK_DIR/$IMAGE_TAG"
mkdir -p "$OUT"

echo "== build openproject-mcp:$IMAGE_TAG (linux/amd64)"
docker buildx build --platform linux/amd64 --build-arg GIT_SHA="$(git rev-parse HEAD)" -t "openproject-mcp:$IMAGE_TAG" --load .
docker save "openproject-mcp:$IMAGE_TAG" | gzip > "$OUT/openproject-mcp-$IMAGE_TAG.tar.gz"

echo "== render nginx snippet"
MCP_PATH="$MCP_PATH" AUTH_PATH="$AUTH_PATH" MCP_UPSTREAM="127.0.0.1:$HOST_PORT" python3 -c '
import os, sys
s = open(sys.argv[1]).read()
for k in ("MCP_PATH", "AUTH_PATH", "MCP_UPSTREAM"):
    s = s.replace("${" + k + "}", os.environ[k])
assert "${" not in s, "unrendered placeholder"
open(sys.argv[2], "w").write(s)
' "$HERE/nginx/openproject-mcp.locations.conf.template" "$OUT/openproject-mcp.locations.conf"
cp "$HERE/nginx/openproject-mcp.proxy-params.conf" "$HERE/compose.yml" "$HERE/patch_nginx_site.py" "$HERE/remote-apply.sh" "$OUT/"

REL="$REMOTE_DIR/releases/$IMAGE_TAG"
echo "== upload to $SSH_HOST:$REL"
ssh "$SSH_HOST" "sudo -n install -d -o \$(id -u) -g \$(id -g) -m 750 '$REMOTE_DIR' && install -d -m 750 '$REMOTE_DIR/releases' '$REL'"
scp -q "$OUT"/* "$SSH_HOST:$REL/"

echo "== apply"
ssh "$SSH_HOST" REMOTE_DIR="$REMOTE_DIR" IMAGE_TAG="$IMAGE_TAG" HOST_PORT="$HOST_PORT" NGINX_SITE="$NGINX_SITE" \
  NGINX_SNIPPET_DIR="$NGINX_SNIPPET_DIR" PUBLIC_BASE_URL="$PUBLIC_BASE_URL" MCP_PATH="$MCP_PATH" AUTH_PATH="$AUTH_PATH" \
  PUBLIC_HOST="$PUBLIC_HOST" bash "$REL/remote-apply.sh" "$REL"
echo "== done: $IMAGE_TAG"
echo "   image tar kept locally at $OUT (delete when no longer needed)"
