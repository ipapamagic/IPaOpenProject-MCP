# syntax=docker/dockerfile:1.7
# Build stage runs on the build host's native platform (pure JS, no native addons),
# runtime stage targets the deploy platform (e.g. linux/amd64).
ARG NODE_IMAGE=node:24-alpine

FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY tsconfig.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev

FROM ${NODE_IMAGE}
ARG GIT_SHA=unknown
LABEL org.opencontainers.image.title="openproject-mcp" \
      org.opencontainers.image.description="Read-only MCP server for OpenProject Community with OAuth 2.1" \
      org.opencontainers.image.revision="${GIT_SHA}"
ENV NODE_ENV=production \
    NODE_OPTIONS="--disable-warning=ExperimentalWarning" \
    PORT=8080 \
    DATABASE_PATH=/data/mcp.sqlite
WORKDIR /app
COPY --from=build --chown=root:root /app/node_modules ./node_modules
COPY --from=build --chown=root:root /app/dist ./dist
COPY --chown=root:root package.json ./
RUN mkdir -p /data && chown node:node /data
USER node
EXPOSE 8080
VOLUME ["/data"]
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||8080)+'/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "dist/server.js"]
