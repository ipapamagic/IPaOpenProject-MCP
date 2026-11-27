import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import express, { type NextFunction, type Request, type Response } from "express";
import type { Config } from "./config.js";
import { mcpBodyLimitBytes, upstreamConfigured, urls } from "./config.js";
import { hashToken } from "./crypto.js";
import { now, Store } from "./db.js";
import type { Logger } from "./log.js";
import { authorizationServerMetadata, createOAuthRouter, normalizeResource, protectedResourceMetadata, READ_SCOPE, supportedScopes } from "./oauth.js";
import { OpenProjectClient } from "./openproject.js";
import { ConfirmTokenStore } from "./confirm.js";
import { buildMcpServer, SERVER_INFO } from "./tools.js";
import { WriteGuard } from "./write-tools.js";

export interface AppDeps {
  cfg: Config;
  store: Store;
  log: Logger;
  fetchImpl?: typeof fetch;
  /** Two-phase confirmation token store (tests inject one with a controllable clock). */
  confirmTokens?: ConfirmTokenStore;
}

function normHost(h: string | undefined): string {
  return (h ?? "").toLowerCase().replace(/:(80|443)$/, "");
}

export function createApp({ cfg, store, log, fetchImpl, confirmTokens }: AppDeps) {
  const app = express();
  const u = urls(cfg);
  const op = new OpenProjectClient(cfg, store, log, fetchImpl);
  const allowedHosts = new Set(cfg.allowedHosts.map(normHost));
  const writeGuard = new WriteGuard(cfg.writeRateLimitPerMinute);
  // One store per process, shared by every (stateless) MCP request so phase 2 can find phase 1's token.
  const confirms = confirmTokens ?? new ConfirmTokenStore(cfg.confirmTokenTtlSec * 1000);

  app.disable("x-powered-by");
  app.set("trust proxy", cfg.trustProxy);

  // ---- health (exempt from Host checks: used by Docker/nginx probes on loopback) ----
  const health = (_req: Request, res: Response) => {
    res.set("Cache-Control", "no-store").json({ status: "ok", service: SERVER_INFO.name, version: SERVER_INFO.version });
  };
  const ready = async (req: Request, res: Response) => {
    const checks: Record<string, boolean | string> = {};
    try {
      checks.database = store.ping();
    } catch {
      checks.database = false;
    }
    checks.upstream_oauth_client = upstreamConfigured(cfg) ? true : "missing OPENPROJECT_OAUTH_CLIENT_ID/SECRET";
    if (req.query.deep === "1") checks.openproject_reachable = await op.probe();
    const okAll = Object.values(checks).every((v) => v === true);
    res.set("Cache-Control", "no-store").status(okAll ? 200 : 503).json({ status: okAll ? "ready" : "not_ready", checks });
  };
  for (const p of ["/healthz", `${cfg.authPath}/healthz`]) app.get(p, health);
  for (const p of ["/readyz", `${cfg.authPath}/readyz`]) app.get(p, ready);

  // ---- Host header allowlist (DNS-rebinding protection) ----
  app.use((req, res, next) => {
    if (!allowedHosts.has(normHost(req.headers.host))) {
      log.warn("rejected host", { host: req.headers.host ?? null });
      return res.status(421).json({ error: "misdirected_request" });
    }
    next();
  });

  // ---- RFC 9728 / RFC 8414 discovery at the path-insertion locations ----
  const prmPaths = [`/.well-known/oauth-protected-resource${cfg.mcpPath}`, `/.well-known/oauth-protected-resource${cfg.mcpPath}/`];
  const asPaths = [`/.well-known/oauth-authorization-server${cfg.authPath}`, `/.well-known/openid-configuration${cfg.authPath}`];
  const discoveryCors = (res: Response) => res.set({ "Access-Control-Allow-Origin": "*", "Cache-Control": "public, max-age=300" });
  app.get(prmPaths, (_req, res) => {
    discoveryCors(res).json(protectedResourceMetadata(cfg));
  });
  app.get(asPaths, (_req, res) => {
    discoveryCors(res).json(authorizationServerMetadata(cfg));
  });

  // ---- OAuth authorization server ----
  app.use(cfg.authPath, createOAuthRouter({ cfg, store, op, log }));

  // ---- MCP endpoint (Streamable HTTP, stateless, Bearer-protected) ----
  const mcpPaths = [cfg.mcpPath, `${cfg.mcpPath}/`];
  const allowedOrigins = new Set(cfg.allowedOrigins);

  const mcpCors = (req: Request, res: Response, next: NextFunction) => {
    const origin = req.headers.origin;
    if (origin && allowedOrigins.size > 0 && !allowedOrigins.has(origin)) {
      return res.status(403).json({ error: "origin_not_allowed" });
    }
    res.set({
      "Access-Control-Allow-Origin": origin && allowedOrigins.size > 0 ? origin : "*",
      "Access-Control-Allow-Methods": "POST, GET, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID",
      "Access-Control-Expose-Headers": "WWW-Authenticate, Mcp-Session-Id, MCP-Protocol-Version",
      "Access-Control-Max-Age": "600",
      Vary: "Origin",
    });
    next();
  };

  const challenge = (res: Response, status: number, error?: string, desc?: string) => {
    const parts = [`Bearer resource_metadata="${u.protectedResourceMetadata}"`, `scope="${supportedScopes(cfg).join(" ")}"`];
    if (error) parts.push(`error="${error}"`);
    if (desc) parts.push(`error_description="${desc}"`);
    res.set({ "WWW-Authenticate": parts.join(", "), "Cache-Control": "no-store" });
    res.status(status).json({ error: error ?? "unauthorized", ...(desc ? { error_description: desc } : {}) });
  };

  const bearer = (req: Request, res: Response, next: NextFunction) => {
    const h = req.headers.authorization ?? "";
    const m = /^Bearer\s+([A-Za-z0-9\-._~+/]+=*)$/i.exec(h);
    if (!m) return challenge(res, 401);
    const row = store.getToken(hashToken(m[1]!));
    if (!row || row.kind !== "access" || row.revoked || row.expires_at < now()) {
      return challenge(res, 401, "invalid_token", "token is invalid or expired");
    }
    if (normalizeResource(row.resource) !== normalizeResource(u.resource)) {
      return challenge(res, 401, "invalid_token", "token audience mismatch");
    }
    if (!row.scope.split(" ").includes(READ_SCOPE)) return challenge(res, 403, "insufficient_scope");
    res.locals.userId = row.user_id;
    res.locals.clientId = row.client_id;
    res.locals.scope = row.scope;
    next();
  };

  app.options(mcpPaths, mcpCors, (_req, res) => {
    res.sendStatus(204);
  });
  // Body limit is sized for one base64 attachment (MAX_ATTACHMENT_BYTES) plus the JSON-RPC envelope;
  // it is only parsed after bearer authentication.
  app.post(mcpPaths, mcpCors, bearer, express.json({ limit: mcpBodyLimitBytes(cfg) }), async (req, res) => {
    const server = buildMcpServer(
      op,
      { userId: res.locals.userId as string, clientId: res.locals.clientId as string, scope: res.locals.scope as string },
      log,
      { cfg, writeGuard, confirms },
    );
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    res.on("close", () => {
      void transport.close();
      void server.close();
    });
    try {
      await server.connect(transport);
      await transport.handleRequest(req, res, req.body);
    } catch (e) {
      log.error("mcp request failed", { err: (e as Error).message });
      if (!res.headersSent) res.status(500).json({ jsonrpc: "2.0", error: { code: -32603, message: "Internal error" }, id: null });
    }
  });
  // Stateless server: no standalone SSE stream and no sessions to delete.
  app.all(mcpPaths, mcpCors, bearer, (_req, res) => {
    res.set("Allow", "POST, OPTIONS").status(405).json({ jsonrpc: "2.0", error: { code: -32000, message: "Method not allowed" }, id: null });
  });

  // ---- fallthrough ----
  app.use((_req, res) => {
    res.status(404).json({ error: "not_found" });
  });
  app.use((err: Error & { status?: number; type?: string }, _req: Request, res: Response, _next: NextFunction) => {
    const status = err.status && err.status >= 400 && err.status < 500 ? err.status : 500;
    if (status === 500) log.error("unhandled error", { err: err.message });
    if (!res.headersSent) res.status(status).json({ error: status === 500 ? "server_error" : "invalid_request" });
  });

  return { app, op };
}
