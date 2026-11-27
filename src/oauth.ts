import express, { type Request, type Response, type Router } from "express";
import { rateLimit } from "express-rate-limit";
import type { Config } from "./config.js";
import { upstreamConfigured, urls } from "./config.js";
import { hashToken, randomToken, safeEqual, Sealer, sha256b64url, verifyPkceS256 } from "./crypto.js";
import { now, Store, type ClientRow, type PendingAuthRow } from "./db.js";
import type { Logger } from "./log.js";
import { OpenProjectClient, UpstreamApiError, UpstreamAuthError } from "./openproject.js";

/** Read access (GET only). Every MCP token carries it. */
export const READ_SCOPE = "openproject:read";
/** Create/modify data as the user. Implies read. Offered only when ENABLE_WRITE_TOOLS is on. */
export const WRITE_SCOPE = "openproject:write";

export function supportedScopes(cfg: Config): string[] {
  return cfg.enableWriteTools ? [READ_SCOPE, WRITE_SCOPE] : [READ_SCOPE];
}

/** Canonical scope string: read is always present, write implies read, stable order. */
export function canonicalScope(parts: Iterable<string>): string {
  const set = new Set(parts);
  return set.has(WRITE_SCOPE) ? `${READ_SCOPE} ${WRITE_SCOPE}` : READ_SCOPE;
}

export function hasScope(scope: string, wanted: string): boolean {
  return scope.split(" ").includes(wanted);
}

const CSRF_COOKIE = "opmcp_csrf";

export function normalizeResource(r: string): string {
  return r.replace(/\/+$/, "");
}

export function protectedResourceMetadata(cfg: Config) {
  const u = urls(cfg);
  return {
    resource: u.resource,
    authorization_servers: [u.issuer],
    scopes_supported: supportedScopes(cfg),
    bearer_methods_supported: ["header"],
    resource_name: cfg.enableWriteTools ? "OpenProject MCP" : "OpenProject MCP (read-only)",
  };
}

export function authorizationServerMetadata(cfg: Config) {
  const u = urls(cfg);
  return {
    issuer: u.issuer,
    authorization_endpoint: u.authorize,
    token_endpoint: u.token,
    revocation_endpoint: u.revoke,
    ...(cfg.allowDynamicClientRegistration ? { registration_endpoint: u.register } : {}),
    scopes_supported: supportedScopes(cfg),
    response_types_supported: ["code"],
    response_modes_supported: ["query"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    token_endpoint_auth_methods_supported: ["none", "client_secret_basic", "client_secret_post"],
    revocation_endpoint_auth_methods_supported: ["none", "client_secret_basic", "client_secret_post"],
    code_challenge_methods_supported: ["S256"],
    authorization_response_iss_parameter_supported: true,
  };
}

// ---------- helpers ----------

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);
const FORBIDDEN_SCHEMES = new Set(["javascript:", "data:", "file:", "vbscript:", "blob:", "about:"]);

/** Validates a redirect URI at registration time. Returns an error string or null. */
export function checkRedirectUri(raw: unknown, cfg: Config): string | null {
  if (typeof raw !== "string" || raw.length > 2000) return "redirect_uri must be a string";
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return "redirect_uri must be an absolute URI";
  }
  if (u.hash) return "redirect_uri must not contain a fragment";
  if (cfg.redirectUriAllowlist.length > 0) {
    return cfg.redirectUriAllowlist.some((p) => raw.startsWith(p)) ? null : "redirect_uri not in allowlist";
  }
  if (FORBIDDEN_SCHEMES.has(u.protocol)) return "redirect_uri scheme not allowed";
  if (u.protocol === "http:" && !LOOPBACK_HOSTS.has(u.hostname)) return "http redirect_uri allowed only for loopback";
  if (u.username || u.password) return "redirect_uri must not contain credentials";
  return null;
}

/** Exact match, except loopback URIs where the port may vary (RFC 8252 §7.3). */
export function redirectMatches(registered: string[], candidate: string): boolean {
  if (registered.includes(candidate)) return true;
  let c: URL;
  try {
    c = new URL(candidate);
  } catch {
    return false;
  }
  if (c.protocol !== "http:" || !LOOPBACK_HOSTS.has(c.hostname)) return false;
  return registered.some((r) => {
    try {
      const u = new URL(r);
      return (
        u.protocol === "http:" &&
        u.hostname === c.hostname &&
        u.pathname === c.pathname &&
        u.search === c.search
      );
    } catch {
      return false;
    }
  });
}

function esc(s: string): string {
  return s.replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[ch]!);
}

function parseCookies(req: Request): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of (req.headers.cookie ?? "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

function htmlHeaders(res: Response) {
  res.set({
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
    Pragma: "no-cache",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
  });
}

/**
 * Consent/error page palette. Every foreground/background pair is set explicitly so browser
 * defaults (dark-mode `ButtonText`, in-app webview themes, iOS button styling) can never leave
 * button text unreadable. Pairs are checked for WCAG contrast in tests.
 */
export const PAGE_COLORS = {
  pageBg: "#ffffff",
  text: "#1f2937",
  muted: "#4b5563",
  border: "#d1d5db",
  codeBg: "#f3f4f6",
  focusRing: "#1e3a8a",
  secondary: { fg: "#1f2937", bg: "#ffffff", border: "#6b7280" },
  secondaryHover: { fg: "#111827", bg: "#e5e7eb", border: "#4b5563" },
  primary: { fg: "#ffffff", bg: "#1d4ed8", border: "#1d4ed8" },
  primaryHover: { fg: "#ffffff", bg: "#1e40af", border: "#1e40af" },
  primaryActive: { fg: "#ffffff", bg: "#1e3a8a", border: "#1e3a8a" },
  disabled: { fg: "#374151", bg: "#e5e7eb", border: "#9ca3af" },
} as const;

const C = PAGE_COLORS;
export const PAGE_CSS = `:root{color-scheme:light}
html,body{background:${C.pageBg};color:${C.text}}
body{font-family:system-ui,-apple-system,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem}
.card{border:1px solid ${C.border};border-radius:12px;padding:1.5rem;background:${C.pageBg}}h1{font-size:1.25rem}
code{background:${C.codeBg};color:${C.text};padding:.1rem .3rem;border-radius:4px;word-break:break-all}
ul{padding-left:1.2rem}label.check{display:flex;gap:.5rem;align-items:flex-start;font-weight:600}label.check input{width:1.1rem;height:1.1rem;margin-top:.15rem;accent-color:${C.primary.bg}}.row{display:flex;flex-wrap:wrap;gap:.75rem;margin-top:1.5rem}
button{flex:1 1 10rem;min-height:2.75rem;padding:.7rem;border-radius:8px;font:inherit;font-size:1rem;font-weight:600;line-height:1.3;cursor:pointer;
-webkit-appearance:none;appearance:none;color:${C.secondary.fg};-webkit-text-fill-color:${C.secondary.fg};background:${C.secondary.bg};border:1px solid ${C.secondary.border}}
button:hover{color:${C.secondaryHover.fg};-webkit-text-fill-color:${C.secondaryHover.fg};background:${C.secondaryHover.bg};border-color:${C.secondaryHover.border}}
button.primary{color:${C.primary.fg};-webkit-text-fill-color:${C.primary.fg};background:${C.primary.bg};border-color:${C.primary.border}}
button.primary:hover{color:${C.primaryHover.fg};-webkit-text-fill-color:${C.primaryHover.fg};background:${C.primaryHover.bg};border-color:${C.primaryHover.border}}
button.primary:active{color:${C.primaryActive.fg};-webkit-text-fill-color:${C.primaryActive.fg};background:${C.primaryActive.bg};border-color:${C.primaryActive.border}}
button:focus{outline:3px solid ${C.focusRing};outline-offset:2px}
button:focus:not(:focus-visible){outline:none}
button:focus-visible{outline:3px solid ${C.focusRing};outline-offset:2px}
button:disabled,button:disabled:hover,button.primary:disabled,button.primary:disabled:hover{cursor:not-allowed;color:${C.disabled.fg};-webkit-text-fill-color:${C.disabled.fg};background:${C.disabled.bg};border-color:${C.disabled.border}}
.muted{color:${C.muted};font-size:.875rem}
@media (forced-colors:active){button,button.primary{forced-color-adjust:auto;border:1px solid ButtonText}button:focus-visible{outline:3px solid Highlight}}`;

function page(res: Response, status: number, title: string, body: string) {
  htmlHeaders(res);
  res.status(status).send(`<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light">
<title>${esc(title)}</title>
<style>${PAGE_CSS}</style></head>
<body><div class="card">${body}</div></body></html>`);
}

function errorPage(res: Response, status: number, message: string) {
  page(res, status, "授權錯誤", `<h1>無法完成授權</h1><p>${esc(message)}</p>`);
}

function redirectWithParams(res: Response, target: string, params: Record<string, string | null | undefined>) {
  const u = new URL(target);
  for (const [k, v] of Object.entries(params)) if (v != null) u.searchParams.set(k, v);
  res.set("Cache-Control", "no-store");
  res.redirect(303, u.toString());
}

export function clientRedirectUrl(target: string, params: Record<string, string | null | undefined>): string {
  const u = new URL(target);
  for (const [k, v] of Object.entries(params)) if (v != null) u.searchParams.set(k, v);
  return u.toString();
}

/**
 * Returns the authorization response to the client via an interstitial page instead of a 3xx.
 *
 * Why: the callback is reached through a redirect chain that starts with a *form submission*
 * (OpenProject's own consent/login form, or our consent form). Browsers enforce the
 * submitting page's CSP `form-action` on every redirect in that chain, and OpenProject sends
 * `form-action 'self'`, so a 303 from the callback to a foreign redirect_uri (e.g.
 * https://chatgpt.com/connector_platform_oauth_redirect) is silently blocked: the client never
 * receives the code and a retry hits an already-consumed state. Ending the chain with a 200 page
 * and starting a fresh navigation (meta refresh + explicit link) is not subject to form-action.
 * The response parameters (code/state/iss or error) and all validation are unchanged; the page is
 * no-store and no-referrer, and only goes to the redirect_uri already validated for this client.
 */
function returnToClient(res: Response, target: string, params: Record<string, string | null | undefined>) {
  const url = clientRedirectUrl(target, params);
  let host = target;
  try {
    const t = new URL(target);
    host = t.protocol === "http:" || t.protocol === "https:" ? t.host : t.protocol;
  } catch {
    /* keep raw */
  }
  const ok = !params.error;
  htmlHeaders(res);
  res.status(200).send(`<!doctype html><html lang="zh-Hant"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light">
<meta name="referrer" content="no-referrer">
<meta http-equiv="refresh" content="0;url=${esc(url)}">
<title>${ok ? "授權完成" : "授權未完成"}</title>
<style>${PAGE_CSS}a.button{display:block;text-align:center;text-decoration:none;padding:.7rem;border-radius:8px;font-weight:600;color:${C.primary.fg};-webkit-text-fill-color:${C.primary.fg};background:${C.primary.bg};border:1px solid ${C.primary.border}}a.button:focus-visible{outline:3px solid ${C.focusRing};outline-offset:2px}</style></head>
<body><div class="card"><h1>${ok ? "授權完成" : "授權未完成"}</h1>
<p>正在返回 <code>${esc(host)}</code>…</p>
<p class="muted">若頁面沒有自動跳轉，請按下方按鈕。</p>
<div class="row"><a class="button" id="continue" href="${esc(url)}">返回應用程式</a></div></div></body></html>`);
}

function oauthError(res: Response, status: number, error: string, description?: string) {
  res.set({ "Cache-Control": "no-store", Pragma: "no-cache" });
  if (status === 401) res.set("WWW-Authenticate", 'Basic realm="mcp-auth"');
  res.status(status).json({ error, ...(description ? { error_description: description } : {}) });
}

/** Validates a requested scope; omitted = read only (least privilege). Returns the canonical scope or null. */
function parseScope(raw: unknown, cfg: Config): string | null {
  if (raw === undefined || raw === "") return READ_SCOPE;
  if (typeof raw !== "string" || raw.length > 200) return null;
  const parts = [...new Set(raw.split(" ").filter(Boolean))];
  const supported = supportedScopes(cfg);
  if (!parts.every((s) => supported.includes(s))) return null;
  return canonicalScope(parts);
}

/** Authenticates the client at the token/revocation endpoints. */
function authenticateClient(store: Store, req: Request): { client?: ClientRow; error?: string } {
  let id: string | undefined;
  let secret: string | undefined;
  const auth = req.headers.authorization;
  if (auth?.startsWith("Basic ")) {
    const dec = Buffer.from(auth.slice(6), "base64").toString("utf8");
    const i = dec.indexOf(":");
    if (i < 0) return { error: "invalid_client" };
    id = decodeURIComponent(dec.slice(0, i));
    secret = decodeURIComponent(dec.slice(i + 1));
  } else {
    id = typeof req.body?.client_id === "string" ? req.body.client_id : undefined;
    secret = typeof req.body?.client_secret === "string" ? req.body.client_secret : undefined;
  }
  if (!id) return { error: "invalid_client" };
  const client = store.getClient(id);
  if (!client) return { error: "invalid_client" };
  if (client.token_endpoint_auth_method === "none") {
    return secret ? { error: "invalid_client" } : { client };
  }
  if (!secret || !client.client_secret_hash || !safeEqual(hashToken(secret), client.client_secret_hash)) {
    return { error: "invalid_client" };
  }
  return { client };
}

// ---------- router ----------

export interface OAuthDeps {
  cfg: Config;
  store: Store;
  op: OpenProjectClient;
  log: Logger;
}

export function issueTokens(store: Store, cfg: Config, a: { client_id: string; user_id: string; scope: string; resource: string; family_id?: string }) {
  const access = "opmcp_at_" + randomToken(32);
  const refresh = "opmcp_rt_" + randomToken(32);
  const family = a.family_id ?? randomToken(16);
  const base = { client_id: a.client_id, user_id: a.user_id, scope: a.scope, resource: a.resource, family_id: family };
  store.insertToken({ ...base, token_hash: hashToken(access), kind: "access", expires_at: now() + cfg.accessTokenTtlSec });
  store.insertToken({ ...base, token_hash: hashToken(refresh), kind: "refresh", expires_at: now() + cfg.refreshTokenTtlSec });
  return {
    access_token: access,
    token_type: "Bearer",
    expires_in: cfg.accessTokenTtlSec,
    refresh_token: refresh,
    scope: a.scope,
  };
}

export function createOAuthRouter({ cfg, store, op, log }: OAuthDeps): Router {
  const r = express.Router();
  const u = urls(cfg);
  const sealer = new Sealer(cfg.encryptionKey);
  const cookieBase = `Path=${cfg.authPath}/; HttpOnly; SameSite=Lax${cfg.publicBaseUrl.startsWith("https:") ? "; Secure" : ""}`;

  const limiter = (limit: number) =>
    rateLimit({ windowMs: 60_000, limit, standardHeaders: "draft-8", legacyHeaders: false, message: { error: "rate_limited" } });

  const form = express.urlencoded({ extended: false, limit: "16kb" });
  const json = express.json({ limit: "16kb" });

  const cors = (_req: Request, res: Response, next: () => void) => {
    res.set({
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Authorization, Content-Type, MCP-Protocol-Version",
      "Access-Control-Max-Age": "600",
    });
    next();
  };

  // ---- metadata ----
  r.options(["/.well-known/oauth-authorization-server", "/.well-known/openid-configuration", "/.well-known/oauth-protected-resource", "/register", "/token", "/revoke"], cors, (_req, res) => {
    res.sendStatus(204);
  });
  r.get(["/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"], cors, (_req, res) => {
    res.set("Cache-Control", "public, max-age=300").json(authorizationServerMetadata(cfg));
  });
  r.get("/.well-known/oauth-protected-resource", cors, (_req, res) => {
    res.set("Cache-Control", "public, max-age=300").json(protectedResourceMetadata(cfg));
  });

  // ---- dynamic client registration (RFC 7591) ----
  r.post("/register", cors, limiter(20), json, (req, res) => {
    if (!cfg.allowDynamicClientRegistration) return oauthError(res, 403, "access_denied", "dynamic registration disabled");
    const b = (req.body ?? {}) as Record<string, unknown>;
    const redirectUris = b.redirect_uris;
    if (!Array.isArray(redirectUris) || redirectUris.length === 0 || redirectUris.length > 10) {
      return oauthError(res, 400, "invalid_redirect_uri", "redirect_uris must be a non-empty array (max 10)");
    }
    for (const ru of redirectUris) {
      const err = checkRedirectUri(ru, cfg);
      if (err) return oauthError(res, 400, "invalid_redirect_uri", err);
    }
    const method = (b.token_endpoint_auth_method ?? "none") as string;
    if (!["none", "client_secret_basic", "client_secret_post"].includes(method)) {
      return oauthError(res, 400, "invalid_client_metadata", "unsupported token_endpoint_auth_method");
    }
    const grantTypes = (b.grant_types ?? ["authorization_code", "refresh_token"]) as unknown;
    if (!Array.isArray(grantTypes) || grantTypes.some((g) => g !== "authorization_code" && g !== "refresh_token")) {
      return oauthError(res, 400, "invalid_client_metadata", "unsupported grant_types");
    }
    const responseTypes = (b.response_types ?? ["code"]) as unknown;
    if (!Array.isArray(responseTypes) || responseTypes.some((t) => t !== "code")) {
      return oauthError(res, 400, "invalid_client_metadata", "unsupported response_types");
    }
    if (b.scope !== undefined && parseScope(b.scope, cfg) === null) {
      return oauthError(res, 400, "invalid_client_metadata", "unsupported scope");
    }
    const name = typeof b.client_name === "string" && b.client_name.trim() ? b.client_name.trim().slice(0, 100) : "Unnamed MCP client";
    const clientId = "opmcp_c_" + randomToken(18);
    const secret = method === "none" ? undefined : "opmcp_cs_" + randomToken(32);
    const createdAt = now();
    store.insertClient({
      client_id: clientId,
      client_secret_hash: secret ? hashToken(secret) : null,
      client_name: name,
      redirect_uris: JSON.stringify(redirectUris),
      token_endpoint_auth_method: method as ClientRow["token_endpoint_auth_method"],
      created_at: createdAt,
    });
    log.info("client registered", { client_id: clientId, client_name: name, auth_method: method });
    res.set("Cache-Control", "no-store").status(201).json({
      client_id: clientId,
      ...(secret ? { client_secret: secret, client_secret_expires_at: 0 } : {}),
      client_id_issued_at: createdAt,
      client_name: name,
      redirect_uris: redirectUris,
      token_endpoint_auth_method: method,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      scope: supportedScopes(cfg).join(" "),
    });
  });

  // ---- authorization endpoint: validate, then show explicit consent ----
  r.get("/authorize", limiter(60), (req, res) => {
    const q = req.query as Record<string, unknown>;
    const str = (k: string) => (typeof q[k] === "string" ? (q[k] as string) : undefined);
    const clientId = str("client_id");
    const redirectUri = str("redirect_uri");
    const client = clientId ? store.getClient(clientId) : undefined;
    if (!client) return errorPage(res, 400, "未知的 client_id。請重新在 MCP client 中連線。");
    const registered = JSON.parse(client.redirect_uris) as string[];
    let target = redirectUri;
    if (!target && registered.length === 1) target = registered[0];
    if (!target || !redirectMatches(registered, target)) return errorPage(res, 400, "redirect_uri 與註冊資料不符。");

    const state = str("state");
    const fail = (error: string, desc: string) => redirectWithParams(res, target!, { error, error_description: desc, state, iss: u.issuer });

    if (str("response_type") !== "code") return fail("unsupported_response_type", "response_type must be code");
    const challenge = str("code_challenge");
    if (!challenge || !/^[A-Za-z0-9\-_]{43}$/.test(challenge)) return fail("invalid_request", "code_challenge (S256) required");
    if (str("code_challenge_method") !== "S256") return fail("invalid_request", "code_challenge_method must be S256");
    const scope = parseScope(q.scope, cfg);
    if (!scope) return fail("invalid_scope", `supported scopes: ${supportedScopes(cfg).join(" ")}`);
    const resource = str("resource") ?? u.resource;
    if (normalizeResource(resource) !== normalizeResource(u.resource)) return fail("invalid_target", "unknown resource");
    if (!upstreamConfigured(cfg)) return fail("temporarily_unavailable", "upstream OpenProject OAuth client is not configured");
    if (state && state.length > 1000) return fail("invalid_request", "state too long");

    const id = randomToken(24);
    const csrf = randomToken(24);
    store.insertPending({
      id,
      client_id: client.client_id,
      redirect_uri: target,
      code_challenge: challenge,
      client_state: state ?? null,
      scope,
      resource: u.resource,
      csrf_hash: hashToken(csrf),
      stage: "consent",
      upstream_verifier_sealed: null,
      expires_at: now() + cfg.pendingAuthTtlSec,
    });
    res.append("Set-Cookie", `${CSRF_COOKIE}=${encodeURIComponent(csrf)}; Max-Age=${cfg.pendingAuthTtlSec}; ${cookieBase}`);
    const writeRequested = hasScope(scope, WRITE_SCOPE);
    const redirectHost = (() => {
      try {
        const x = new URL(target!);
        return x.protocol === "http:" || x.protocol === "https:" ? x.host : x.protocol;
      } catch {
        return target!;
      }
    })();
    page(
      res,
      200,
      "授權 MCP 存取 OpenProject",
      `<h1>授權 MCP client 存取 OpenProject</h1>
<p><strong>${esc(client.client_name)}</strong> 要求以你的 OpenProject 身分${writeRequested ? "讀取與修改" : "讀取"}資料。</p>
<p class="muted">完成後將導回：<code>${esc(redirectHost)}</code><br>Client ID：<code>${esc(client.client_id)}</code></p>
<p>一律包含（唯讀）：</p>
<ul><li>讀取目前登入使用者資訊</li><li>讀取你有權限的專案、成員、版本、分類、類型與狀態</li><li>讀取工作項目（work packages）、活動紀錄、關聯、關注者、附件資訊與工時</li></ul>
<form method="post" action="${esc(cfg.authPath)}/authorize/decision">
<input type="hidden" name="request_id" value="${esc(id)}">
${
  cfg.enableWriteTools
    ? `<p><label class="check"><input type="checkbox" name="allow_write" value="1"${writeRequested ? " checked" : ""}> 也允許<strong>寫入</strong>（${esc(WRITE_SCOPE)}）</label></p>
<ul class="muted"><li>建立／修改工作項目、變更狀態與指派、留言</li><li>新增／移除關注者與關聯、上傳附件</li><li>登記／修改工時、建立／修改版本、管理專案成員角色</li><li>建立／修改專案、標記通知已讀</li>${
      cfg.enableGenericApiTools ? "<li>白名單內的其他專案／工作項目 API v3 操作（通用工具）</li>" : ""
    }</ul>
<p class="muted">所有寫入都以你的 OpenProject 帳號執行，受你在 OpenProject 的權限限制；不包含使用者／群組／角色／自訂欄位／儲存空間等系統管理。專案建立／修改／複製、成員異動${
        cfg.enableDestructiveTools ? "與刪除" : ""
      }等高影響操作需先預覽，再以伺服器簽發的一次性確認碼執行。${
        cfg.enableDestructiveTools ? "此伺服器已啟用刪除類操作。" : "刪除類操作未啟用。"
      }未勾選則只授予唯讀。</p>`
    : `<p class="muted">此 MCP 不會建立、修改或刪除任何 OpenProject 資料。</p>`
}
<p class="muted">同意後會導向 OpenProject 登入並確認授權。若你不認得此 client，請按「拒絕」。</p>
<div class="row"><button type="submit" name="decision" value="deny">拒絕</button>
<button type="submit" name="decision" value="approve" class="primary">同意並前往 OpenProject 登入</button></div></form>`,
    );
  });

  r.post("/authorize/decision", limiter(30), form, (req, res) => {
    const id = typeof req.body?.request_id === "string" ? req.body.request_id : "";
    const csrf = parseCookies(req)[CSRF_COOKIE] ?? "";
    const p = id ? store.getPending(id) : undefined;
    if (!p || p.stage !== "consent") return errorPage(res, 400, "授權請求不存在或已過期，請從 MCP client 重新開始。");
    if (!csrf || !safeEqual(hashToken(csrf), p.csrf_hash)) return errorPage(res, 403, "瀏覽器驗證失敗（CSRF），請從 MCP client 重新開始。");
    if (req.body?.decision !== "approve") {
      store.deletePending(id);
      log.info("consent denied", { client_id: p.client_id });
      return returnToClient(res, p.redirect_uri, { error: "access_denied", error_description: "user denied", state: p.client_state, iss: u.issuer });
    }
    // The user decides the final scope on the consent page: write only if explicitly ticked
    // (and offered by this server). Unticking downgrades the grant to read-only.
    const granted = canonicalScope(cfg.enableWriteTools && req.body?.allow_write === "1" ? [READ_SCOPE, WRITE_SCOPE] : [READ_SCOPE]);
    const verifier = randomToken(48);
    if (!store.advancePending(id, sealer.seal(verifier, `pkce:${id}`), granted)) return errorPage(res, 409, "授權請求已被處理。");
    log.info("consent approved", { client_id: p.client_id, scope: granted });
    const up = new URL(u.upstreamAuthorize);
    up.search = new URLSearchParams({
      response_type: "code",
      client_id: cfg.upstreamClientId!,
      redirect_uri: u.callback,
      scope: cfg.upstreamScope,
      state: id,
      code_challenge: sha256b64url(verifier),
      code_challenge_method: "S256",
    }).toString();
    res.set("Cache-Control", "no-store").redirect(303, up.toString());
  });

  // ---- upstream callback ----
  r.get("/callback", limiter(30), async (req, res) => {
    const q = req.query as Record<string, unknown>;
    const id = typeof q.state === "string" ? q.state : "";
    const csrf = parseCookies(req)[CSRF_COOKIE] ?? "";
    const pRaw = id ? store.getPending(id) : undefined;
    if (!pRaw || pRaw.stage !== "upstream") return errorPage(res, 400, "授權請求不存在或已過期，請從 MCP client 重新開始。");
    if (!csrf || !safeEqual(hashToken(csrf), pRaw.csrf_hash)) return errorPage(res, 403, "瀏覽器驗證失敗（CSRF），請從 MCP client 重新開始。");
    const p = store.takePending(id, "upstream") as PendingAuthRow | undefined;
    if (!p) return errorPage(res, 409, "授權請求已被處理。");
    res.append("Set-Cookie", `${CSRF_COOKIE}=; Max-Age=0; ${cookieBase}`);
    const back = (params: Record<string, string | null>) => returnToClient(res, p.redirect_uri, { ...params, state: p.client_state, iss: u.issuer });

    if (typeof q.error === "string") {
      log.info("upstream authorization not granted", { client_id: p.client_id, error: q.error });
      return back({ error: q.error === "access_denied" ? "access_denied" : "server_error", error_description: "OpenProject authorization was not granted" });
    }
    const code = typeof q.code === "string" ? q.code : "";
    if (!code) return back({ error: "server_error", error_description: "missing upstream code" });
    try {
      const verifier = sealer.open(p.upstream_verifier_sealed ?? "", `pkce:${id}`);
      const tokens = await op.exchangeCode(code, verifier);
      const user = await op.me(tokens.access_token);
      op.saveGrant(user, tokens);
      const mcpCode = "opmcp_ac_" + randomToken(32);
      store.insertCode({
        code_hash: hashToken(mcpCode),
        client_id: p.client_id,
        redirect_uri: p.redirect_uri,
        code_challenge: p.code_challenge,
        user_id: user.id,
        scope: p.scope,
        resource: p.resource,
        expires_at: now() + cfg.authCodeTtlSec,
      });
      log.info("authorization granted", { client_id: p.client_id, user_id: user.id });
      return back({ code: mcpCode });
    } catch (e) {
      const msg = e instanceof UpstreamAuthError || e instanceof UpstreamApiError ? e.message : "unexpected error";
      log.error("upstream callback failed", { client_id: p.client_id, err: msg });
      return back({ error: "server_error", error_description: "OpenProject token exchange failed" });
    }
  });

  // ---- token endpoint ----
  r.post("/token", cors, limiter(60), form, (req, res) => {
    const { client, error } = authenticateClient(store, req);
    if (!client) return oauthError(res, 401, error ?? "invalid_client");
    const b = req.body as Record<string, unknown>;
    const grant = b.grant_type;

    if (grant === "authorization_code") {
      const code = typeof b.code === "string" ? b.code : "";
      const verifier = typeof b.code_verifier === "string" ? b.code_verifier : "";
      const row = code ? store.useCode(hashToken(code)) : undefined;
      if (!row || row.expires_at < now() || row.client_id !== client.client_id) return oauthError(res, 400, "invalid_grant");
      if (row.used) {
        log.warn("authorization code replay detected", { client_id: client.client_id });
        return oauthError(res, 400, "invalid_grant");
      }
      if (typeof b.redirect_uri === "string" && b.redirect_uri !== row.redirect_uri) return oauthError(res, 400, "invalid_grant", "redirect_uri mismatch");
      if (!verifyPkceS256(verifier, row.code_challenge)) return oauthError(res, 400, "invalid_grant", "PKCE verification failed");
      if (typeof b.resource === "string" && normalizeResource(b.resource) !== normalizeResource(row.resource)) {
        return oauthError(res, 400, "invalid_target");
      }
      res.set({ "Cache-Control": "no-store", Pragma: "no-cache" });
      return res.json(issueTokens(store, cfg, { client_id: client.client_id, user_id: row.user_id, scope: row.scope, resource: row.resource }));
    }

    if (grant === "refresh_token") {
      const rt = typeof b.refresh_token === "string" ? b.refresh_token : "";
      const h = rt ? hashToken(rt) : "";
      const row = h ? store.getToken(h) : undefined;
      if (!row || row.kind !== "refresh" || row.client_id !== client.client_id) return oauthError(res, 400, "invalid_grant");
      if (row.revoked) {
        // Reuse of a rotated refresh token: revoke the whole family (RFC 9700 §4.14).
        store.revokeFamily(row.family_id);
        log.warn("refresh token reuse detected; family revoked", { client_id: client.client_id, user_id: row.user_id });
        return oauthError(res, 400, "invalid_grant");
      }
      if (row.expires_at < now()) return oauthError(res, 400, "invalid_grant");
      if (!store.getGrant(row.user_id)) {
        store.revokeFamily(row.family_id);
        return oauthError(res, 400, "invalid_grant", "upstream authorization expired; re-authorize");
      }
      // A refresh may narrow the scope but never widen it; write is dropped if the server disabled it.
      let scope = canonicalScope(row.scope.split(" ").filter((x) => supportedScopes(cfg).includes(x)));
      if (typeof b.scope === "string" && b.scope) {
        const requested = b.scope.split(" ").filter(Boolean);
        if (!requested.every((x) => hasScope(scope, x))) return oauthError(res, 400, "invalid_scope");
        scope = canonicalScope(requested);
      }
      if (typeof b.resource === "string" && normalizeResource(b.resource) !== normalizeResource(row.resource)) {
        return oauthError(res, 400, "invalid_target");
      }
      const out = store.tx(() => {
        store.revokeToken(h);
        return issueTokens(store, cfg, { client_id: client.client_id, user_id: row.user_id, scope, resource: row.resource, family_id: row.family_id });
      });
      res.set({ "Cache-Control": "no-store", Pragma: "no-cache" });
      return res.json(out);
    }

    return oauthError(res, 400, "unsupported_grant_type");
  });

  // ---- revocation (RFC 7009) ----
  r.post("/revoke", cors, limiter(60), form, (req, res) => {
    const { client, error } = authenticateClient(store, req);
    if (!client) return oauthError(res, 401, error ?? "invalid_client");
    const tok = typeof req.body?.token === "string" ? req.body.token : "";
    if (tok) {
      const row = store.getToken(hashToken(tok));
      if (row && row.client_id === client.client_id) {
        if (row.kind === "refresh") store.revokeFamily(row.family_id);
        else store.revokeToken(row.token_hash);
      }
    }
    res.set("Cache-Control", "no-store").status(200).end();
  });

  return r;
}
