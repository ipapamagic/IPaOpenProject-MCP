import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { createServer, request as httpRequest, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { createApp } from "../src/app.js";
import { ConfirmTokenStore } from "../src/confirm.js";
import { loadConfig, type Config } from "../src/config.js";
import { Store } from "../src/db.js";
import { createLogger } from "../src/log.js";

// ---------------- mock OpenProject ----------------
export interface ApiCall {
  path: string;
  auth: string;
  query: URLSearchParams;
  method: string;
  body: string;
  contentType: string;
}

export interface MockWp {
  id: number;
  subject: string;
  lockVersion: number;
  projectId: number;
  statusId: number;
  assigneeId: number | null;
}

export interface MockState {
  codes: Map<string, { verifier_challenge: string; redirect_uri: string }>;
  access: Map<string, string>; // access token -> user id
  refresh: Map<string, string>; // refresh token -> user id
  apiCalls: ApiCall[];
  wps: Map<number, MockWp>;
  tokenCalls: URLSearchParams[];
  failRefresh: boolean;
}

export const CLIENT_ID = "upstream-client";
export const CLIENT_SECRET = "upstream-secret";
export const freshWps = () =>
  new Map<number, MockWp>([
    [7, { id: 7, subject: "Fix login", lockVersion: 3, projectId: 1, statusId: 1, assigneeId: 42 }],
    [8, { id: 8, subject: "Secret", lockVersion: 1, projectId: 2, statusId: 1, assigneeId: null }],
  ]);

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((r) => {
    let b = "";
    req.on("data", (c) => (b += c));
    req.on("end", () => r(b));
  });
}

function startMockOpenProject(state: MockState): Promise<Server> {
  const srv = createServer(async (req, res) => {
    const url = new URL(req.url!, "http://x");
    const send = (status: number, body: unknown) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(body));
    };
    if (url.pathname === "/oauth/token" && req.method === "POST") {
      const p = new URLSearchParams(await readBody(req));
      state.tokenCalls.push(p);
      const expected = "Basic " + Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`).toString("base64");
      if (req.headers.authorization !== expected) return send(401, { error: "invalid_client" });
      if (p.get("grant_type") === "authorization_code") {
        const c = state.codes.get(p.get("code") ?? "");
        if (!c) return send(400, { error: "invalid_grant" });
        const ch = createHash("sha256").update(p.get("code_verifier") ?? "").digest("base64url");
        if (ch !== c.verifier_challenge || p.get("redirect_uri") !== c.redirect_uri) return send(400, { error: "invalid_grant" });
        state.codes.delete(p.get("code")!);
        const at = "up_at_" + randomBytes(8).toString("hex");
        const rt = "up_rt_" + randomBytes(8).toString("hex");
        state.access.set(at, "42");
        state.refresh.set(rt, "42");
        return send(200, { access_token: at, refresh_token: rt, token_type: "Bearer", expires_in: 7200, scope: "api_v3" });
      }
      if (p.get("grant_type") === "refresh_token") {
        const uid = state.refresh.get(p.get("refresh_token") ?? "");
        if (!uid || state.failRefresh) return send(400, { error: "invalid_grant" });
        state.refresh.delete(p.get("refresh_token")!);
        const at = "up_at_" + randomBytes(8).toString("hex");
        const rt = "up_rt_" + randomBytes(8).toString("hex");
        state.access.set(at, uid);
        state.refresh.set(rt, uid);
        return send(200, { access_token: at, refresh_token: rt, token_type: "Bearer", expires_in: 7200 });
      }
      return send(400, { error: "unsupported_grant_type" });
    }
    if (url.pathname.startsWith("/api/v3")) {
      const auth = req.headers.authorization ?? "";
      const body = req.method === "GET" ? "" : await readBody(req);
      state.apiCalls.push({ path: url.pathname, auth, query: url.searchParams, method: req.method!, body, contentType: req.headers["content-type"] ?? "" });
      if (url.pathname === "/api/v3" && !auth) return send(200, { _type: "Root" });
      const uid = state.access.get(auth.replace(/^Bearer /, ""));
      if (!uid) return send(401, { _type: "Error", message: "unauthenticated" });
      const p = url.pathname.slice("/api/v3".length);
      if (req.method !== "GET" || WRITE_MOCK_GET.test(p)) {
        const out = mockWrite(state, req.method!, p, body, url);
        if (out) {
          if (out.headers) {
            res.writeHead(out.status, out.headers);
            return res.end();
          }
          if (out.status === 204) {
            res.writeHead(204);
            return res.end();
          }
          return send(out.status, out.body);
        }
      }
      if (p === "/users/me") return send(200, { _type: "User", id: 42, login: "alice", name: "Alice A", email: "a@example.test", admin: false, status: "active" });
      if (p === "/projects")
        return send(200, {
          _type: "Collection", total: 1, count: 1, pageSize: 25, offset: 1,
          _embedded: { elements: [{ id: 1, identifier: "demo", name: "Demo", active: true, public: false, description: { raw: "desc" }, _links: {} }] },
        });
      if (p === "/projects/demo/work_packages" || p === "/work_packages")
        return send(200, {
          _type: "Collection", total: 1, count: 1, pageSize: 25, offset: 1,
          _embedded: {
            elements: [
              {
                id: 7, subject: "Fix login", startDate: null, dueDate: "2026-12-01", percentageDone: 10,
                _links: { type: { title: "Bug" }, status: { title: "New" }, project: { href: "/api/v3/projects/1", title: "Demo" }, assignee: { title: "Alice A" } },
              },
            ],
          },
        });
      if (p === "/work_packages/7/activities")
        return send(200, { _type: "Collection", total: 1, count: 1, _embedded: { elements: [{ id: 1, _type: "Activity::Comment", comment: { raw: "hi" }, details: [{ raw: "Status changed" }], _links: { user: { title: "Alice A" } } }] } });
      return send(404, { _type: "Error", message: "not found" });
    }
    send(404, {});
  });
  return new Promise((r) => srv.listen(0, "127.0.0.1", () => r(srv)));
}

// ---------------- harness ----------------
export const READ_TOOLS = [
  "get_current_user", "get_project", "get_work_package", "list_available_assignees", "list_priorities", "list_project_categories",
  "list_project_members", "list_project_versions", "list_projects", "list_roles", "list_statuses", "list_time_entries", "list_types",
  "list_work_package_activities", "list_work_package_attachments", "list_work_package_relations", "list_work_package_watchers",
  "list_notifications", "search_principals", "search_work_packages",
].sort();
/** Generic tools: only registered with ENABLE_GENERIC_API_TOOLS=true (default off). */
export const GENERIC_READ_TOOLS = ["openproject_api_get"];
export const GENERIC_WRITE_TOOLS = ["openproject_api_write"];
export const WRITE_TOOLS = [
  "add_project_member", "add_work_package_comment", "add_work_package_watcher", "assign_work_package", "change_work_package_status",
  "create_time_entry", "create_version", "create_work_package", "create_work_package_relation", "delete_work_package_relation",
  "get_work_package_allowed_values", "list_time_entry_activities", "remove_work_package_watcher", "update_project_member_roles",
  "update_time_entry", "update_version", "update_work_package", "update_work_package_comment", "upload_work_package_attachment",
  "create_project", "update_project", "set_notification_read",
];
/** Dedicated tools that are two-phase (preview + server-issued confirm_token). */
export const TWO_PHASE_TOOLS = [
  "add_project_member", "update_project_member_roles", "create_project", "update_project",
  "remove_work_package_watcher", "delete_work_package_relation", "create_version", "update_version",
];
export const DESTRUCTIVE_TOOLS = ["delete_attachment", "delete_time_entry", "delete_version", "delete_work_package", "remove_project_member"];

export const HOST = "op.example.test";
export const PUBLIC = `https://${HOST}`;
export const KEY = randomBytes(32).toString("base64");

export function b64url(buf: Buffer) {
  return buf.toString("base64url");
}

export class Harness {
  mock!: Server;
  app!: Server;
  store!: Store;
  cfg!: Config;
  state: MockState = { codes: new Map(), access: new Map(), refresh: new Map(), apiCalls: [], wps: freshWps(), tokenCalls: [], failRefresh: false };
  logs: string[] = [];
  base = "";
  /** Added to Date.now() for the confirm-token clock (TTL tests). */
  clockOffsetMs = 0;
  confirms!: ConfirmTokenStore;

  async start(env: Record<string, string> = {}) {
    this.mock = await startMockOpenProject(this.state);
    const mockOrigin = `http://127.0.0.1:${(this.mock.address() as AddressInfo).port}`;
    this.cfg = loadConfig({
      PUBLIC_BASE_URL: PUBLIC,
      OPENPROJECT_BASE_URL: PUBLIC,
      OPENPROJECT_API_BASE_URL: mockOrigin,
      OPENPROJECT_OAUTH_CLIENT_ID: CLIENT_ID,
      OPENPROJECT_OAUTH_CLIENT_SECRET: CLIENT_SECRET,
      TOKEN_ENCRYPTION_KEY: KEY,
      DATABASE_PATH: ":memory:",
      // Most protocol fixtures intentionally exercise custom prefixes; production
      // defaults are separately checked below and reserve OpenProject's /mcp.
      MCP_PATH: "/mcp",
      AUTH_PATH: "/mcp-auth",
      ...env,
    });
    this.store = new Store(":memory:");
    this.confirms = new ConfirmTokenStore(this.cfg.confirmTokenTtlSec * 1000, () => Date.now() + this.clockOffsetMs);
    const { app } = createApp({ cfg: this.cfg, store: this.store, log: createLogger("debug", (l) => this.logs.push(l)), confirmTokens: this.confirms });
    this.app = await new Promise<Server>((r) => {
      const s = app.listen(0, "127.0.0.1", () => r(s));
    });
    this.base = `http://127.0.0.1:${(this.app.address() as AddressInfo).port}`;
  }

  async stop() {
    await new Promise((r) => this.app.close(r));
    await new Promise((r) => this.mock.close(r));
    this.store.close();
  }

  /** Request against the app with the public Host header. */
  req(path: string, init: { method?: string; headers?: Record<string, string>; body?: string; host?: string } = {}): Promise<Response> {
    const url = new URL(this.base + path);
    return new Promise((resolve, reject) => {
      const r = httpRequest(
        { host: url.hostname, port: url.port, path: url.pathname + url.search, method: init.method ?? "GET", headers: { ...init.headers, host: init.host ?? HOST } },
        (res) => {
          const chunks: Buffer[] = [];
          res.on("data", (c) => chunks.push(c));
          res.on("end", () => {
            const headers = new Headers();
            for (const [k, v] of Object.entries(res.headers)) {
              if (Array.isArray(v)) v.forEach((x) => headers.append(k, x));
              else if (v !== undefined) headers.set(k, v);
            }
            const body = [204, 304].includes(res.statusCode!) ? null : Buffer.concat(chunks);
            resolve(new Response(body, { status: res.statusCode, headers }));
          });
        },
      );
      r.on("error", reject);
      if (init.body) r.write(init.body);
      r.end();
    });
  }

  /** Path part of a public URL. */
  local(url: string) {
    const u = new URL(url);
    assert.equal(u.origin, PUBLIC);
    return u.pathname + u.search;
  }

  async register(body: Record<string, unknown> = {}) {
    const res = await this.req(`${this.cfg.authPath}/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ client_name: "Test Client", redirect_uris: ["http://127.0.0.1:33418/callback"], ...body }),
    });
    return { res, json: (await res.json()) as Record<string, any> };
  }

  /**
   * The authorization response must reach the client via a 200 interstitial (never a 3xx): the
   * callback is entered through a form-submission redirect chain, and OpenProject's CSP
   * `form-action 'self'` would block a cross-origin 3xx at the end of that chain.
   */
  async returnUrl(res: Response): Promise<string> {
    assert.equal(res.status, 200, "authorization response must not be a redirect");
    assert.equal(res.headers.get("location"), null);
    assert.equal(res.headers.get("cache-control"), "no-store");
    assert.equal(res.headers.get("referrer-policy"), "no-referrer");
    const html = await res.text();
    const refresh = /<meta http-equiv="refresh" content="0;url=([^"]+)">/.exec(html)?.[1];
    const link = /<a class="button" id="continue" href="([^"]+)">/.exec(html)?.[1];
    assert.ok(refresh && link, "interstitial must carry meta refresh and a continue link");
    const unesc = (x: string) => x.replace(/&amp;/g, "&").replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">");
    assert.equal(unesc(refresh), unesc(link));
    return unesc(refresh);
  }

  /** Runs the complete browser flow; returns the client redirect URL. */
  async authorize(
    clientId: string,
    opts: {
      verifier?: string; decision?: string; dropCookie?: boolean; redirect?: string; state?: string; resource?: string;
      upstreamError?: string; extraQuery?: Record<string, string>; prefetchCallback?: boolean;
      /** Requested scope (default "openproject:read"); null omits the parameter. */
      scope?: string | null;
      /** Tick the consent page's write checkbox. */
      allowWrite?: boolean;
      /** Inspect the consent page HTML. */
      onConsent?: (html: string) => void;
    } = {},
  ) {
    const verifier = opts.verifier ?? b64url(randomBytes(32));
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    const q = new URLSearchParams({
      response_type: "code",
      client_id: clientId,
      redirect_uri: opts.redirect ?? "http://127.0.0.1:51234/callback",
      code_challenge: challenge,
      code_challenge_method: "S256",
      state: opts.state ?? "client-state-1",
      ...(opts.scope === null ? {} : { scope: opts.scope ?? "openproject:read" }),
      resource: opts.resource ?? `${PUBLIC}${this.cfg.mcpPath}/`,
      ...opts.extraQuery,
    });
    const page = await this.req(`${this.cfg.authPath}/authorize?${q}`);
    assert.equal(page.status, 200, await page.clone().text());
    const html = await page.text();
    opts.onConsent?.(html);
    assert.match(html, /<strong>(Test Client|ChatGPT)<\/strong>/);
    assert.equal(page.headers.get("x-frame-options"), "DENY");
    assert.match(html, /<meta name="color-scheme" content="light">/);
    assert.match(html, /button\.primary\{color:#ffffff;/);
    assert.match(html, /<button type="submit" name="decision" value="deny">/);
    const cookie = page.headers.get("set-cookie")!.split(";")[0]!;
    const requestId = /name="request_id" value="([^"]+)"/.exec(html)![1]!;

    const dec = await this.req(`${this.cfg.authPath}/authorize/decision`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", ...(opts.dropCookie ? {} : { cookie }) },
      body: new URLSearchParams({ request_id: requestId, decision: opts.decision ?? "approve", ...(opts.allowWrite ? { allow_write: "1" } : {}) }).toString(),
    });
    if (dec.status === 200) return { status: 200, location: await this.returnUrl(dec), verifier, cookie, callbackPath: null as string | null };
    if (dec.status !== 303) return { status: dec.status, location: null as string | null, verifier, cookie, callbackPath: null as string | null };
    const loc = new URL(dec.headers.get("location")!);
    assert.equal(loc.origin, PUBLIC, "approve must only redirect to the same-origin OpenProject authorize endpoint");

    // At OpenProject: verify PKCE request and simulate login + consent by minting an upstream code.
    assert.equal(loc.pathname, "/oauth/authorize");
    assert.equal(loc.searchParams.get("client_id"), CLIENT_ID);
    assert.equal(loc.searchParams.get("code_challenge_method"), "S256");
    assert.equal(loc.searchParams.get("scope"), "api_v3");
    assert.equal(loc.searchParams.get("redirect_uri"), `${PUBLIC}${this.cfg.authPath}/callback`);
    const upCode = "up_code_" + randomBytes(6).toString("hex");
    this.state.codes.set(upCode, { verifier_challenge: loc.searchParams.get("code_challenge")!, redirect_uri: loc.searchParams.get("redirect_uri")! });

    const cbParams: Record<string, string> = opts.upstreamError
      ? { error: opts.upstreamError, state: loc.searchParams.get("state")! }
      : { code: upCode, state: loc.searchParams.get("state")! };
    const callbackPath = `${this.cfg.authPath}/callback?${new URLSearchParams(cbParams)}`;
    if (opts.prefetchCallback) {
      // Link-preview / prefetch bots fetch the callback URL without the browser's cookie.
      // They must neither consume the pending authorization nor receive a code.
      const bot = await this.req(callbackPath, { headers: { "user-agent": "TelegramBot (like TwitterBot)" } });
      assert.equal(bot.status, 403);
      assert.doesNotMatch(await bot.text(), /opmcp_ac_/);
    }
    const cb = await this.req(callbackPath, { headers: { cookie } });
    return { status: 200, location: await this.returnUrl(cb), verifier, cookie, callbackPath };
  }

  async token(params: Record<string, string>) {
    const res = await this.req(`${this.cfg.authPath}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(params).toString(),
    });
    return { res, json: (await res.json()) as Record<string, any> };
  }

  async fullLogin(authOpts: Parameters<Harness["authorize"]>[1] = {}) {
    const { json: client } = await this.register();
    const flow = await this.authorize(client.client_id, authOpts);
    const code = new URL(flow.location!).searchParams.get("code")!;
    const { json } = await this.token({
      grant_type: "authorization_code",
      code,
      code_verifier: flow.verifier,
      client_id: client.client_id,
      redirect_uri: "http://127.0.0.1:51234/callback",
      resource: `${PUBLIC}${this.cfg.mcpPath}/`,
    });
    return { client, tokens: json };
  }

  /** tools/call helper returning the CallToolResult. */
  async tool(token: string, name: string, args: Record<string, unknown> = {}) {
    const r = await this.rpc(token, "tools/call", { name, arguments: args });
    assert.equal(r.res.status, 200, JSON.stringify(r.json));
    if (r.json!.error) return { isError: true, text: String(r.json!.error.message), sc: undefined as any };
    const result = r.json!.result;
    return { isError: Boolean(result.isError), text: String(result.content?.[0]?.text ?? ""), sc: result.structuredContent as any };
  }

  /**
   * Two-phase helper: preview (asserting nothing is mutated and a token is issued), then execute with the
   * returned confirm_token and identical arguments. Returns both results.
   */
  async confirmed(token: string, name: string, args: Record<string, unknown>) {
    const before = this.mutations().length;
    const preview = await this.tool(token, name, args);
    assert.equal(preview.isError, false, preview.text);
    assert.equal(preview.sc.status, "confirmation_required", preview.text);
    assert.equal(preview.sc.executed, false);
    assert.match(preview.sc.confirm_token, /^opmcp_ct_[A-Za-z0-9_-]{43}$/);
    assert.equal(this.mutations().length, before, "preview must not mutate upstream");
    const exec = await this.tool(token, name, { ...args, confirm_token: preview.sc.confirm_token });
    return { preview, exec };
  }

  mutations() {
    return this.state.apiCalls.filter((c) => c.method !== "GET");
  }

  async rpc(token: string | null, method: string, params: unknown = {}, path = `${this.cfg.mcpPath}/`) {
    const res = await this.req(path, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        "mcp-protocol-version": "2025-06-18",
        ...(token ? { authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    const text = await res.text();
    return { res, json: text ? (JSON.parse(text) as Record<string, any>) : null };
  }
}


// ---------------- mock OpenProject: discovery + write endpoints ----------------
const err = (status: number, id: string, message: string, extra: Record<string, unknown> = {}) => ({
  status,
  body: { _type: "Error", errorIdentifier: `urn:openproject-org:api:v3:errors:${id}`, message, ...extra },
});
const coll = (elements: unknown[]) => ({ status: 200, body: { _type: "Collection", total: elements.length, count: elements.length, _embedded: { elements } } });
const STATUSES: Record<number, string> = { 1: "New", 2: "In progress", 3: "Closed" };
const wpHal = (w: MockWp) => ({
  _type: "WorkPackage",
  id: w.id,
  subject: w.subject,
  lockVersion: w.lockVersion,
  description: { raw: "Steps..." },
  estimatedTime: "PT2H30M",
  updatedAt: "2026-11-20T10:00:00Z",
  _links: {
    status: { href: `/api/v3/statuses/${w.statusId}`, title: STATUSES[w.statusId] ?? "?" },
    project: { href: `/api/v3/projects/${w.projectId}`, title: w.projectId === 1 ? "Demo" : "Secret" },
    type: { href: "/api/v3/types/1", title: "Task" },
    assignee: w.assigneeId ? { href: `/api/v3/users/${w.assigneeId}`, title: "Alice A" } : { href: null },
  },
});
export const TE_UPDATED = "2026-11-01T08:00:00Z";
export const MEMBER_UPDATED = "2026-10-01T00:00:00Z";
export const PROJECT_UPDATED = "2026-09-01T00:00:00Z";
const membership = (id: number) => {
  const base = { _type: "Membership", id, createdAt: MEMBER_UPDATED, updatedAt: MEMBER_UPDATED };
  if (id === 31) return { ...base, _links: { project: { href: null }, principal: { href: "/api/v3/users/55", title: "Bob" }, roles: [{ href: "/api/v3/roles/9", title: "Global" }] } };
  const principal = id === 32 ? { href: "/api/v3/users/42", title: "Alice A" } : { href: "/api/v3/users/55", title: "Bob" };
  return { ...base, _links: { project: { href: "/api/v3/projects/1", title: "Demo" }, principal, roles: [{ href: "/api/v3/roles/3", title: "Member" }] } };
};

/** GET paths served by mockWrite (everything else falls back to the read fixtures above). */
export const WRITE_MOCK_GET =
  /^\/(work_packages\/\d+(\/(watchers|attachments))?|statuses|priorities|types|roles|relations(\/\d+)?|principals|memberships(\/\d+)?|time_entries(\/\d+)?|versions\/\d+|projects\/(demo|secret|1|2)(\/(types|versions|categories|available_assignees))?|notifications|news|attachments\/\d+)$/;

function mockWrite(state: MockState, method: string, p: string, raw: string, url: URL): { status: number; body?: unknown; headers?: Record<string, string> } | null {
  let b: Record<string, any> = {};
  try {
    b = raw && !raw.startsWith("--") ? JSON.parse(raw) : {};
  } catch {
    /* multipart */
  }
  let m: RegExpExecArray | null;
  // ---- projects ----
  if ((m = /^\/projects\/(demo|secret|1|2)$/.exec(p))) {
    const pid = m[1] === "demo" || m[1] === "1" ? 1 : 2;
    if (method === "GET") return { status: 200, body: { _type: "Project", id: pid, identifier: pid === 1 ? "demo" : "secret", name: pid === 1 ? "Demo" : "Secret", updatedAt: PROJECT_UPDATED, _links: {} } };
    if (method === "PATCH") {
      if (pid === 2) return err(403, "MissingPermission", "You are not authorized to access this resource.");
      return { status: 200, body: { _type: "Project", id: pid, identifier: "demo", name: b.name ?? "Demo", active: b.active ?? true, updatedAt: "2026-11-27T00:00:00Z", _links: b._links ?? {} } };
    }
  }
  if (method === "GET" && /^\/projects\/\w+\/types$/.test(p)) return coll([{ id: 1, name: "Task", isMilestone: false }]);
  if (method === "GET" && /^\/projects\/\w+\/versions$/.test(p)) return coll([{ id: 4, name: "v1", status: "open", sharing: "none", updatedAt: "2026-11-02T00:00:00Z", _links: { definingProject: { href: "/api/v3/projects/1", title: "Demo" } } }]);
  if (method === "GET" && /^\/projects\/\w+\/categories$/.test(p)) return coll([{ id: 2, name: "Backend", _links: {} }]);
  if (method === "GET" && /^\/projects\/\w+\/available_assignees$/.test(p)) return coll([{ _type: "User", id: 42, name: "Alice A" }]);
  if (method === "GET" && p === "/statuses") return coll(Object.entries(STATUSES).map(([id, name]) => ({ id: Number(id), name, isClosed: id === "3" })));
  if (method === "GET" && p === "/priorities") return coll([{ id: 8, name: "Normal", isDefault: true }]);
  if (method === "GET" && p === "/types") return coll([{ id: 1, name: "Task" }]);
  if (method === "GET" && p === "/roles") return coll([{ id: 3, name: "Member" }]);
  if (method === "GET" && p === "/principals") return coll([{ _type: "User", id: 55, name: "Bob" }]);
  if (method === "GET" && p === "/memberships") return coll([membership(30)]);
  if (method === "GET" && p === "/time_entries") return coll([{ id: 70, hours: "PT1H30M", spentOn: "2026-11-01", comment: { raw: "x" }, _links: {} }]);
  if (method === "GET" && p === "/relations") return coll([{ id: 90, type: "blocks", _links: { from: { href: "/api/v3/work_packages/7", title: "Fix login" }, to: { href: "/api/v3/work_packages/8", title: "Secret" } } }]);
  if (method === "POST" && (m = /^\/projects\/(\w+)\/work_packages$/.exec(p))) {
    if (m[1] === "secret") return err(403, "MissingPermission", "You are not authorized to access this resource.");
    if (b.subject === "invalid")
      return {
        status: 422,
        body: {
          _type: "Error", errorIdentifier: "urn:openproject-org:api:v3:errors:MultipleErrors", message: "Multiple field constraints have been violated.",
          _embedded: { errors: [
            { message: "Type is not set to one of the allowed values.", _embedded: { details: { attribute: "type" } } },
            { message: "Due date must be after start date.", _embedded: { details: { attribute: "dueDate" } } },
          ] },
        },
      };
    const w: MockWp = { id: 100, subject: b.subject, lockVersion: 0, projectId: 1, statusId: 1, assigneeId: null };
    state.wps.set(100, w);
    return { status: 201, body: wpHal(w) };
  }
  // ---- work packages ----
  if ((m = /^\/work_packages\/(\d+)$/.exec(p))) {
    const id = Number(m[1]);
    if (id === 66) return { status: 302, headers: { location: "http://169.254.169.254/latest/meta-data" } };
    const w = state.wps.get(id);
    if (!w) return err(404, "NotFound", "The requested resource could not be found.");
    if (method === "GET") return { status: 200, body: wpHal(w) };
    if (w.projectId === 2) return err(403, "MissingPermission", "You are not authorized to access this resource.");
    if (method === "DELETE") {
      state.wps.delete(id);
      return { status: 204 };
    }
    if (method === "PATCH") {
      if (b.lockVersion !== w.lockVersion) return err(409, "UpdateConflict", "Your changes could not be saved because the resource was changed in the meantime.");
      const st = b._links?.status?.href as string | undefined;
      if (st === "/api/v3/statuses/3" && w.statusId === 1)
        return err(422, "PropertyConstraintViolation", "Status is invalid because no valid transition exists from old to new status for the current user's roles.", { _embedded: { details: { attribute: "status" } } });
      if (st) w.statusId = Number(st.split("/").pop());
      if (typeof b.subject === "string") w.subject = b.subject;
      if (b._links && "assignee" in b._links) w.assigneeId = b._links.assignee.href ? Number(String(b._links.assignee.href).split("/").pop()) : null;
      w.lockVersion++;
      return { status: 200, body: wpHal(w) };
    }
  }
  if (method === "POST" && (m = /^\/work_packages\/(\d+)\/form$/.exec(p))) {
    return {
      status: 200,
      body: { _type: "Form", _embedded: { payload: {}, schema: {
        status: { _embedded: { allowedValues: [{ id: 1, name: "New" }, { id: 2, name: "In progress" }] } },
        priority: { _links: { allowedValues: [{ href: "/api/v3/priorities/8", title: "Normal" }] } },
        type: { _embedded: { allowedValues: [{ id: 1, name: "Task" }] } },
      } } },
    };
  }
  if ((m = /^\/work_packages\/(\d+)\/activities$/.exec(p)) && method === "POST") {
    if (Number(m[1]) === 8) return err(403, "MissingPermission", "You are not authorized to access this resource.");
    return { status: 201, body: { _type: "Activity::Comment", id: 500, version: 4, comment: { raw: b.comment?.raw }, _links: { user: { href: "/api/v3/users/42", title: "Alice A" } } } };
  }
  if ((m = /^\/activities\/(\d+)$/.exec(p)) && method === "PATCH") {
    if (m[1] === "501") return err(403, "MissingPermission", "You are not authorized to access this resource.");
    return { status: 200, body: { _type: "Activity::Comment", id: Number(m[1]), comment: { raw: b.comment?.raw }, _links: {} } };
  }
  if ((m = /^\/work_packages\/(\d+)\/watchers$/.exec(p))) {
    if (method === "GET") return coll([{ _type: "User", id: 42, name: "Alice A" }]);
    if (method === "POST") return { status: 201, body: { _type: "User", id: Number(String(b.user?.href).split("/").pop()) } };
  }
  if (method === "DELETE" && /^\/work_packages\/\d+\/watchers\/\d+$/.test(p)) return { status: 204 };
  if ((m = /^\/work_packages\/(\d+)\/relations$/.exec(p)) && method === "POST") {
    return { status: 201, body: { _type: "Relation", id: 91, type: b.type, _links: { from: { href: `/api/v3/work_packages/${m[1]}` }, to: b._links?.to } } };
  }
  if (method === "GET" && (m = /^\/relations\/(\d+)$/.exec(p))) {
    return { status: 200, body: { _type: "Relation", id: Number(m[1]), type: "blocks", _links: { from: { href: "/api/v3/work_packages/7", title: "Fix login" }, to: { href: "/api/v3/work_packages/8", title: "Other" } } } };
  }
  if (method === "DELETE" && /^\/relations\/\d+$/.test(p)) return { status: 204 };
  if ((m = /^\/work_packages\/(\d+)\/attachments$/.exec(p))) {
    if (method === "GET") return coll([{ _type: "Attachment", id: 11, fileName: "a.txt", fileSize: 3, downloadLocation: { href: "https://s3.example/a.txt?X-Amz-Signature=SECRET" }, _links: { downloadLocation: { href: "https://s3.example/a.txt?X-Amz-Signature=SECRET" } } }]);
    if (method === "POST")
      return {
        status: 201,
        body: { _type: "Attachment", id: 12, fileName: "notes.txt", fileSize: 11, contentType: "text/plain", _links: { downloadLocation: { href: "https://s3.example/notes.txt?X-Amz-Signature=SECRET" } } },
      };
  }
  if (method === "DELETE" && /^\/attachments\/\d+$/.test(p)) return { status: 204 };
  // ---- time entries ----
  if (method === "POST" && p === "/time_entries/form")
    return { status: 200, body: { _embedded: { schema: { activity: { _embedded: { allowedValues: [{ id: 5, name: "Development", default: true }] } } } } } };
  if (method === "POST" && p === "/time_entries") return { status: 201, body: { _type: "TimeEntry", id: 71, hours: b.hours, spentOn: b.spentOn, comment: b.comment ?? null, _links: b._links } };
  if ((m = /^\/time_entries\/(\d+)$/.exec(p))) {
    if (method === "GET") return { status: 200, body: { _type: "TimeEntry", id: Number(m[1]), hours: "PT1H", updatedAt: TE_UPDATED, _links: {} } };
    if (method === "PATCH") return { status: 200, body: { _type: "TimeEntry", id: Number(m[1]), hours: b.hours ?? "PT1H", updatedAt: "2026-11-27T00:00:00Z", _links: {} } };
    if (method === "DELETE") return { status: 204 };
  }
  // ---- versions ----
  if (method === "POST" && p === "/versions") return { status: 201, body: { _type: "Version", id: 40, name: b.name, status: b.status, sharing: b.sharing, _links: b._links } };
  if ((m = /^\/versions\/(\d+)$/.exec(p))) {
    if (method === "GET") return { status: 200, body: { _type: "Version", id: Number(m[1]), name: "v1", sharing: "none", updatedAt: "2026-11-02T00:00:00Z", _links: {} } };
    if (method === "PATCH") return { status: 200, body: { _type: "Version", id: Number(m[1]), name: b.name ?? "v1", _links: {} } };
    if (method === "DELETE") return { status: 204 };
  }
  // ---- memberships ----
  if (method === "POST" && p === "/memberships") return { status: 201, body: { _type: "Membership", id: 33, _links: b._links } };
  if ((m = /^\/memberships\/(\d+)$/.exec(p))) {
    if (method === "GET") return { status: 200, body: membership(Number(m[1])) };
    if (method === "PATCH") return { status: 200, body: { ...membership(Number(m[1])), _links: { ...membership(Number(m[1]))._links, roles: b._links.roles } } };
    if (method === "DELETE") return { status: 204 };
  }
  if (method === "POST" && (m = /^\/projects\/(\w+)\/copy$/.exec(p))) {
    return { status: 201, body: { _type: "JobStatus", id: 77, status: "in_queue", _links: { self: { href: "/api/v3/job_statuses/77" } } } };
  }
  if (method === "POST" && p === "/projects") {
    if (b.name === "forbidden") return err(403, "MissingPermission", "You are not authorized to access this resource.");
    return { status: 201, body: { _type: "Project", id: 3, identifier: b.identifier ?? "new-project", name: b.name, public: b.public ?? false, _links: b._links ?? {} } };
  }
  // ---- notifications ----
  if (method === "GET" && p === "/notifications")
    return coll([{ _type: "Notification", id: 600, reason: "mentioned", readIAN: false, _links: { project: { href: "/api/v3/projects/1", title: "Demo" }, actor: { href: "/api/v3/users/55", title: "Bob" }, resource: { href: "/api/v3/work_packages/7", title: "Fix login" } } }]);
  if (method === "POST" && (m = /^\/notifications\/(\d+)\/(read|unread)_ian$/.exec(p))) {
    if (m[1] === "601") return err(404, "NotFound", "The requested resource could not be found.");
    return { status: 204 };
  }
  if (method === "POST" && /^\/notifications\/(read|unread)_ian$/.test(p)) return { status: 204 };
  // ---- generic API fixtures ----
  if (method === "GET" && p === "/news") return coll([{ _type: "News", id: 1, title: "Release", _links: {} }]);
  if (method === "POST" && p === "/news") return { status: 201, body: { _type: "News", id: 2, title: b.title, _links: b._links ?? {} } };
  if (method === "GET" && (m = /^\/attachments\/(\d+)$/.exec(p)))
    return { status: 200, body: { _type: "Attachment", id: Number(m[1]), fileName: "a.txt", _links: { downloadLocation: { href: "https://s3.example/a.txt?X-Amz-Signature=SECRET&X-Amz-Credential=K" } } } };
  void url;
  return null;
}
