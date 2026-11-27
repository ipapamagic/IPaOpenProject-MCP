import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { createServer, request as httpRequest, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { after, before, describe, it } from "node:test";
import { createApp } from "../src/app.js";
import { ConfigError, loadConfig, type Config } from "../src/config.js";
import { Store } from "../src/db.js";
import { createLogger } from "../src/log.js";

// ---------------- mock OpenProject ----------------
interface MockState {
  codes: Map<string, { verifier_challenge: string; redirect_uri: string }>;
  access: Map<string, string>; // access token -> user id
  refresh: Map<string, string>; // refresh token -> user id
  apiCalls: { path: string; auth: string; query: URLSearchParams; method: string }[];
  tokenCalls: URLSearchParams[];
  failRefresh: boolean;
}

const CLIENT_ID = "upstream-client";
const CLIENT_SECRET = "upstream-secret";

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
      state.apiCalls.push({ path: url.pathname, auth, query: url.searchParams, method: req.method! });
      if (url.pathname === "/api/v3" && !auth) return send(200, { _type: "Root" });
      const uid = state.access.get(auth.replace(/^Bearer /, ""));
      if (!uid) return send(401, { _type: "Error", message: "unauthenticated" });
      const p = url.pathname.slice("/api/v3".length);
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
      if (p === "/work_packages/7")
        return send(200, { id: 7, subject: "Fix login", description: { raw: "Steps..." }, _links: { status: { title: "New" } } });
      if (p === "/work_packages/7/activities")
        return send(200, { _type: "Collection", total: 1, count: 1, _embedded: { elements: [{ id: 1, _type: "Activity::Comment", comment: { raw: "hi" }, details: [{ raw: "Status changed" }], _links: { user: { title: "Alice A" } } }] } });
      return send(404, { _type: "Error", message: "not found" });
    }
    send(404, {});
  });
  return new Promise((r) => srv.listen(0, "127.0.0.1", () => r(srv)));
}

// ---------------- harness ----------------
const HOST = "op.example.test";
const PUBLIC = `https://${HOST}`;
const KEY = randomBytes(32).toString("base64");

function b64url(buf: Buffer) {
  return buf.toString("base64url");
}

class Harness {
  mock!: Server;
  app!: Server;
  store!: Store;
  cfg!: Config;
  state: MockState = { codes: new Map(), access: new Map(), refresh: new Map(), apiCalls: [], tokenCalls: [], failRefresh: false };
  logs: string[] = [];
  base = "";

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
    const { app } = createApp({ cfg: this.cfg, store: this.store, log: createLogger("debug", (l) => this.logs.push(l)) });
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
      scope: "openproject:read",
      resource: opts.resource ?? `${PUBLIC}${this.cfg.mcpPath}/`,
      ...opts.extraQuery,
    });
    const page = await this.req(`${this.cfg.authPath}/authorize?${q}`);
    assert.equal(page.status, 200, await page.clone().text());
    const html = await page.text();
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
      body: new URLSearchParams({ request_id: requestId, decision: opts.decision ?? "approve" }).toString(),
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

  async fullLogin() {
    const { json: client } = await this.register();
    const flow = await this.authorize(client.client_id);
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

// ---------------- tests ----------------
describe("configuration", () => {
  const base = { PUBLIC_BASE_URL: PUBLIC, OPENPROJECT_BASE_URL: PUBLIC, TOKEN_ENCRYPTION_KEY: KEY };
  it("requires an encryption key of 32 bytes", () => {
    assert.throws(() => loadConfig({ ...base, TOKEN_ENCRYPTION_KEY: "" }), ConfigError);
    assert.throws(() => loadConfig({ ...base, TOKEN_ENCRYPTION_KEY: Buffer.alloc(16).toString("base64") }), ConfigError);
  });
  it("rejects overlapping paths and derives hosts from PUBLIC_BASE_URL", () => {
    assert.throws(() => loadConfig({ ...base, MCP_PATH: "/x", AUTH_PATH: "/x/auth" }), ConfigError);
    const c = loadConfig(base);
    assert.deepEqual(c.allowedHosts, [HOST]);
    assert.equal(c.mcpPath, "/custom-mcp");
    assert.equal(c.authPath, "/custom-mcp-auth");
  });
});

describe("unconfigured upstream", () => {
  const h = new Harness();
  before(() => h.start({ OPENPROJECT_OAUTH_CLIENT_ID: "", OPENPROJECT_OAUTH_CLIENT_SECRET: "" }));
  after(() => h.stop());

  it("health ok, readiness reports missing OAuth client", async () => {
    const hz = await h.req("/mcp-auth/healthz", { host: "127.0.0.1:8080" });
    assert.equal(hz.status, 200);
    const rz = await h.req("/readyz");
    assert.equal(rz.status, 503);
    const body = (await rz.json()) as any;
    assert.equal(body.checks.database, true);
    assert.match(body.checks.upstream_oauth_client, /missing/);
  });

  it("authorize fails with temporarily_unavailable instead of guessing", async () => {
    const { json } = await h.register();
    const q = new URLSearchParams({
      response_type: "code", client_id: json.client_id, redirect_uri: "http://127.0.0.1:1/callback",
      code_challenge: "a".repeat(43), code_challenge_method: "S256", state: "s",
    });
    const res = await h.req(`/mcp-auth/authorize?${q}`);
    assert.equal(res.status, 303);
    assert.equal(new URL(res.headers.get("location")!).searchParams.get("error"), "temporarily_unavailable");
  });

  it("MCP endpoint still answers with an RFC 9728 challenge", async () => {
    const { res } = await h.rpc(null, "initialize");
    assert.equal(res.status, 401);
    assert.match(res.headers.get("www-authenticate")!, /resource_metadata="https:\/\/op\.example\.test\/mcp-auth\/\.well-known\/oauth-protected-resource"/);
  });
});

describe("configured service", () => {
  const h = new Harness();
  before(() => h.start());
  after(() => h.stop());

  it("readiness is ready (deep probe reaches OpenProject)", async () => {
    const rz = await h.req("/mcp-auth/readyz?deep=1");
    assert.equal(rz.status, 200);
    assert.equal(((await rz.json()) as any).checks.openproject_reachable, true);
  });

  it("rejects unknown Host headers (DNS rebinding)", async () => {
    const res = await h.req("/mcp-auth/.well-known/oauth-authorization-server", { host: "evil.example" });
    assert.equal(res.status, 421);
  });

  it("serves discovery metadata at in-prefix and well-known insertion paths", async () => {
    for (const p of ["/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource/mcp/", "/mcp-auth/.well-known/oauth-protected-resource"]) {
      const j = (await (await h.req(p)).json()) as any;
      assert.equal(j.resource, `${PUBLIC}/mcp/`);
      assert.deepEqual(j.authorization_servers, [`${PUBLIC}/mcp-auth`]);
    }
    for (const p of ["/.well-known/oauth-authorization-server/mcp-auth", "/mcp-auth/.well-known/oauth-authorization-server"]) {
      const j = (await (await h.req(p)).json()) as any;
      assert.equal(j.issuer, `${PUBLIC}/mcp-auth`);
      assert.deepEqual(j.code_challenge_methods_supported, ["S256"]);
      assert.equal(j.token_endpoint, `${PUBLIC}/mcp-auth/token`);
      assert.ok(!j.grant_types_supported.includes("implicit"));
    }
  });

  it("registration validates redirect URIs", async () => {
    for (const bad of ["http://evil.example/cb", "javascript:alert(1)", "https://x.example/cb#frag", "notaurl"]) {
      const { res, json } = await h.register({ redirect_uris: [bad] });
      assert.equal(res.status, 400, bad);
      assert.equal(json.error, "invalid_redirect_uri");
    }
    const { res } = await h.register({ redirect_uris: ["https://claude.ai/api/mcp/auth_callback", "cursor://anysphere.cursor-retrieval/oauth/callback"] });
    assert.equal(res.status, 201);
  });

  it("full OAuth 2.1 + PKCE flow, then read-only tools via upstream token", async () => {
    const { tokens } = await h.fullLogin();
    assert.equal(tokens.token_type, "Bearer");
    assert.match(tokens.access_token, /^opmcp_at_/);
    assert.equal(tokens.scope, "openproject:read");

    const init = await h.rpc(tokens.access_token, "initialize", {
      protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" },
    });
    assert.equal(init.res.status, 200);
    assert.equal(init.json!.result.serverInfo.name, "openproject-mcp");

    const list = await h.rpc(tokens.access_token, "tools/list");
    const tools = list.json!.result.tools as any[];
    assert.deepEqual(tools.map((t) => t.name).sort(), [
      "get_current_user", "get_project", "get_work_package", "list_projects", "list_work_package_activities", "search_work_packages",
    ]);
    for (const t of tools) {
      assert.equal(t.annotations.readOnlyHint, true, t.name);
      assert.equal(t.annotations.destructiveHint, false, t.name);
    }

    h.state.apiCalls.length = 0;
    const me = await h.rpc(tokens.access_token, "tools/call", { name: "get_current_user", arguments: {} });
    assert.equal(me.json!.result.structuredContent.login, "alice");

    const wp = await h.rpc(tokens.access_token, "tools/call", {
      name: "search_work_packages", arguments: { project: "demo", query: "login", assignee: "me" },
    });
    const sc = wp.json!.result.structuredContent;
    assert.equal(sc.items[0].subject, "Fix login");
    assert.equal(sc.items[0].status, "New");
    const call = h.state.apiCalls.at(-1)!;
    assert.equal(call.path, "/api/v3/projects/demo/work_packages");
    const filters = JSON.parse(call.query.get("filters")!);
    assert.deepEqual(filters, [
      { status: { operator: "o", values: [] } },
      { assignee: { operator: "=", values: ["me"] } },
      { subjectOrId: { operator: "**", values: ["login"] } },
    ]);

    const det = await h.rpc(tokens.access_token, "tools/call", { name: "get_work_package", arguments: { id: 7 } });
    assert.equal(det.json!.result.structuredContent.description, "Steps...");
    const act = await h.rpc(tokens.access_token, "tools/call", { name: "list_work_package_activities", arguments: { id: 7 } });
    assert.equal(act.json!.result.structuredContent.items[0].comment, "hi");
    const prj = await h.rpc(tokens.access_token, "tools/call", { name: "list_projects", arguments: { search: "de" } });
    assert.equal(prj.json!.result.structuredContent.items[0].identifier, "demo");

    // No token passthrough: upstream only ever sees upstream-issued tokens, and only GETs.
    for (const c of h.state.apiCalls) {
      assert.equal(c.method, "GET");
      assert.ok(!c.auth.includes("opmcp_"), "MCP token leaked upstream");
      assert.match(c.auth, /^Bearer up_at_/);
    }

    // Upstream tokens are encrypted at rest.
    const g = h.store.getGrant("42")!;
    assert.ok(!g.refresh_sealed.includes("up_rt_"));
    assert.match(g.refresh_sealed, /^v1\./);
    // Logs never contain tokens.
    assert.ok(!h.logs.some((l) => /opmcp_at_|opmcp_rt_|up_at_|up_rt_|opmcp_ac_/.test(l)));
  });

  it("rejects bad PKCE verifier and authorization code replay", async () => {
    const { json: client } = await h.register();
    const flow = await h.authorize(client.client_id);
    const code = new URL(flow.location!).searchParams.get("code")!;
    const base = { grant_type: "authorization_code", code, client_id: client.client_id, redirect_uri: "http://127.0.0.1:51234/callback" };
    const bad = await h.token({ ...base, code_verifier: b64url(randomBytes(32)) });
    assert.equal(bad.json.error, "invalid_grant");
    // code is single-use even after a failed attempt
    const replay = await h.token({ ...base, code_verifier: flow.verifier });
    assert.equal(replay.json.error, "invalid_grant");
  });

  it("client redirect carries iss and original state", async () => {
    const { json: client } = await h.register();
    const flow = await h.authorize(client.client_id);
    const loc = new URL(flow.location!);
    assert.equal(loc.searchParams.get("iss"), `${PUBLIC}/mcp-auth`);
    assert.equal(loc.searchParams.get("state"), "client-state-1");
    assert.equal(loc.port, "51234"); // loopback port flexibility
  });

  it("denied consent returns access_denied; missing CSRF cookie is refused", async () => {
    const { json: client } = await h.register();
    const deny = await h.authorize(client.client_id, { decision: "deny" });
    assert.equal(new URL(deny.location!).searchParams.get("error"), "access_denied");
    const nocookie = await h.authorize(client.client_id, { dropCookie: true });
    assert.equal(nocookie.status, 403);
  });

  it("rejects redirect_uri that was not registered", async () => {
    const { json: client } = await h.register();
    const q = new URLSearchParams({
      response_type: "code", client_id: client.client_id, redirect_uri: "https://evil.example/cb",
      code_challenge: "a".repeat(43), code_challenge_method: "S256",
    });
    const res = await h.req(`/mcp-auth/authorize?${q}`);
    assert.equal(res.status, 400);
    assert.equal(res.headers.get("location"), null);
  });

  it("refresh tokens rotate; reuse revokes the family", async () => {
    const { client, tokens } = await h.fullLogin();
    const r1 = await h.token({ grant_type: "refresh_token", refresh_token: tokens.refresh_token, client_id: client.client_id });
    assert.equal(r1.res.status, 200);
    assert.notEqual(r1.json.refresh_token, tokens.refresh_token);
    const reuse = await h.token({ grant_type: "refresh_token", refresh_token: tokens.refresh_token, client_id: client.client_id });
    assert.equal(reuse.json.error, "invalid_grant");
    const after = await h.rpc(r1.json.access_token, "tools/list");
    assert.equal(after.res.status, 401);
  });

  it("refresh token is bound to its client", async () => {
    const { tokens } = await h.fullLogin();
    const { json: other } = await h.register();
    const r = await h.token({ grant_type: "refresh_token", refresh_token: tokens.refresh_token, client_id: other.client_id });
    assert.equal(r.json.error, "invalid_grant");
  });

  it("refreshes expired upstream access token transparently", async () => {
    const { tokens } = await h.fullLogin();
    const g = h.store.getGrant("42")!;
    h.store.upsertGrant({ ...g, access_expires_at: 1 });
    h.state.tokenCalls.length = 0;
    const me = await h.rpc(tokens.access_token, "tools/call", { name: "get_current_user", arguments: {} });
    assert.equal(me.json!.result.structuredContent.id, 42);
    assert.equal(h.state.tokenCalls.length, 1);
    assert.equal(h.state.tokenCalls[0]!.get("grant_type"), "refresh_token");
  });

  it("dead upstream refresh token revokes MCP tokens so the client re-authorizes", async () => {
    const { tokens } = await h.fullLogin();
    const g = h.store.getGrant("42")!;
    h.store.upsertGrant({ ...g, access_expires_at: 1 });
    h.state.failRefresh = true;
    try {
      const r = await h.rpc(tokens.access_token, "tools/call", { name: "get_current_user", arguments: {} });
      assert.equal(r.json!.result.isError, true);
      const next = await h.rpc(tokens.access_token, "tools/list");
      assert.equal(next.res.status, 401);
      assert.match(next.res.headers.get("www-authenticate")!, /invalid_token/);
    } finally {
      h.state.failRefresh = false;
    }
  });

  it("revocation endpoint invalidates access tokens", async () => {
    const { client, tokens } = await h.fullLogin();
    const res = await h.req("/mcp-auth/revoke", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ token: tokens.access_token, client_id: client.client_id }).toString(),
    });
    assert.equal(res.status, 200);
    assert.equal((await h.rpc(tokens.access_token, "tools/list")).res.status, 401);
  });

  it("MCP endpoint works without trailing slash and rejects GET/garbage tokens", async () => {
    const { tokens } = await h.fullLogin();
    const r = await h.rpc(tokens.access_token, "tools/list", {}, "/mcp");
    assert.equal(r.res.status, 200);
    const get = await h.req("/mcp/", { headers: { authorization: `Bearer ${tokens.access_token}` } });
    assert.equal(get.status, 405);
    const bad = await h.rpc("opmcp_at_nope", "tools/list");
    assert.equal(bad.res.status, 401);
  });

  it("does not expose anything outside MCP/auth paths", async () => {
    assert.equal((await h.req("/")).status, 404);
    assert.equal((await h.req("/login")).status, 404);
    assert.equal((await h.req("/oauth/authorize")).status, 404);
  });
});

describe("ChatGPT connector flow (production paths, cross-origin redirect_uri)", () => {
  const h = new Harness();
  const CHATGPT_REDIRECT = "https://chatgpt.com/connector_platform_oauth_redirect";
  before(() => h.start({ MCP_PATH: "/custom-mcp", AUTH_PATH: "/custom-mcp-auth" }));
  after(() => h.stop());

  const chatgptAuthorize = (clientId: string, extra: Parameters<Harness["authorize"]>[1] = {}) =>
    h.authorize(clientId, {
      redirect: CHATGPT_REDIRECT,
      state: "oauth_s_6b091a7f89d48191a5e2a32b48c4c744",
      resource: `${PUBLIC}/custom-mcp/`,
      extraQuery: { ui_locales: "zh-TW" },
      ...extra,
    });

  it("completes register -> consent -> OpenProject login -> callback -> chatgpt.com -> token -> tools", async () => {
    const { res: reg, json: client } = await h.register({ client_name: "ChatGPT", redirect_uris: [CHATGPT_REDIRECT] });
    assert.equal(reg.status, 201);

    const flow = await chatgptAuthorize(client.client_id, { prefetchCallback: true });
    const back = new URL(flow.location!);
    assert.equal(back.origin + back.pathname, CHATGPT_REDIRECT);
    assert.equal(back.searchParams.get("state"), "oauth_s_6b091a7f89d48191a5e2a32b48c4c744");
    assert.equal(back.searchParams.get("iss"), `${PUBLIC}/custom-mcp-auth`);
    const code = back.searchParams.get("code");
    assert.match(code ?? "", /^opmcp_ac_/);

    // Callback state is single use: a back-button retry / duplicate hit must not mint a second code.
    const again = await h.req(flow.callbackPath!, { headers: { cookie: flow.cookie } });
    assert.equal(again.status, 400);
    assert.doesNotMatch(await again.text(), /opmcp_ac_/);

    // PKCE is still enforced at the token endpoint.
    const wrong = await h.token({
      grant_type: "authorization_code", code: code!, code_verifier: b64url(randomBytes(32)),
      client_id: client.client_id, redirect_uri: CHATGPT_REDIRECT, resource: `${PUBLIC}/custom-mcp/`,
    });
    assert.equal(wrong.json.error, "invalid_grant");

    const flow2 = await chatgptAuthorize(client.client_id);
    const code2 = new URL(flow2.location!).searchParams.get("code")!;
    const tok = await h.token({
      grant_type: "authorization_code", code: code2, code_verifier: flow2.verifier,
      client_id: client.client_id, redirect_uri: CHATGPT_REDIRECT, resource: `${PUBLIC}/custom-mcp/`,
    });
    assert.equal(tok.res.status, 200, JSON.stringify(tok.json));
    assert.match(tok.json.access_token, /^opmcp_at_/);

    const list = await h.rpc(tok.json.access_token, "tools/list");
    assert.equal(list.res.status, 200);
    assert.ok((list.json!.result.tools as any[]).some((t) => t.name === "search_work_packages"));
  });

  it("supports a confidential (client_secret_post) ChatGPT registration", async () => {
    const { json: client } = await h.register({
      client_name: "ChatGPT", redirect_uris: [CHATGPT_REDIRECT], token_endpoint_auth_method: "client_secret_post",
    });
    const flow = await chatgptAuthorize(client.client_id);
    const code = new URL(flow.location!).searchParams.get("code")!;
    const noSecret = await h.token({ grant_type: "authorization_code", code, code_verifier: flow.verifier, client_id: client.client_id });
    assert.equal(noSecret.json.error, "invalid_client");
    const flow2 = await chatgptAuthorize(client.client_id);
    const tok = await h.token({
      grant_type: "authorization_code", code: new URL(flow2.location!).searchParams.get("code")!, code_verifier: flow2.verifier,
      client_id: client.client_id, client_secret: client.client_secret, redirect_uri: CHATGPT_REDIRECT,
    });
    assert.equal(tok.res.status, 200, JSON.stringify(tok.json));
  });

  it("returns denial and upstream errors to chatgpt.com without a cross-origin 3xx", async () => {
    const { json: client } = await h.register({ client_name: "ChatGPT", redirect_uris: [CHATGPT_REDIRECT] });
    const deny = new URL((await chatgptAuthorize(client.client_id, { decision: "deny" })).location!);
    assert.equal(deny.origin + deny.pathname, CHATGPT_REDIRECT);
    assert.equal(deny.searchParams.get("error"), "access_denied");
    assert.equal(deny.searchParams.get("code"), null);
    const upErr = new URL((await chatgptAuthorize(client.client_id, { upstreamError: "access_denied" })).location!);
    assert.equal(upErr.searchParams.get("error"), "access_denied");
    assert.equal(upErr.searchParams.get("state"), "oauth_s_6b091a7f89d48191a5e2a32b48c4c744");
  });

  it("still rejects a redirect_uri that differs from the registered ChatGPT URI", async () => {
    const { json: client } = await h.register({ client_name: "ChatGPT", redirect_uris: [CHATGPT_REDIRECT] });
    for (const bad of ["https://chatgpt.com/other", "https://evil.example/connector_platform_oauth_redirect"]) {
      const q = new URLSearchParams({
        response_type: "code", client_id: client.client_id, redirect_uri: bad,
        code_challenge: "a".repeat(43), code_challenge_method: "S256", state: "s",
      });
      const res = await h.req(`/custom-mcp-auth/authorize?${q}`);
      assert.equal(res.status, 400);
      assert.equal(res.headers.get("location"), null);
    }
  });

  it("rejects a resource other than the custom MCP endpoint", async () => {
    const { json: client } = await h.register({ client_name: "ChatGPT", redirect_uris: [CHATGPT_REDIRECT] });
    const q = new URLSearchParams({
      response_type: "code", client_id: client.client_id, redirect_uri: CHATGPT_REDIRECT, state: "s",
      code_challenge: "a".repeat(43), code_challenge_method: "S256", resource: `${PUBLIC}/mcp/`,
    });
    const res = await h.req(`/custom-mcp-auth/authorize?${q}`);
    assert.equal(new URL(res.headers.get("location")!).searchParams.get("error"), "invalid_target");
  });

  it("leaves OpenProject's native /mcp routes alone", async () => {
    for (const p of ["/mcp", "/mcp/", "/.well-known/oauth-protected-resource/mcp", "/mcp-auth/authorize"]) {
      assert.equal((await h.req(p)).status, 404, p);
    }
  });
});
