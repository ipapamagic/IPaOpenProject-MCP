import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { after, before, describe, it } from "node:test";
import { ConfigError, loadConfig } from "../src/config.js";
import { b64url, Harness, HOST, KEY, PUBLIC, READ_TOOLS } from "./harness.js";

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
    // A read-only grant exposes only GET-backed tools (write tools are not even listed).
    assert.deepEqual(tools.map((t) => t.name).sort(), READ_TOOLS);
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
