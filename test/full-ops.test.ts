import assert from "node:assert/strict";
import { after, before, beforeEach, describe, it } from "node:test";
import { normalizeApiPath, sanitize, writePolicy } from "../src/api-tools.js";
import { ConfigError, loadConfig } from "../src/config.js";
import { freshWps, Harness, KEY, PROJECT_UPDATED, PUBLIC, READ_TOOLS, WRITE_TOOLS } from "./harness.js";

const PROD = { MCP_PATH: "/custom-mcp", AUTH_PATH: "/custom-mcp-auth" };
const WRITE = "openproject:read openproject:write";
const SECRET_BODY = "news-body-PII-c0ffee";

async function writeLogin(h: Harness) {
  return (await h.fullLogin({ scope: WRITE, allowWrite: true })).tokens;
}
const schemaOf = async (h: Harness, at: string, name: string) =>
  ((await h.rpc(at, "tools/list")).json!.result.tools as any[]).find((t) => t.name === name);

describe("generic API path policy (unit)", () => {
  const cfg = (env: Record<string, string> = {}) => loadConfig({ PUBLIC_BASE_URL: PUBLIC, OPENPROJECT_BASE_URL: PUBLIC, TOKEN_ENCRYPTION_KEY: KEY, ...env });

  it("normalizes paths and rejects traversal, hosts, queries and encoded characters", () => {
    assert.deepEqual(normalizeApiPath("/api/v3/work_packages/7/"), { path: "/work_packages/7", segments: ["work_packages", "7"] });
    assert.equal(normalizeApiPath("versions/4").path, "/versions/4");
    for (const bad of [
      "/api/v3/../oauth/token", "/api/v3/./x", "https://evil.example/api/v3/x", "//evil.example/x", "work_packages?offset=1",
      "work_packages#x", "%2e%2e/oauth", "a\\b", "a b", "/api/v3", "/", "", "a//b", "/a/b/c/d/e/f/g/h/i",
    ]) {
      assert.throws(() => normalizeApiPath(bad), /path must/, bad);
    }
  });

  it("requires confirm for broad targets and refuses admin, project/user deletes and collection deletes", () => {
    const def = cfg();
    const pol = (c: ReturnType<typeof cfg>, m: "POST" | "PATCH" | "DELETE", p: string, body?: Record<string, unknown>) => {
      const n = normalizeApiPath(p);
      return writePolicy(c, m, n.path, n.segments, body).confirm;
    };
    assert.equal(pol(def, "POST", "/api/v3/news", {}), null);
    assert.equal(pol(def, "POST", "/api/v3/projects/demo/work_packages", {}), null);
    assert.equal(pol(def, "PATCH", "/api/v3/projects/demo", {}), "PATCH /api/v3/projects/demo");
    assert.equal(pol(def, "POST", "/api/v3/projects", {}), "POST /api/v3/projects");
    assert.equal(pol(def, "POST", "/api/v3/memberships", {}), "POST /api/v3/memberships");
    assert.equal(pol(def, "POST", "/api/v3/notifications/read_ian", {}), "POST /api/v3/notifications/read_ian");
    assert.equal(pol(def, "POST", "/api/v3/notifications/5/read_ian", {}), null);
    assert.throws(() => pol(def, "POST", "/api/v3/users", {}), /administration/);
    assert.throws(() => pol(def, "PATCH", "/api/v3/work_packages/7", { subject: "x" }), /lockVersion/);
    assert.throws(() => pol(def, "DELETE", "/api/v3/relations/9"), /deletes are disabled/);

    const destr = cfg({ ENABLE_DESTRUCTIVE_TOOLS: "true" });
    assert.equal(pol(destr, "DELETE", "/api/v3/relations/9"), "DELETE /api/v3/relations/9");
    assert.throws(() => pol(destr, "DELETE", "/api/v3/work_packages"), /numeric id/);
    assert.throws(() => pol(destr, "DELETE", "/api/v3/projects/1"), /not offered/);
    assert.throws(() => pol(destr, "DELETE", "/api/v3/memberships/30"), /remove_project_member/);
    assert.throws(() => pol(destr, "DELETE", "/api/v3/relations/9", {}), /no body/);

    const admin = cfg({ ENABLE_DESTRUCTIVE_TOOLS: "true", ENABLE_ADMIN_API_PATHS: "true" });
    assert.equal(pol(admin, "POST", "/api/v3/users", {}), "POST /api/v3/users");
    assert.throws(() => pol(admin, "DELETE", "/api/v3/users/55"), /not offered/);
  });

  it("strips signed query strings from URLs", () => {
    const out = sanitize({ a: { href: "https://s3.example/f?X-Amz-Signature=S&X-Amz-Credential=C" }, b: "https://x.example/p?page=2", c: ["plain"] }) as any;
    assert.equal(out.a.href, "https://s3.example/f?[signed query removed]");
    assert.equal(out.b, "https://x.example/p?page=2");
    assert.deepEqual(out.c, ["plain"]);
  });

  it("upstream OAuth scope must include api_v3 (full API v3 rights, bounded by the user's permissions)", () => {
    assert.equal(cfg().upstreamScope, "api_v3");
    assert.throws(() => cfg({ OPENPROJECT_OAUTH_SCOPE: "bcf_v2_1" }), ConfigError);
    assert.equal(cfg({ OPENPROJECT_OAUTH_SCOPE: "api_v3 bcf_v2_1" }).upstreamScope, "api_v3 bcf_v2_1");
  });
});

describe("full operations: projects, notifications and the generic API tools", () => {
  const h = new Harness();
  let at = "";
  let ro = "";
  before(async () => {
    await h.start(PROD);
    at = (await writeLogin(h)).access_token;
    ro = (await h.fullLogin()).tokens.access_token;
  });
  after(() => h.stop());
  beforeEach(() => {
    h.state.apiCalls.length = 0;
    h.state.wps = freshWps();
  });
  const lastMutation = () => h.mutations().at(-1)!;

  it("lists the generic tools with strict schemas; DELETE is not offered while deletes are disabled", async () => {
    const w = await schemaOf(h, at, "openproject_api_write");
    assert.equal(w.inputSchema.additionalProperties, false);
    assert.deepEqual(w.inputSchema.properties.method.enum, ["POST", "PATCH"]);
    assert.equal(w.annotations.destructiveHint, true);
    const g = await schemaOf(h, ro, "openproject_api_get");
    assert.equal(g.annotations.readOnlyHint, true);
    assert.equal(await schemaOf(h, ro, "openproject_api_write"), undefined);
  });

  it("list_notifications filters unread and maps resources", async () => {
    const r = await h.tool(ro, "list_notifications", { project: "demo" });
    assert.equal(r.isError, false, r.text);
    assert.deepEqual(r.sc.items[0], {
      id: 600, reason: "mentioned", read: false, createdAt: null, updatedAt: null,
      project: { id: 1, name: "Demo" }, actor: { id: 55, name: "Bob" }, resource: { id: 7, name: "Fix login" }, resourceType: "work_packages",
    });
    const q = h.state.apiCalls.find((c) => c.path === "/api/v3/notifications")!.query;
    assert.deepEqual(JSON.parse(q.get("filters")!), [{ readIAN: { operator: "=", values: ["f"] } }, { project: { operator: "=", values: ["1"] } }]);
  });

  it("set_notification_read marks read/unread with the user's token; 404 is surfaced", async () => {
    assert.equal((await h.tool(at, "set_notification_read", { notificationId: 600 })).isError, false);
    assert.equal(lastMutation().path, "/api/v3/notifications/600/read_ian");
    assert.match(lastMutation().auth, /^Bearer up_at_/);
    await h.tool(at, "set_notification_read", { notificationId: 600, read: false });
    assert.equal(lastMutation().path, "/api/v3/notifications/600/unread_ian");
    const nf = await h.tool(at, "set_notification_read", { notificationId: 601 });
    assert.equal(nf.isError, true);
    assert.match(nf.text, /HTTP 404/);
  });

  it("create_project resolves the parent and surfaces OpenProject's permission denial", async () => {
    const r = await h.tool(at, "create_project", { name: "New", identifier: "new-project", parent: "demo", public: false, description: "d" });
    assert.equal(r.isError, false, r.text);
    assert.equal(r.sc.identifier, "new-project");
    const body = JSON.parse(lastMutation().body);
    assert.deepEqual(body, { name: "New", identifier: "new-project", description: { raw: "d" }, public: false, _links: { parent: { href: "/api/v3/projects/1" } } });
    const denied = await h.tool(at, "create_project", { name: "forbidden" });
    assert.equal(denied.isError, true);
    assert.match(denied.text, /denied this action for your account \(HTTP 403\)/);
    const bad = await h.tool(at, "create_project", { name: "x", identifier: "Bad Id" });
    assert.equal(bad.isError, true);
  });

  it("update_project enforces the updatedAt precondition before PATCHing", async () => {
    const stale = await h.tool(at, "update_project", { project: "demo", expectedUpdatedAt: "2020-01-01T00:00:00Z", name: "Renamed" });
    assert.match(stale.text, /^Conflict/);
    assert.equal(h.mutations().length, 0);
    const r = await h.tool(at, "update_project", { project: "demo", expectedUpdatedAt: PROJECT_UPDATED, name: "Renamed", status: "at_risk" });
    assert.equal(r.isError, false, r.text);
    assert.equal(lastMutation().method, "PATCH");
    assert.equal(lastMutation().path, "/api/v3/projects/1");
    assert.deepEqual(JSON.parse(lastMutation().body), { name: "Renamed", _links: { status: { href: "/api/v3/project_statuses/at_risk" } } });
    const denied = await h.tool(at, "update_project", { project: "secret", expectedUpdatedAt: PROJECT_UPDATED, name: "x" });
    assert.match(denied.text, /HTTP 403/);
  });

  it("openproject_api_get reads arbitrary API v3 resources with GET only and strips signed URLs (read-only token)", async () => {
    const r = await h.tool(ro, "openproject_api_get", { path: "/api/v3/news", query: { pageSize: "5" } });
    assert.equal(r.isError, false, r.text);
    assert.equal(r.sc.path, "/api/v3/news");
    assert.equal(r.sc.data._embedded.elements[0].title, "Release");
    assert.equal(h.state.apiCalls.at(-1)!.query.get("pageSize"), "5");
    const att = await h.tool(ro, "openproject_api_get", { path: "attachments/11" });
    assert.doesNotMatch(att.text, /SECRET|X-Amz/);
    for (const c of h.state.apiCalls) assert.equal(c.method, "GET");
  });

  it("openproject_api_get rejects unsafe paths before any upstream call", async () => {
    for (const path of ["/api/v3/../oauth/token", "https://evil.example/api/v3/users", "work_packages?x=1", "/api/v3/attachments/11/content"]) {
      const r = await h.tool(ro, "openproject_api_get", { path });
      assert.equal(r.isError, true, path);
    }
    const extra = await h.tool(ro, "openproject_api_get", { path: "news", method: "DELETE" });
    assert.equal(extra.isError, true, "unknown keys are rejected");
    assert.equal(h.state.apiCalls.length, 0);
  });

  it("openproject_api_write performs a POST as the user, with notify, and audits field names only", async () => {
    h.logs.length = 0;
    const r = await h.tool(at, "openproject_api_write", {
      method: "POST", path: "/api/v3/news", notify: false,
      body: { title: "Hello", summary: SECRET_BODY, _links: { project: { href: "/api/v3/projects/1" } } },
    });
    assert.equal(r.isError, false, r.text);
    assert.equal(r.sc.data.id, 2);
    const c = lastMutation();
    assert.equal(c.method, "POST");
    assert.equal(c.path, "/api/v3/news");
    assert.equal(c.query.get("notify"), "false");
    assert.match(c.auth, /^Bearer up_at_/);
    assert.equal(JSON.parse(c.body).summary, SECRET_BODY);
    const audit = h.logs.map((l) => JSON.parse(l)).filter((l) => l.msg === "audit");
    assert.deepEqual(audit.map((a) => [a.tool, a.outcome]), [["openproject_api_write", "ok"]]);
    assert.deepEqual(audit[0].target, { method: "POST", path: "/api/v3/news" });
    assert.deepEqual(audit[0].fields, ["title", "summary", "_links.project"]);
    assert.ok(!h.logs.some((l) => l.includes(SECRET_BODY)));
  });

  it("openproject_api_write surfaces OpenProject permission denials verbatim", async () => {
    const r = await h.tool(at, "openproject_api_write", { method: "POST", path: "/api/v3/projects/secret/work_packages", body: { subject: "x" } });
    assert.equal(r.isError, true);
    assert.match(r.text, /denied this action for your account \(HTTP 403\)/);
  });

  it("openproject_api_write: work package PATCH needs lockVersion; stale lockVersion conflicts", async () => {
    const noLock = await h.tool(at, "openproject_api_write", { method: "PATCH", path: "/api/v3/work_packages/7", body: { subject: "x" } });
    assert.match(noLock.text, /lockVersion/);
    assert.equal(h.mutations().length, 0);
    const stale = await h.tool(at, "openproject_api_write", { method: "PATCH", path: "/api/v3/work_packages/7", body: { lockVersion: 1, subject: "x" } });
    assert.match(stale.text, /^Conflict/);
    const ok = await h.tool(at, "openproject_api_write", { method: "PATCH", path: "work_packages/7", body: { lockVersion: 3, subject: "Renamed" } });
    assert.equal(ok.isError, false, ok.text);
    assert.equal(h.state.wps.get(7)!.subject, "Renamed");
  });

  it("openproject_api_write requires the exact confirm phrase for project archive/update", async () => {
    const no = await h.tool(at, "openproject_api_write", { method: "PATCH", path: "/api/v3/projects/demo", body: { active: false } });
    assert.match(no.text, /confirm to exactly "PATCH \/api\/v3\/projects\/demo"/);
    const wrong = await h.tool(at, "openproject_api_write", { method: "PATCH", path: "/api/v3/projects/demo", body: { active: false }, confirm: "PATCH /api/v3/projects/1" });
    assert.equal(wrong.isError, true);
    assert.equal(h.mutations().length, 0);
    const yes = await h.tool(at, "openproject_api_write", { method: "PATCH", path: "/api/v3/projects/demo", body: { active: false }, confirm: "PATCH /api/v3/projects/demo" });
    assert.equal(yes.isError, false, yes.text);
    assert.equal(yes.sc.data.active, false);
  });

  it("openproject_api_write refuses admin paths, DELETE (disabled) and oversized bodies without calling upstream", async () => {
    const admin = await h.tool(at, "openproject_api_write", { method: "POST", path: "/api/v3/users", body: { login: "x" }, confirm: "POST /api/v3/users" });
    assert.match(admin.text, /administration/);
    const del = await h.tool(at, "openproject_api_write", { method: "DELETE", path: "/api/v3/relations/90", confirm: "DELETE /api/v3/relations/90" });
    assert.equal(del.isError, true);
    const big = await h.tool(at, "openproject_api_write", { method: "POST", path: "/api/v3/news", body: { title: "x".repeat(300 * 1024) } });
    assert.match(big.text, /body exceeds/);
    assert.equal(h.mutations().length, 0);
  });

  it("a read-only token cannot call the write tools added here", async () => {
    for (const [name, args] of [
      ["openproject_api_write", { method: "POST", path: "/api/v3/news", body: {} }],
      ["create_project", { name: "x" }],
      ["set_notification_read", { notificationId: 600 }],
    ] as const) {
      const r = await h.tool(ro, name, args as Record<string, unknown>);
      assert.equal(r.isError, true, name);
    }
    assert.equal(h.mutations().length, 0);
  });
});

describe("generic API tools with deletes and admin paths enabled", () => {
  const h = new Harness();
  let at = "";
  before(async () => {
    await h.start({ ...PROD, ENABLE_DESTRUCTIVE_TOOLS: "true", ENABLE_ADMIN_API_PATHS: "true" });
    at = (await writeLogin(h)).access_token;
  });
  after(() => h.stop());
  beforeEach(() => (h.state.apiCalls.length = 0));

  it("DELETE needs confirm, targets a single resource, and never deletes projects or memberships", async () => {
    const w = await schemaOf(h, at, "openproject_api_write");
    assert.deepEqual(w.inputSchema.properties.method.enum, ["POST", "PATCH", "DELETE"]);
    const no = await h.tool(at, "openproject_api_write", { method: "DELETE", path: "/api/v3/relations/90" });
    assert.match(no.text, /confirm to exactly "DELETE \/api\/v3\/relations\/90"/);
    for (const path of ["/api/v3/projects/1", "/api/v3/work_packages", "/api/v3/memberships/30", "/api/v3/users/55"]) {
      const r = await h.tool(at, "openproject_api_write", { method: "DELETE", path, confirm: `DELETE ${path}` });
      assert.equal(r.isError, true, path);
    }
    assert.equal(h.mutations().length, 0);
    const yes = await h.tool(at, "openproject_api_write", { method: "DELETE", path: "/api/v3/relations/90", confirm: "DELETE /api/v3/relations/90" });
    assert.equal(yes.isError, false, yes.text);
    assert.equal(h.mutations().at(-1)!.method, "DELETE");
    assert.equal(h.mutations().at(-1)!.path, "/api/v3/relations/90");
  });

  it("admin paths need confirm and are still decided by OpenProject", async () => {
    const no = await h.tool(at, "openproject_api_write", { method: "POST", path: "/api/v3/users", body: { login: "bob" } });
    assert.match(no.text, /confirm/);
    assert.equal(h.mutations().length, 0);
    const r = await h.tool(at, "openproject_api_write", { method: "POST", path: "/api/v3/users", body: { login: "bob" }, confirm: "POST /api/v3/users" });
    assert.equal(r.isError, true, "mock OpenProject answers 404 for a non-admin user");
    assert.equal(h.mutations().at(-1)!.path, "/api/v3/users");
  });
});

describe("generic API tools disabled (ENABLE_GENERIC_API_TOOLS=false)", () => {
  const h = new Harness();
  before(() => h.start({ ...PROD, ENABLE_GENERIC_API_TOOLS: "false" }));
  after(() => h.stop());

  it("lists neither generic tool, keeps the dedicated ones", async () => {
    const at = (await writeLogin(h)).access_token;
    const names = ((await h.rpc(at, "tools/list")).json!.result.tools as any[]).map((t) => t.name).sort();
    const expected = [...READ_TOOLS, ...WRITE_TOOLS].filter((n) => !n.startsWith("openproject_api_")).sort();
    assert.deepEqual(names, expected);
  });
});
