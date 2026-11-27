import assert from "node:assert/strict";
import { after, before, beforeEach, describe, it } from "node:test";
import { GENERIC_WRITE_ALLOWLIST, normalizeApiPath, sanitize, writePolicy } from "../src/api-tools.js";
import { ConfigError, loadConfig } from "../src/config.js";
import { canonicalJson, ConfirmTokenStore } from "../src/confirm.js";
import { hashToken } from "../src/crypto.js";
import { freshWps, GENERIC_READ_TOOLS, GENERIC_WRITE_TOOLS, Harness, KEY, PROJECT_UPDATED, PUBLIC, READ_TOOLS, WRITE_TOOLS } from "./harness.js";

const PROD = { MCP_PATH: "/custom-mcp", AUTH_PATH: "/custom-mcp-auth" };
const GENERIC = { ...PROD, ENABLE_GENERIC_API_TOOLS: "true", WRITE_RATE_LIMIT_PER_MINUTE: "1000" };
const WRITE = "openproject:read openproject:write";
const SECRET_BODY = "news-body-PII-c0ffee";
const REFUSED = /confirm_token is invalid, expired, already used, or was issued for a different request/;

/** Administration / global resources that must never be writable through the generic tool. */
const ADMIN_TARGETS: Array<["POST" | "PATCH" | "DELETE", string]> = [
  ["POST", "/api/v3/storages"], ["PATCH", "/api/v3/storages/1"], ["DELETE", "/api/v3/storages/1"],
  ["POST", "/api/v3/storages/1/oauth_client_credentials"],
  ["POST", "/api/v3/project_storages"], ["PATCH", "/api/v3/project_storages/1"], ["DELETE", "/api/v3/project_storages/1"],
  ["PATCH", "/api/v3/days/week"], ["PATCH", "/api/v3/days/week/1"], ["POST", "/api/v3/days/non_working"], ["DELETE", "/api/v3/days/non_working/1"],
  ["PATCH", "/api/v3/working_days"], ["POST", "/api/v3/working_days"],
  ["POST", "/api/v3/custom_fields"], ["PATCH", "/api/v3/custom_fields/3"], ["DELETE", "/api/v3/custom_fields/3"], ["POST", "/api/v3/custom_options"],
  ["POST", "/api/v3/roles"], ["PATCH", "/api/v3/roles/3"], ["DELETE", "/api/v3/roles/3"],
  ["POST", "/api/v3/users"], ["PATCH", "/api/v3/users/55"], ["DELETE", "/api/v3/users/55"], ["POST", "/api/v3/users/55/lock"],
  ["POST", "/api/v3/groups"], ["PATCH", "/api/v3/groups/5"], ["POST", "/api/v3/placeholder_users"],
  ["POST", "/api/v3/backups"], ["POST", "/api/v3/oauth_applications"], ["PATCH", "/api/v3/configuration"],
  ["POST", "/api/v3/statuses"], ["POST", "/api/v3/types"], ["POST", "/api/v3/priorities"], ["POST", "/api/v3/principals"],
  ["DELETE", "/api/v3/projects/1"], ["DELETE", "/api/v3/projects/demo"], ["DELETE", "/api/v3/memberships/30"], ["DELETE", "/api/v3/work_packages"],
  ["POST", "/api/v3/workspaces"], ["PATCH", "/api/v3/portfolios/1"], ["PATCH", "/api/v3/programs/1"],
  ["POST", "/api/v3/projects/demo/storages"], ["PATCH", "/api/v3/work_packages/7/unknown"], ["POST", "/api/v3/projects/form/copy"],
];

/** Suffix / dotted-segment spellings that must never reach upstream (Rails would map users.json to users). */
const SUFFIX_TARGETS: Array<["POST" | "PATCH" | "DELETE", string]> = [
  ["POST", "/api/v3/users.json"], ["PATCH", "/api/v3/users/55.json"], ["DELETE", "/api/v3/users/55.json"],
  ["POST", "/api/v3/work_packages.json"], ["PATCH", "/api/v3/work_packages/7.json"], ["POST", "/api/v3/projects.json"],
  ["PATCH", "/api/v3/projects/demo.json"], ["POST", "/api/v3/projects/demo/copy.json"], ["POST", "/api/v3/memberships.json"],
  ["POST", "/api/v3/storages.json"], ["PATCH", "/api/v3/days/week.json"], ["DELETE", "/api/v3/relations/9.xml"],
];

async function writeLogin(h: Harness) {
  return (await h.fullLogin({ scope: WRITE, allowWrite: true })).tokens;
}
const schemaOf = async (h: Harness, at: string, name: string) =>
  ((await h.rpc(at, "tools/list")).json!.result.tools as any[]).find((t) => t.name === name);
const cfg = (env: Record<string, string> = {}) => loadConfig({ PUBLIC_BASE_URL: PUBLIC, OPENPROJECT_BASE_URL: PUBLIC, TOKEN_ENCRYPTION_KEY: KEY, ...env });

describe("generic API write allowlist (unit)", () => {
  const pol = (c: ReturnType<typeof cfg>, m: "POST" | "PATCH" | "DELETE", p: string, body?: Record<string, unknown>) => {
    const n = normalizeApiPath(p);
    return writePolicy(c, m, n.path, n.segments, body).impact;
  };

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

  it("refuses every administration/global resource (default deny), even with deletes enabled", () => {
    const destr = cfg({ ENABLE_DESTRUCTIVE_TOOLS: "true" });
    for (const [m, p] of ADMIN_TARGETS) {
      assert.throws(() => pol(destr, m, p, m === "DELETE" ? undefined : { name: "x", lockVersion: 1 }), /not on this MCP server's write allowlist/, `${m} ${p}`);
    }
  });

  it("the allowlist contains no administration collection at all", () => {
    const heads = new Set(GENERIC_WRITE_ALLOWLIST.map((r) => r.pattern.split("/")[0]));
    for (const banned of ["users", "groups", "placeholder_users", "roles", "storages", "project_storages", "custom_fields", "custom_options", "days", "working_days", "backups", "oauth_applications", "oauth_client_credentials", "configuration", "principals", "statuses", "types", "priorities"]) {
      assert.ok(!heads.has(banned), banned);
    }
    assert.deepEqual([...heads].sort(), ["activities", "attachments", "file_links", "memberships", "news", "notifications", "projects", "queries", "relations", "time_entries", "versions", "work_packages"]);
    for (const r of GENERIC_WRITE_ALLOWLIST) if (r.method === "DELETE") assert.equal(r.impact, "high", r.pattern);
  });

  it("classifies impact: work-package level is low, projects/copy/memberships/bulk/DELETE are high", () => {
    const def = cfg();
    assert.equal(pol(def, "POST", "/api/v3/news", {}), "low");
    assert.equal(pol(def, "POST", "/api/v3/projects/demo/work_packages", {}), "low");
    assert.equal(pol(def, "PATCH", "/api/v3/work_packages/7", { lockVersion: 1 }), "low");
    assert.equal(pol(def, "POST", "/api/v3/notifications/5/read_ian", {}), "low");
    assert.equal(pol(def, "POST", "/api/v3/projects/demo/copy/form", {}), "low");
    assert.equal(pol(def, "PATCH", "/api/v3/projects/demo", {}), "high");
    assert.equal(pol(def, "POST", "/api/v3/projects", {}), "high");
    assert.equal(pol(def, "POST", "/api/v3/projects/demo/copy", {}), "high");
    assert.equal(pol(def, "POST", "/api/v3/memberships", { _links: { project: { href: "/api/v3/projects/1" } } }), "high");
    assert.equal(pol(def, "PATCH", "/api/v3/memberships/30", {}), "high");
    assert.equal(pol(def, "POST", "/api/v3/notifications/read_ian", {}), "high");
    assert.throws(() => pol(def, "POST", "/api/v3/memberships", { _links: { principal: { href: "/api/v3/users/55" } } }), /must name its project/);
    assert.throws(() => pol(def, "PATCH", "/api/v3/work_packages/7", { subject: "x" }), /lockVersion/);
    assert.throws(() => pol(def, "PATCH", "/api/v3/versions/4", { sharing: "system" }), /system-wide/);
    assert.throws(() => pol(def, "DELETE", "/api/v3/relations/9"), /deletes are disabled/);
    const destr = cfg({ ENABLE_DESTRUCTIVE_TOOLS: "true" });
    assert.equal(pol(destr, "DELETE", "/api/v3/relations/9"), "high");
    assert.throws(() => pol(destr, "DELETE", "/api/v3/relations/9", {}), /no body/);
  });

  it("refuses format suffixes and dotted segments (users.json, 7.json, ...) on every write path", () => {
    const destr = cfg({ ENABLE_DESTRUCTIVE_TOOLS: "true" });
    for (const [m, p] of SUFFIX_TARGETS) {
      assert.throws(() => pol(destr, m, p, m === "DELETE" ? undefined : { lockVersion: 1 }), /format suffix/, `${m} ${p}`);
    }
  });

  it("visibility changes escalate otherwise low-impact targets to two-phase", () => {
    const def = cfg();
    assert.equal(pol(def, "POST", "/api/v3/versions", { name: "v" }), "low");
    assert.equal(pol(def, "POST", "/api/v3/versions", { name: "v", sharing: "none" }), "low");
    assert.equal(pol(def, "POST", "/api/v3/versions", { name: "v", sharing: "tree" }), "high");
    assert.equal(pol(def, "PATCH", "/api/v3/versions/4", { name: "v" }), "low");
    assert.equal(pol(def, "PATCH", "/api/v3/versions/4", { sharing: "none" }), "high");
    assert.equal(pol(def, "POST", "/api/v3/queries", { name: "q" }), "low");
    assert.equal(pol(def, "POST", "/api/v3/queries", { name: "q", public: true }), "high");
    assert.equal(pol(def, "PATCH", "/api/v3/queries/3", { public: false }), "high");
    assert.equal(pol(def, "PATCH", "/api/v3/projects/demo", { public: true }), "high");
  });

  it("config: generic tools default off; admin paths can no longer be enabled; token TTL bounded", () => {
    assert.equal(cfg().enableGenericApiTools, false);
    assert.equal(cfg({ ENABLE_GENERIC_API_TOOLS: "true" }).enableGenericApiTools, true);
    assert.throws(() => cfg({ ENABLE_ADMIN_API_PATHS: "true" }), ConfigError);
    assert.doesNotThrow(() => cfg({ ENABLE_ADMIN_API_PATHS: "false" }));
    assert.equal(cfg().confirmTokenTtlSec, 300);
    assert.throws(() => cfg({ CONFIRM_TOKEN_TTL_SECONDS: "5" }), ConfigError);
    assert.throws(() => cfg({ CONFIRM_TOKEN_TTL_SECONDS: "7200" }), ConfigError);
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

describe("ConfirmTokenStore (unit)", () => {
  const binding = { userId: "42", tool: "create_project", method: "POST", path: "/projects", body: { a: 1, b: { c: [1, 2] } } };
  let now = 1_000_000;
  const store = () => new ConfirmTokenStore(300_000, () => now);

  it("issues random, non-derivable tokens", () => {
    const s = store();
    const a = s.issue(binding).token;
    const b = s.issue(binding).token;
    assert.notEqual(a, b);
    assert.match(a, /^opmcp_ct_[A-Za-z0-9_-]{43}$/);
    for (const guess of ["POST /api/v3/projects", "create_project", "yes", hashToken("POST /api/v3/projects"), "opmcp_ct_" + "A".repeat(43)]) {
      assert.equal(s.consume(guess, binding), false, guess);
    }
  });

  it("binds user, tool, method, path and canonical body; any mismatch fails and spends the token", () => {
    for (const change of [
      { userId: "55" }, { tool: "openproject_api_write" }, { method: "PATCH" }, { path: "/projects/1" },
      { body: { a: 2, b: { c: [1, 2] } } }, { body: { a: 1, b: { c: [2, 1] } } }, { body: { a: 1, b: { c: [1, 2] }, extra: true } },
    ]) {
      const s = store();
      const t = s.issue(binding).token;
      assert.equal(s.consume(t, { ...binding, ...change }), false, JSON.stringify(change));
      assert.equal(s.consume(t, binding), false, "spent after a mismatched attempt");
    }
    const s = store();
    const t = s.issue(binding).token;
    assert.equal(s.consume(t, { ...binding, body: { b: { c: [1, 2] }, a: 1 } }), true, "key order does not matter");
    assert.equal(canonicalJson({ b: 1, a: { d: 1, c: 2 } }), '{"a":{"c":2,"d":1},"b":1}');
  });

  it("is single-use", () => {
    const s = store();
    const t = s.issue(binding).token;
    assert.equal(s.consume(t, binding), true);
    assert.equal(s.consume(t, binding), false);
  });

  it("expires after the TTL", () => {
    const s = store();
    now = 1_000_000;
    const t1 = s.issue(binding).token;
    const t2 = s.issue(binding).token;
    now += 299_000;
    assert.equal(s.consume(t1, binding), true);
    now += 1_000;
    assert.equal(s.consume(t2, binding), false);
    now = 1_000_000;
  });

  it("bounds outstanding tokens per user", () => {
    const s = store();
    const first = s.issue(binding).token;
    for (let i = 0; i < 60; i++) s.issue(binding);
    assert.ok(s.size <= 50);
    assert.equal(s.consume(first, binding), false, "oldest token was evicted");
  });
});

describe("full operations: projects, notifications and the allowlisted generic tools", () => {
  const h = new Harness();
  let at = "";
  let ro = "";
  before(async () => {
    await h.start(GENERIC);
    at = (await writeLogin(h)).access_token;
    ro = (await h.fullLogin()).tokens.access_token;
  });
  after(() => h.stop());
  beforeEach(() => {
    h.state.apiCalls.length = 0;
    h.state.wps = freshWps();
    h.clockOffsetMs = 0;
  });
  const lastMutation = () => h.mutations().at(-1)!;

  it("lists the generic tools with strict schemas, confirm_token (no fixed confirm phrase); no DELETE while deletes are disabled", async () => {
    const w = await schemaOf(h, at, "openproject_api_write");
    assert.equal(w.inputSchema.additionalProperties, false);
    assert.deepEqual(w.inputSchema.properties.method.enum, ["POST", "PATCH"]);
    assert.ok(w.inputSchema.properties.confirm_token);
    assert.equal(w.inputSchema.properties.confirm, undefined);
    assert.equal(w.annotations.destructiveHint, true);
    const g = await schemaOf(h, ro, "openproject_api_get");
    assert.equal(g.annotations.readOnlyHint, true);
    assert.equal(await schemaOf(h, ro, "openproject_api_write"), undefined);
    const names = ((await h.rpc(at, "tools/list")).json!.result.tools as any[]).map((t) => t.name).sort();
    assert.deepEqual(names, [...READ_TOOLS, ...WRITE_TOOLS, ...GENERIC_READ_TOOLS, ...GENERIC_WRITE_TOOLS].sort());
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

  it("create_project: first call only previews (no upstream write) and returns a server token; second call executes", async () => {
    h.logs.length = 0;
    const args = { name: "New", identifier: "new-project", parent: "demo", public: false, description: "d" };
    const { preview, exec } = await h.confirmed(at, "create_project", args);
    assert.equal(preview.sc.dryRun, true);
    assert.deepEqual(preview.sc.request, {
      method: "POST", path: "/api/v3/projects",
      body: { name: "New", identifier: "new-project", description: { raw: "d" }, public: false, _links: { parent: { href: "/api/v3/projects/1" } } },
    });
    assert.match(preview.sc.summary, /Create project "New" \(new-project\) under demo/);
    assert.equal(exec.isError, false, exec.text);
    assert.equal(exec.sc.identifier, "new-project");
    assert.deepEqual(JSON.parse(lastMutation().body), preview.sc.request.body);
    assert.equal(h.mutations().length, 1);
    const audit = h.logs.map((l) => JSON.parse(l)).filter((l) => l.msg === "audit");
    assert.deepEqual(audit.map((a) => [a.tool, a.outcome]), [["create_project", "preview"], ["create_project", "ok"]]);
    assert.ok(!h.logs.some((l) => l.includes(preview.sc.confirm_token)), "tokens are never logged");

    const denied = await h.confirmed(at, "create_project", { name: "forbidden" });
    assert.match(denied.exec.text, /denied this action for your account \(HTTP 403\)/);
    const bad = await h.tool(at, "create_project", { name: "x", identifier: "Bad Id" });
    assert.equal(bad.isError, true);
  });

  it("create_project: model-supplied confirm phrases or invented tokens never execute, and refusals leak nothing", async () => {
    const args = { name: "New" };
    const legacy = await h.tool(at, "create_project", { ...args, confirm: "POST /api/v3/projects" });
    assert.equal(legacy.isError, true, "old `confirm` argument is rejected by the strict schema");
    for (const fake of ["POST /api/v3/projects", "yes", "confirm", "opmcp_ct_" + "A".repeat(43), hashToken("POST /api/v3/projects")]) {
      const r = await h.tool(at, "create_project", { ...args, confirm_token: fake });
      assert.equal(r.isError, true, fake);
      assert.match(r.text, REFUSED);
      assert.doesNotMatch(r.text, /opmcp_ct_|\/api\/v3\/projects/, "refusal must not reveal a usable token or the expected binding");
    }
    assert.equal(h.mutations().length, 0);
  });

  it("token binds the exact body: a token for one project cannot create another", async () => {
    const p = await h.tool(at, "create_project", { name: "Harmless" });
    const r = await h.tool(at, "create_project", { name: "Other", public: true, confirm_token: p.sc.confirm_token });
    assert.match(r.text, REFUSED);
    const again = await h.tool(at, "create_project", { name: "Harmless", confirm_token: p.sc.confirm_token });
    assert.match(again.text, REFUSED, "spent by the mismatched attempt");
    assert.equal(h.mutations().length, 0);
  });

  it("token is single-use: replaying it after success is refused", async () => {
    const { preview, exec } = await h.confirmed(at, "create_project", { name: "Once" });
    assert.equal(exec.isError, false, exec.text);
    const replay = await h.tool(at, "create_project", { name: "Once", confirm_token: preview.sc.confirm_token });
    assert.match(replay.text, REFUSED);
    assert.equal(h.mutations().length, 1);
  });

  it("token expires after CONFIRM_TOKEN_TTL_SECONDS", async () => {
    const p = await h.tool(at, "create_project", { name: "Late" });
    h.clockOffsetMs = (h.cfg.confirmTokenTtlSec + 1) * 1000;
    const r = await h.tool(at, "create_project", { name: "Late", confirm_token: p.sc.confirm_token });
    assert.match(r.text, REFUSED);
    assert.equal(h.mutations().length, 0);
  });

  it("token is bound to the authenticated OpenProject user", async () => {
    const p = await h.tool(at, "create_project", { name: "Mine" });
    // Another OpenProject user's MCP token (same client, write scope).
    const row = h.store.getToken(hashToken(at))!;
    h.store.insertToken({ ...row, token_hash: hashToken("opmcp_at_otheruser"), user_id: "99" });
    const r = await h.tool("opmcp_at_otheruser", "create_project", { name: "Mine", confirm_token: p.sc.confirm_token });
    assert.match(r.text, REFUSED);
    assert.equal(h.mutations().length, 0);
  });

  it("token is bound to tool, method and path: create_project's token cannot drive the generic tool or another path", async () => {
    const p = await h.tool(at, "create_project", { name: "X" });
    const viaGeneric = await h.tool(at, "openproject_api_write", { method: "POST", path: "/api/v3/projects", body: { name: "X" }, confirm_token: p.sc.confirm_token });
    assert.match(viaGeneric.text, REFUSED);
    const g = await h.tool(at, "openproject_api_write", { method: "PATCH", path: "/api/v3/projects/demo", body: { active: false } });
    assert.equal(g.sc.status, "confirmation_required");
    const otherPath = await h.tool(at, "openproject_api_write", { method: "PATCH", path: "/api/v3/projects/secret", body: { active: false }, confirm_token: g.sc.confirm_token });
    assert.match(otherPath.text, REFUSED);
    const g2 = await h.tool(at, "openproject_api_write", { method: "POST", path: "/api/v3/projects/demo/copy", body: { name: "C" } });
    const otherMethod = await h.tool(at, "openproject_api_write", { method: "PATCH", path: "/api/v3/projects/demo/copy", body: { name: "C" }, confirm_token: g2.sc.confirm_token });
    assert.equal(otherMethod.isError, true, "PATCH .../copy is not allowlisted at all");
    const g3 = await h.tool(at, "openproject_api_write", { method: "PATCH", path: "/api/v3/projects/demo", body: { active: false }, notify: false });
    const otherQuery = await h.tool(at, "openproject_api_write", { method: "PATCH", path: "/api/v3/projects/demo", body: { active: false }, notify: true, confirm_token: g3.sc.confirm_token });
    assert.match(otherQuery.text, REFUSED);
    assert.equal(h.mutations().length, 0);
  });

  it("update_project: two-phase, with the updatedAt precondition re-checked before PATCHing", async () => {
    const stale = await h.tool(at, "update_project", { project: "demo", expectedUpdatedAt: "2020-01-01T00:00:00Z", name: "Renamed" });
    assert.match(stale.text, /^Conflict/);
    assert.equal(h.mutations().length, 0);
    const { preview, exec } = await h.confirmed(at, "update_project", { project: "demo", expectedUpdatedAt: PROJECT_UPDATED, name: "Renamed", status: "at_risk" });
    assert.equal(preview.sc.details.currentName, "Demo");
    assert.equal(exec.isError, false, exec.text);
    assert.equal(lastMutation().method, "PATCH");
    assert.equal(lastMutation().path, "/api/v3/projects/1");
    assert.deepEqual(JSON.parse(lastMutation().body), { name: "Renamed", _links: { status: { href: "/api/v3/project_statuses/at_risk" } } });
    const denied = await h.confirmed(at, "update_project", { project: "secret", expectedUpdatedAt: PROJECT_UPDATED, name: "x" });
    assert.match(denied.exec.text, /HTTP 403/);
  });

  it("project copy (generic) requires the two-phase token; fixed phrases are refused", async () => {
    const path = "/api/v3/projects/demo/copy";
    const body = { name: "Demo copy", identifier: "demo-copy", _meta: { copyWorkPackages: true } };
    for (const fake of ["POST /api/v3/projects/demo/copy", "copy"]) {
      const r = await h.tool(at, "openproject_api_write", { method: "POST", path, body, confirm_token: fake });
      assert.match(r.text, REFUSED);
    }
    const legacy = await h.tool(at, "openproject_api_write", { method: "POST", path, body, confirm: "POST /api/v3/projects/demo/copy" });
    assert.equal(legacy.isError, true);
    assert.equal(h.mutations().length, 0);
    const { preview, exec } = await h.confirmed(at, "openproject_api_write", { method: "POST", path, body });
    assert.match(preview.sc.summary, /copy a whole project: POST \/api\/v3\/projects\/demo\/copy/);
    assert.equal(exec.isError, false, exec.text);
    assert.equal(lastMutation().path, "/api/v3/projects/demo/copy");
    assert.deepEqual(JSON.parse(lastMutation().body), body);
    assert.equal(h.mutations().length, 1);
  });

  it("generic project archive and memberships complete the two-phase flow; global memberships are refused", async () => {
    const { exec } = await h.confirmed(at, "openproject_api_write", { method: "PATCH", path: "/api/v3/projects/demo", body: { active: false } });
    assert.equal(exec.isError, false, exec.text);
    assert.equal(exec.sc.data.active, false);
    const add = await h.confirmed(at, "openproject_api_write", {
      method: "POST", path: "/api/v3/memberships",
      body: { _links: { project: { href: "/api/v3/projects/1" }, principal: { href: "/api/v3/users/55" }, roles: [{ href: "/api/v3/roles/3" }] } },
    });
    assert.equal(add.exec.isError, false, add.exec.text);
    const n = h.mutations().length;
    const noProject = await h.tool(at, "openproject_api_write", { method: "POST", path: "/api/v3/memberships", body: { _links: { principal: { href: "/api/v3/users/55" } } } });
    assert.match(noProject.text, /must name its project/);
    const global = await h.tool(at, "openproject_api_write", { method: "PATCH", path: "/api/v3/memberships/31", body: { _links: { roles: [] } } });
    assert.match(global.text, /global \(non-project\) memberships/);
    const proj = await h.confirmed(at, "openproject_api_write", { method: "PATCH", path: "/api/v3/memberships/30", body: { _links: { roles: [{ href: "/api/v3/roles/3" }] } } });
    assert.equal(proj.preview.sc.details.project, "Demo");
    assert.equal(proj.exec.isError, false, proj.exec.text);
    assert.equal(h.mutations().length, n + 1);
  });

  it("bulk notification marking is high impact", async () => {
    const p = await h.tool(at, "openproject_api_write", { method: "POST", path: "/api/v3/notifications/read_ian" });
    assert.equal(p.sc.status, "confirmation_required");
    assert.equal(h.mutations().length, 0);
  });

  it("refuses administration/global paths before any upstream call, with or without a token", async () => {
    for (const [method, path] of ADMIN_TARGETS.filter(([m]) => m !== "DELETE")) {
      const r = await h.tool(at, "openproject_api_write", { method, path, body: { name: "x" } });
      assert.match(r.text, /not on this MCP server's write allowlist/, `${method} ${path}`);
      const t = await h.tool(at, "openproject_api_write", { method, path, body: { name: "x" }, confirm_token: "opmcp_ct_" + "B".repeat(43) });
      assert.equal(t.isError, true, `${method} ${path} with token`);
    }
    assert.equal(h.mutations().length, 0);
    assert.equal(h.state.apiCalls.length, 0, "not even a read was sent upstream");
  });

  it("refuses .json/format-suffixed write paths before any upstream call, with or without a token", async () => {
    for (const [method, path] of SUFFIX_TARGETS.filter(([m]) => m !== "DELETE")) {
      const r = await h.tool(at, "openproject_api_write", { method, path, body: { name: "x", lockVersion: 1 } });
      assert.equal(r.isError, true, `${method} ${path}`);
      assert.match(r.text, /format suffix/, `${method} ${path}`);
      const t = await h.tool(at, "openproject_api_write", { method, path, body: { name: "x" }, confirm_token: "opmcp_ct_" + "C".repeat(43) });
      assert.equal(t.isError, true, `${method} ${path} with token`);
    }
    assert.equal(h.state.apiCalls.length, 0, "nothing was sent upstream");
  });

  it("generic version sharing / public query changes cannot skip the two-phase token", async () => {
    const shared = { method: "POST", path: "/api/v3/versions", body: { name: "S", sharing: "tree", _links: { definingProject: { href: "/api/v3/projects/1" } } } };
    const pre = await h.tool(at, "openproject_api_write", shared);
    assert.equal(pre.sc.status, "confirmation_required", pre.text);
    assert.equal(h.mutations().length, 0, "preview has no side effect");
    const forged = await h.tool(at, "openproject_api_write", { ...shared, confirm_token: "POST /api/v3/versions" });
    assert.match(forged.text, REFUSED);
    const swapped = await h.tool(at, "openproject_api_write", { ...shared, body: { ...shared.body, sharing: "hierarchy" }, confirm_token: pre.sc.confirm_token });
    assert.match(swapped.text, REFUSED);
    assert.equal(h.mutations().length, 0);
    const { exec } = await h.confirmed(at, "openproject_api_write", shared);
    assert.equal(exec.isError, false, exec.text);
    assert.equal(h.mutations().length, 1);
    const q = await h.tool(at, "openproject_api_write", { method: "PATCH", path: "/api/v3/queries/3", body: { public: true } });
    assert.equal(q.sc.status, "confirmation_required");
    assert.equal(h.mutations().length, 1);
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

  it("allowlisted low-impact write executes directly as the user, with notify, and audits field names only", async () => {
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
    const tok = await h.tool(at, "openproject_api_write", { method: "POST", path: "/api/v3/news", body: { title: "x" }, confirm_token: "opmcp_ct_x" });
    assert.match(tok.text, /only used for high-impact targets/);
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

  it("openproject_api_write refuses DELETE (disabled) and oversized bodies without calling upstream", async () => {
    const del = await h.tool(at, "openproject_api_write", { method: "DELETE", path: "/api/v3/relations/90" });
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

describe("generic API tools with deletes enabled", () => {
  const h = new Harness();
  let at = "";
  before(async () => {
    await h.start({ ...GENERIC, ENABLE_DESTRUCTIVE_TOOLS: "true" });
    at = (await writeLogin(h)).access_token;
  });
  after(() => h.stop());
  beforeEach(() => (h.state.apiCalls.length = 0));

  it("DELETE is two-phase, allowlisted single resources only; never projects, memberships, users or global resources", async () => {
    const w = await schemaOf(h, at, "openproject_api_write");
    assert.deepEqual(w.inputSchema.properties.method.enum, ["POST", "PATCH", "DELETE"]);
    const fixed = await h.tool(at, "openproject_api_write", { method: "DELETE", path: "/api/v3/relations/90", confirm_token: "DELETE /api/v3/relations/90" });
    assert.match(fixed.text, REFUSED);
    for (const path of ["/api/v3/projects/1", "/api/v3/work_packages", "/api/v3/memberships/30", "/api/v3/users/55", "/api/v3/storages/1", "/api/v3/custom_fields/1", "/api/v3/roles/3", "/api/v3/project_storages/1", "/api/v3/days/non_working/1"]) {
      const r = await h.tool(at, "openproject_api_write", { method: "DELETE", path });
      assert.match(r.text, /write allowlist/, path);
    }
    assert.equal(h.mutations().length, 0);
    const { exec } = await h.confirmed(at, "openproject_api_write", { method: "DELETE", path: "/api/v3/relations/90" });
    assert.equal(exec.isError, false, exec.text);
    assert.equal(h.mutations().at(-1)!.method, "DELETE");
    assert.equal(h.mutations().at(-1)!.path, "/api/v3/relations/90");
    assert.equal(h.mutations().length, 1);
  });
});

describe("generic API tools are off by default", () => {
  const h = new Harness();
  before(() => h.start(PROD));
  after(() => h.stop());

  it("lists neither generic tool, keeps the dedicated ones", async () => {
    assert.equal(h.cfg.enableGenericApiTools, false);
    const at = (await writeLogin(h)).access_token;
    const names = ((await h.rpc(at, "tools/list")).json!.result.tools as any[]).map((t) => t.name).sort();
    assert.deepEqual(names, [...READ_TOOLS, ...WRITE_TOOLS].sort());
    const r = await h.tool(at, "openproject_api_write", { method: "POST", path: "/api/v3/news", body: {} });
    assert.equal(r.isError, true);
    assert.equal(h.mutations().length, 0);
  });
});
