import assert from "node:assert/strict";
import { after, before, beforeEach, describe, it } from "node:test";
import { freshWps, Harness, MEMBER_UPDATED, PUBLIC, READ_TOOLS, TE_UPDATED, WRITE_TOOLS, DESTRUCTIVE_TOOLS, TWO_PHASE_TOOLS } from "./harness.js";

const PROD = { MCP_PATH: "/custom-mcp", AUTH_PATH: "/custom-mcp-auth" };
const WRITE = "openproject:read openproject:write";
/** Strings that must never reach logs: user content, file content, tokens. */
const SECRET_COMMENT = "comment-text-PII-7f3a";
const SECRET_SUBJECT = "subject-text-PII-91bc";
const SECRET_FILE = "file-content-PII-55aa";

async function writeLogin(h: Harness) {
  return (await h.fullLogin({ scope: WRITE, allowWrite: true })).tokens;
}

describe("write scope: discovery, consent and token scope", () => {
  const h = new Harness();
  before(() => h.start(PROD));
  after(() => h.stop());

  it("advertises openproject:write in metadata and the bearer challenge", async () => {
    const prm = (await (await h.req("/.well-known/oauth-protected-resource/custom-mcp")).json()) as any;
    assert.deepEqual(prm.scopes_supported, ["openproject:read", "openproject:write"]);
    const as = (await (await h.req("/.well-known/oauth-authorization-server/custom-mcp-auth")).json()) as any;
    assert.deepEqual(as.scopes_supported, ["openproject:read", "openproject:write"]);
    const { res } = await h.rpc(null, "initialize");
    assert.equal(res.status, 401);
    assert.match(res.headers.get("www-authenticate")!, /scope="openproject:read openproject:write"/);
  });

  it("consent page pre-ticks write only when requested; unticking downgrades to read-only", async () => {
    let html = "";
    const { tokens } = await h.fullLogin({ scope: WRITE, onConsent: (x) => (html = x) });
    assert.match(html, /name="allow_write" value="1" checked/);
    assert.match(html, /刪除類操作未啟用/);
    assert.equal(tokens.scope, "openproject:read", "user did not tick write -> read-only grant");
    const tools = (await h.rpc(tokens.access_token, "tools/list")).json!.result.tools as any[];
    assert.deepEqual(tools.map((t) => t.name).sort(), READ_TOOLS);
  });

  it("a read-only request shows an unticked opt-in; ticking it grants write", async () => {
    let html = "";
    const { tokens } = await h.fullLogin({ scope: null, allowWrite: true, onConsent: (x) => (html = x) });
    assert.match(html, /name="allow_write" value="1">/);
    assert.equal(tokens.scope, WRITE);
  });

  it("write grant lists read + write tools (destructive tools off by default) with honest annotations", async () => {
    const tokens = await writeLogin(h);
    assert.equal(tokens.scope, WRITE);
    const tools = (await h.rpc(tokens.access_token, "tools/list")).json!.result.tools as any[];
    const names = tools.map((t) => t.name).sort();
    assert.deepEqual(names, [...READ_TOOLS, ...WRITE_TOOLS].sort());
    for (const d of DESTRUCTIVE_TOOLS) assert.ok(!names.includes(d), d);
    for (const t of tools) {
      if (READ_TOOLS.includes(t.name) || ["get_work_package_allowed_values", "list_time_entry_activities"].includes(t.name)) {
        assert.equal(t.annotations.readOnlyHint, true, t.name);
      } else {
        assert.equal(t.annotations.readOnlyHint, false, t.name);
        assert.equal(t.inputSchema.additionalProperties, false, `${t.name} schema must be strict`);
      }
      assert.equal(t.inputSchema.properties?.confirm, undefined, `${t.name} must not take a model-supplied confirm phrase`);
      assert.equal(Boolean(t.inputSchema.properties?.confirm_token), TWO_PHASE_TOOLS.includes(t.name), `${t.name} confirm_token`);
    }
  });

  it("refresh keeps write scope, and can narrow it to read-only", async () => {
    const { client, tokens } = await h.fullLogin({ scope: WRITE, allowWrite: true });
    const keep = await h.token({ grant_type: "refresh_token", refresh_token: tokens.refresh_token, client_id: client.client_id });
    assert.equal(keep.json.scope, WRITE);
    const narrow = await h.token({ grant_type: "refresh_token", refresh_token: keep.json.refresh_token, client_id: client.client_id, scope: "openproject:read" });
    assert.equal(narrow.json.scope, "openproject:read");
    const names = ((await h.rpc(narrow.json.access_token, "tools/list")).json!.result.tools as any[]).map((t) => t.name);
    assert.ok(!names.includes("update_work_package"));
    const widen = await h.token({ grant_type: "refresh_token", refresh_token: narrow.json.refresh_token, client_id: client.client_id, scope: WRITE });
    assert.equal(widen.json.error, "invalid_scope");
  });

  it("a read-only token cannot invoke write tools and only ever causes GETs upstream", async () => {
    const { tokens } = await h.fullLogin();
    h.state.apiCalls.length = 0;
    const r = await h.tool(tokens.access_token, "update_work_package", { id: 7, lockVersion: 3, subject: "x" });
    assert.equal(r.isError, true);
    await h.tool(tokens.access_token, "get_work_package", { id: 7 });
    assert.ok(h.state.apiCalls.length > 0);
    for (const c of h.state.apiCalls) assert.equal(c.method, "GET");
  });

  it("write tokens stay bound to /custom-mcp and OpenProject's native /mcp remains untouched", async () => {
    const tokens = await writeLogin(h);
    for (const p of ["/mcp", "/mcp/", "/.well-known/oauth-protected-resource/mcp"]) {
      const res = await h.req(p, { method: "POST", headers: { authorization: `Bearer ${tokens.access_token}`, "content-type": "application/json" }, body: "{}" });
      assert.equal(res.status, 404, p);
    }
    const ok = await h.rpc(tokens.access_token, "tools/list", {}, "/custom-mcp");
    assert.equal(ok.res.status, 200);
  });
});

describe("write tools against OpenProject (user token, permissions, conflicts, validation)", () => {
  const h = new Harness();
  let at = "";
  before(async () => {
    await h.start(PROD);
    at = (await writeLogin(h)).access_token;
  });
  after(() => h.stop());
  beforeEach(() => {
    h.state.apiCalls.length = 0;
    h.state.wps = freshWps();
  });

  const lastMutation = () => h.mutations().at(-1)!;

  it("get_work_package exposes lockVersion and ids for follow-up changes", async () => {
    const r = await h.tool(at, "get_work_package", { id: 7 });
    assert.equal(r.sc.lockVersion, 3);
    assert.equal(r.sc.statusId, 1);
    assert.equal(r.sc.assigneeId, 42);
    assert.equal(r.sc.estimatedHours, 2.5);
  });

  it("update_work_package sends lockVersion with the user's own upstream token", async () => {
    const r = await h.tool(at, "update_work_package", { id: 7, lockVersion: 3, subject: SECRET_SUBJECT, estimatedHours: 1.5, version: null, notify: false });
    assert.equal(r.isError, false, r.text);
    assert.equal(r.sc.lockVersion, 4);
    const c = lastMutation();
    assert.equal(c.method, "PATCH");
    assert.equal(c.path, "/api/v3/work_packages/7");
    assert.equal(c.query.get("notify"), "false");
    assert.match(c.auth, /^Bearer up_at_/);
    assert.ok(!c.auth.includes("opmcp_"));
    const body = JSON.parse(c.body);
    assert.deepEqual(body, { lockVersion: 3, subject: SECRET_SUBJECT, estimatedTime: "PT1H30M", _links: { version: { href: null } } });
  });

  it("stale lockVersion yields a clear conflict error (no silent overwrite)", async () => {
    const r = await h.tool(at, "update_work_package", { id: 7, lockVersion: 1, subject: "late" });
    assert.equal(r.isError, true);
    assert.match(r.text, /^Conflict: .*modified by someone else.*lockVersion/);
    assert.equal(h.state.wps.get(7)!.subject, "Fix login");
  });

  it("propagates OpenProject permission denials (403) instead of escalating", async () => {
    const r1 = await h.tool(at, "update_work_package", { id: 8, lockVersion: 1, subject: "x" });
    assert.equal(r1.isError, true);
    assert.match(r1.text, /denied this action for your account \(HTTP 403\)/);
    const r2 = await h.tool(at, "create_work_package", { project: "secret", subject: "x" });
    assert.match(r2.text, /HTTP 403/);
    const r3 = await h.tool(at, "add_work_package_comment", { id: 8, comment: "x" });
    assert.match(r3.text, /HTTP 403/);
    const r4 = await h.tool(at, "update_work_package_comment", { activityId: 501, comment: "x" });
    assert.match(r4.text, /HTTP 403/);
    // Exactly one upstream attempt per call: no retries with other credentials.
    assert.equal(h.mutations().length, 4);
    for (const c of h.state.apiCalls) assert.match(c.auth, /^Bearer up_at_/);
  });

  it("surfaces OpenProject validation errors (422) with attribute details", async () => {
    const r = await h.tool(at, "create_work_package", { project: "demo", subject: "invalid" });
    assert.equal(r.isError, true);
    assert.match(r.text, /rejected the change \(HTTP 422\): type: Type is not set.*dueDate: Due date/);
  });

  it("create_work_package posts HAL links built from validated ids", async () => {
    const r = await h.tool(at, "create_work_package", {
      project: "demo", subject: "New task", type: 1, status: 2, priority: 8, assignee: "me", parent: 7,
      startDate: "2026-12-01", dueDate: "2026-12-03", description: "**md**",
    });
    assert.equal(r.isError, false, r.text);
    assert.equal(r.sc.id, 100);
    const c = lastMutation();
    assert.equal(c.path, "/api/v3/projects/demo/work_packages");
    const b = JSON.parse(c.body);
    assert.deepEqual(b._links, {
      type: { href: "/api/v3/types/1" }, priority: { href: "/api/v3/priorities/8" }, status: { href: "/api/v3/statuses/2" },
      parent: { href: "/api/v3/work_packages/7" }, assignee: { href: "/api/v3/users/42" },
    });
    assert.deepEqual(b.description, { raw: "**md**" });
  });

  it("status transitions: allowed values, workflow refusal, success with comment", async () => {
    const allowed = await h.tool(at, "get_work_package_allowed_values", { id: 7 });
    assert.deepEqual(allowed.sc.statuses, [{ id: 1, name: "New" }, { id: 2, name: "In progress" }]);
    assert.deepEqual(allowed.sc.priorities, [{ id: 8, name: "Normal" }]);
    assert.equal(lastMutation().path, "/api/v3/work_packages/7/form");
    assert.deepEqual(JSON.parse(lastMutation().body), { lockVersion: 3 });

    const refused = await h.tool(at, "change_work_package_status", { id: 7, lockVersion: 3, status: 3 });
    assert.equal(refused.isError, true);
    assert.match(refused.text, /no valid transition exists/);

    const okr = await h.tool(at, "change_work_package_status", { id: 7, lockVersion: 3, status: 2, comment: SECRET_COMMENT });
    assert.equal(okr.isError, false, okr.text);
    assert.equal(okr.sc.workPackage.status, "In progress");
    assert.equal(okr.sc.comment.comment, SECRET_COMMENT);
  });

  it("assignment: set, clear, and require at least one field", async () => {
    const r = await h.tool(at, "assign_work_package", { id: 7, lockVersion: 3, assignee: 55 });
    assert.equal(r.sc.assigneeId, 55);
    const clear = await h.tool(at, "assign_work_package", { id: 7, lockVersion: 4, assignee: null });
    assert.equal(clear.sc.assigneeId, null);
    assert.deepEqual(JSON.parse(lastMutation().body)._links, { assignee: { href: null } });
    const none = await h.tool(at, "assign_work_package", { id: 7, lockVersion: 5 });
    assert.equal(none.isError, true);
  });

  it("comments, watchers and relations", async () => {
    const c = await h.tool(at, "add_work_package_comment", { id: 7, comment: SECRET_COMMENT });
    assert.equal(c.sc.id, 500);
    assert.deepEqual(JSON.parse(lastMutation().body), { comment: { raw: SECRET_COMMENT } });
    const e = await h.tool(at, "update_work_package_comment", { activityId: 500, comment: "edited" });
    assert.equal(e.isError, false);
    assert.equal(lastMutation().method, "PATCH");

    await h.tool(at, "add_work_package_watcher", { id: 7, user: 55 });
    assert.deepEqual(JSON.parse(lastMutation().body), { user: { href: "/api/v3/users/55" } });
    const direct = await h.tool(at, "remove_work_package_watcher", { id: 7, user: "me" });
    assert.equal(direct.sc.status, "confirmation_required", "removing a watcher is two-phase");
    assert.equal(lastMutation().path, "/api/v3/work_packages/7/watchers", "preview did not delete");
    const { exec: rm } = await h.confirmed(at, "remove_work_package_watcher", { id: 7, user: "me" });
    assert.equal(rm.isError, false, rm.text);
    assert.equal(lastMutation().path, "/api/v3/work_packages/7/watchers/42");
    assert.equal(lastMutation().method, "DELETE");

    const rel = await h.tool(at, "create_work_package_relation", { from: 7, to: 8, type: "blocks", lag: 2 });
    assert.equal(rel.sc.id, 91);
    assert.deepEqual(JSON.parse(lastMutation().body), { type: "blocks", lag: 2, _links: { to: { href: "/api/v3/work_packages/8" } } });
    const rels = await h.tool(at, "list_work_package_relations", { id: 7 });
    assert.equal(rels.sc.items[0].type, "blocks");
    assert.deepEqual(JSON.parse(h.state.apiCalls.at(-1)!.query.get("filters")!), [{ involved: { operator: "=", values: ["7"] } }]);
    const before = h.mutations().length;
    const pre = await h.tool(at, "delete_work_package_relation", { relationId: 91 });
    assert.equal(pre.sc.status, "confirmation_required", "deleting a relation is two-phase");
    assert.equal(h.mutations().length, before, "preview must not delete");
    const forged = await h.tool(at, "delete_work_package_relation", { relationId: 91, confirm_token: "delete relation 91" });
    assert.match(forged.text, /confirm_token is invalid/);
    const other = await h.tool(at, "delete_work_package_relation", { relationId: 92, confirm_token: pre.sc.confirm_token });
    assert.match(other.text, /confirm_token is invalid/, "token is bound to the relation id");
    assert.equal(h.mutations().length, before);
    const { exec: del } = await h.confirmed(at, "delete_work_package_relation", { relationId: 91 });
    assert.equal(del.sc.relationDeleted, 91);
    assert.equal(lastMutation().method, "DELETE");
  });

  it("attachments: inline base64 multipart upload; presigned download URLs never returned", async () => {
    const content = Buffer.from(SECRET_FILE).toString("base64");
    const r = await h.tool(at, "upload_work_package_attachment", { id: 7, fileName: "notes.txt", contentBase64: content, contentType: "text/plain", description: "d" });
    assert.equal(r.isError, false, r.text);
    assert.equal(r.sc.id, 12);
    assert.doesNotMatch(r.text, /X-Amz-Signature|s3\.example/);
    const c = lastMutation();
    assert.match(c.contentType, /^multipart\/form-data; boundary=/);
    assert.match(c.body, /name="metadata"/);
    assert.match(c.body, /"fileName":"notes.txt"/);
    assert.match(c.body, /name="file"; filename="notes.txt"/);
    assert.ok(c.body.includes(SECRET_FILE));
    const list = await h.tool(at, "list_work_package_attachments", { id: 7 });
    assert.equal(list.sc.items[0].fileName, "a.txt");
    assert.doesNotMatch(list.text, /X-Amz-Signature/);
  });

  it("time entries: activities, create (decimal hours -> ISO duration), precondition-guarded update", async () => {
    const acts = await h.tool(at, "list_time_entry_activities", { workPackage: 7 });
    assert.deepEqual(acts.sc.items, [{ id: 5, name: "Development", default: true }]);
    const cr = await h.tool(at, "create_time_entry", { workPackage: 7, hours: 1.75, spentOn: "2026-11-26", activity: 5, comment: "work" });
    assert.equal(cr.isError, false, cr.text);
    const b = JSON.parse(lastMutation().body);
    assert.equal(b.hours, "PT1H45M");
    assert.deepEqual(b._links, { workPackage: { href: "/api/v3/work_packages/7" }, activity: { href: "/api/v3/time_entries/activities/5" } });
    assert.equal(cr.sc.hours, 1.75);

    const onProject = await h.tool(at, "create_time_entry", { project: "demo", hours: 1, spentOn: "2026-11-26" });
    assert.equal(onProject.isError, false, onProject.text);
    assert.deepEqual(JSON.parse(lastMutation().body)._links, { project: { href: "/api/v3/projects/1" } });

    const before = h.mutations().length;
    const stale = await h.tool(at, "update_time_entry", { id: 70, expectedUpdatedAt: "2026-10-01T00:00:00Z", hours: 2 });
    assert.equal(stale.isError, true);
    assert.match(stale.text, /^Conflict: time entry #70 was modified/);
    assert.equal(h.mutations().length, before, "no PATCH after a failed precondition");
    const upd = await h.tool(at, "update_time_entry", { id: 70, expectedUpdatedAt: TE_UPDATED, hours: 2 });
    assert.equal(upd.isError, false, upd.text);
    assert.deepEqual(JSON.parse(lastMutation().body), { hours: "PT2H0M" });

    const listed = await h.tool(at, "list_time_entries", { project: "demo", user: "me", from: "2026-11-01", to: "2026-11-30" });
    assert.equal(listed.sc.items[0].hours, 1.5);
    assert.deepEqual(JSON.parse(h.state.apiCalls.at(-1)!.query.get("filters")!), [
      { project: { operator: "=", values: ["1"] } },
      { user: { operator: "=", values: ["42"] } },
      { spent_on: { operator: "<>d", values: ["2026-11-01", "2026-11-30"] } },
    ]);
  });

  it("versions: create in a project (numeric defining project), guarded update; system sharing refused", async () => {
    const cr = await h.tool(at, "create_version", { project: "demo", name: "Sprint 1", startDate: "2026-12-01", endDate: "2026-12-14" });
    assert.equal(cr.isError, false, cr.text);
    assert.deepEqual(JSON.parse(lastMutation().body)._links, { definingProject: { href: "/api/v3/projects/1" } });
    const sys = await h.tool(at, "create_version", { project: "demo", name: "x", sharing: "system" });
    assert.equal(sys.isError, true);
    const upd = await h.tool(at, "update_version", { id: 4, expectedUpdatedAt: "2026-11-02T00:00:00.000Z", status: "closed" });
    assert.equal(upd.isError, false, upd.text);
    assert.deepEqual(JSON.parse(lastMutation().body), { status: "closed" });
    const stray = await h.tool(at, "update_version", { id: 4, expectedUpdatedAt: "2026-11-02T00:00:00Z", status: "open", confirm_token: "x" });
    assert.match(stray.text, /only used for high-impact/);
  });

  it("versions: sharing (visibility to other projects) changes are two-phase and token-bound", async () => {
    const before = h.mutations().length;
    const pre = await h.tool(at, "create_version", { project: "demo", name: "Shared", sharing: "tree" });
    assert.equal(pre.sc.status, "confirmation_required", pre.text);
    assert.equal(pre.sc.request.body.sharing, "tree");
    assert.equal(h.mutations().length, before, "preview must not create");
    const swapped = await h.tool(at, "create_version", { project: "demo", name: "Shared", sharing: "hierarchy", confirm_token: pre.sc.confirm_token });
    assert.match(swapped.text, /confirm_token is invalid/, "token is bound to the body");
    assert.equal(h.mutations().length, before);
    const { exec: cr } = await h.confirmed(at, "create_version", { project: "demo", name: "Shared", sharing: "tree" });
    assert.equal(cr.isError, false, cr.text);
    assert.equal(JSON.parse(lastMutation().body).sharing, "tree");

    const args = { id: 4, expectedUpdatedAt: "2026-11-02T00:00:00Z", sharing: "descendants" };
    const up = await h.tool(at, "update_version", args);
    assert.equal(up.sc.status, "confirmation_required");
    assert.equal(up.sc.details.currentSharing, "none");
    const { exec } = await h.confirmed(at, "update_version", args);
    assert.equal(exec.isError, false, exec.text);
    assert.deepEqual(JSON.parse(lastMutation().body), { sharing: "descendants" });
    const replay = await h.tool(at, "update_version", { ...args, confirm_token: up.sc.confirm_token });
    assert.equal(replay.isError, false, "first token was never used");
    const again = await h.tool(at, "update_version", { ...args, confirm_token: up.sc.confirm_token });
    assert.match(again.text, /confirm_token is invalid/, "single use");
  });

  it("project membership: add/update within a project (two-phase); global memberships refused", async () => {
    const { preview, exec: add } = await h.confirmed(at, "add_project_member", { project: "demo", principal: 55, roles: [3], notificationMessage: "welcome" });
    assert.match(preview.sc.summary, /Add user #55 to project demo/);
    assert.equal(add.isError, false, add.text);
    const b = JSON.parse(lastMutation().body);
    assert.deepEqual(b._links, { project: { href: "/api/v3/projects/1" }, principal: { href: "/api/v3/users/55" }, roles: [{ href: "/api/v3/roles/3" }] });
    assert.deepEqual(b._meta, { sendNotifications: true, notificationMessage: { raw: "welcome" } });
    const { exec: upd } = await h.confirmed(at, "update_project_member_roles", { membershipId: 30, expectedUpdatedAt: MEMBER_UPDATED, roles: [3, 4] });
    assert.equal(upd.isError, false, upd.text);
    assert.deepEqual(upd.sc.roles.map((r: any) => r.id), [3, 4]);
    const n = h.mutations().length;
    const global = await h.tool(at, "update_project_member_roles", { membershipId: 31, expectedUpdatedAt: MEMBER_UPDATED, roles: [3] });
    assert.equal(global.isError, true);
    assert.match(global.text, /global \(non-project\) memberships/);
    assert.equal(h.mutations().length, n);
    const members = await h.tool(at, "list_project_members", { project: "demo" });
    assert.equal(members.sc.items[0].principal.name, "Bob");
  });

  it("strict input validation rejects bad input before any upstream call", async () => {
    const big = "A".repeat(Math.ceil((5 * 1024 * 1024) / 3) * 4 + 4);
    const cases: [string, Record<string, unknown>][] = [
      ["update_work_package", { id: 7, lockVersion: 3, subject: "x", unexpected: 1 }], // unknown key
      ["update_work_package", { id: 7, lockVersion: 3, status: 2 }], // status has a dedicated tool
      ["update_work_package", { id: 7, lockVersion: 3 }], // nothing to change
      ["update_work_package", { id: 7, subject: "x" }], // lockVersion required
      ["update_work_package", { id: 7, lockVersion: 3, subject: "   " }],
      ["update_work_package", { id: 7, lockVersion: 3, dueDate: "2026-02-30" }],
      ["update_work_package", { id: 7, lockVersion: 3, startDate: "2026-12-05", dueDate: "2026-12-01" }],
      ["update_work_package", { id: -1, lockVersion: 3, subject: "x" }],
      ["create_work_package", { project: "../admin", subject: "x" }],
      ["create_work_package", { project: "demo", subject: "a\u0000b" }],
      ["add_work_package_comment", { id: 7, comment: "x".repeat(40_000) }],
      ["create_work_package_relation", { from: 7, to: 7, type: "blocks" }],
      ["create_work_package_relation", { from: 7, to: 8, type: "owns" }],
      ["upload_work_package_attachment", { id: 7, fileName: "../../etc/passwd", contentBase64: "aGk=" }],
      ["upload_work_package_attachment", { id: 7, fileName: "a.txt", contentBase64: "not base64!" }],
      ["upload_work_package_attachment", { id: 7, fileName: "a.txt", contentBase64: "aGk" }],
      ["upload_work_package_attachment", { id: 7, fileName: "a.txt", contentBase64: big }],
      ["upload_work_package_attachment", { id: 7, fileName: "a.txt", contentBase64: "aGk=", url: "http://169.254.169.254/" }],
      ["create_time_entry", { hours: 1, spentOn: "2026-11-01" }], // no target
      ["create_time_entry", { workPackage: 7, hours: 0, spentOn: "2026-11-01" }],
      ["create_time_entry", { workPackage: 7, hours: 30, spentOn: "2026-11-01" }],
      ["update_time_entry", { id: 70, hours: 1 }], // precondition required
      ["update_version", { id: 4, expectedUpdatedAt: "yesterday", name: "x" }],
      ["add_project_member", { project: "demo", principal: 55, roles: [] }],
    ];
    for (const [name, args] of cases) {
      const r = await h.tool(at, name, args);
      assert.equal(r.isError, true, `${name} ${JSON.stringify(args).slice(0, 120)} should fail`);
    }
    assert.deepEqual(h.mutations(), [], "validation failures must not reach OpenProject");
  });

  it("never follows upstream redirects (SSRF guard)", async () => {
    const r = await h.tool(at, "get_work_package", { id: 66 });
    assert.equal(r.isError, true);
    assert.match(r.text, /unexpected redirect \(HTTP 302\); not followed/);
  });

  it("audit log: one line per mutation with ids/field names/outcome, never content or tokens", async () => {
    h.logs.length = 0;
    await h.tool(at, "update_work_package", { id: 7, lockVersion: 3, subject: SECRET_SUBJECT });
    await h.tool(at, "update_work_package", { id: 7, lockVersion: 0, subject: SECRET_SUBJECT });
    await h.tool(at, "add_work_package_comment", { id: 7, comment: SECRET_COMMENT });
    await h.tool(at, "upload_work_package_attachment", { id: 7, fileName: "n.txt", contentBase64: Buffer.from(SECRET_FILE).toString("base64") });
    await h.tool(at, "update_work_package", { id: 8, lockVersion: 1, subject: SECRET_SUBJECT });
    const audit = h.logs.map((l) => JSON.parse(l)).filter((l) => l.msg === "audit");
    assert.deepEqual(audit.map((a) => [a.tool, a.outcome, a.status ?? null]), [
      ["update_work_package", "ok", null],
      ["update_work_package", "conflict", 409],
      ["add_work_package_comment", "ok", null],
      ["upload_work_package_attachment", "ok", null],
      ["update_work_package", "error", 403],
    ]);
    assert.deepEqual(audit[0].fields, ["subject"]);
    assert.deepEqual(audit[0].target, { work_package: 7 });
    assert.equal(audit[0].user_id, "42");
    assert.match(audit[0].client_id, /^opmcp_c_/);
    assert.equal(audit[1].error_id, "urn:openproject-org:api:v3:errors:UpdateConflict");
    const all = h.logs.join("\n");
    for (const s of [SECRET_COMMENT, SECRET_SUBJECT, SECRET_FILE, Buffer.from(SECRET_FILE).toString("base64")]) assert.ok(!all.includes(s), `log leaked ${s}`);
    assert.doesNotMatch(all, /opmcp_at_|opmcp_rt_|up_at_|up_rt_|opmcp_ac_/);
  });
});

describe("write rate limit", () => {
  const h = new Harness();
  before(() => h.start({ ...PROD, WRITE_RATE_LIMIT_PER_MINUTE: "2" }));
  after(() => h.stop());

  it("caps mutations per user per minute", async () => {
    const at = (await writeLogin(h)).access_token;
    for (let i = 0; i < 2; i++) assert.equal((await h.tool(at, "add_work_package_comment", { id: 7, comment: "c" })).isError, false);
    const r = await h.tool(at, "add_work_package_comment", { id: 7, comment: "c" });
    assert.equal(r.isError, true);
    assert.match(r.text, /rate limit/);
    assert.equal(h.mutations().length, 2);
    // reads are not rate limited
    assert.equal((await h.tool(at, "get_work_package", { id: 7 })).isError, false);
  });
});

describe("destructive tools (opt-in)", () => {
  const h = new Harness();
  let at = "";
  before(async () => {
    await h.start({ ...PROD, ENABLE_DESTRUCTIVE_TOOLS: "true" });
    at = (await writeLogin(h)).access_token;
  });
  after(() => h.stop());
  beforeEach(() => {
    h.state.apiCalls.length = 0;
    h.state.wps = freshWps();
  });

  it("are listed only when enabled and marked destructive", async () => {
    const tools = (await h.rpc(at, "tools/list")).json!.result.tools as any[];
    for (const d of DESTRUCTIVE_TOOLS) {
      const t = tools.find((x) => x.name === d);
      assert.ok(t, d);
      assert.equal(t.annotations.destructiveHint, true);
    }
  });

  it("delete_work_package is two-phase, checks lockVersion in both phases and rejects the old fixed confirm phrase", async () => {
    const legacy = await h.tool(at, "delete_work_package", { id: 7, lockVersion: 3, confirm: "delete work package #7" });
    assert.equal(legacy.isError, true, "the removed `confirm` argument is rejected by the strict schema");
    const fake = await h.tool(at, "delete_work_package", { id: 7, lockVersion: 3, confirm_token: "delete work package #7" });
    assert.match(fake.text, /confirm_token is invalid/);
    const stale = await h.tool(at, "delete_work_package", { id: 7, lockVersion: 2 });
    assert.match(stale.text, /^Conflict/);
    assert.deepEqual(h.mutations(), []);
    const { exec: forbidden } = await h.confirmed(at, "delete_work_package", { id: 8, lockVersion: 1 });
    assert.match(forbidden.text, /HTTP 403/);
    const { preview, exec: okr } = await h.confirmed(at, "delete_work_package", { id: 7, lockVersion: 3 });
    assert.match(preview.sc.summary, /Permanently delete work package #7 "Fix login"/);
    assert.equal(okr.isError, false, okr.text);
    assert.equal(h.state.wps.has(7), false);
  });

  it("other deletes are precondition + two-phase guarded; own and global memberships are protected", async () => {
    assert.equal((await h.confirmed(at, "delete_attachment", { attachmentId: 11 })).exec.isError, false);
    assert.equal((await h.confirmed(at, "delete_time_entry", { id: 70, expectedUpdatedAt: TE_UPDATED })).exec.isError, false);
    assert.match((await h.tool(at, "delete_time_entry", { id: 70, expectedUpdatedAt: "2020-01-01T00:00:00Z" })).text, /^Conflict/);
    assert.equal((await h.confirmed(at, "delete_version", { id: 4, expectedUpdatedAt: "2026-11-02T00:00:00Z" })).exec.isError, false);
    const own = await h.tool(at, "remove_project_member", { membershipId: 32, expectedUpdatedAt: MEMBER_UPDATED });
    assert.match(own.text, /your own project membership/);
    const global = await h.tool(at, "remove_project_member", { membershipId: 31, expectedUpdatedAt: MEMBER_UPDATED });
    assert.match(global.text, /global/);
    const okr = (await h.confirmed(at, "remove_project_member", { membershipId: 30, expectedUpdatedAt: MEMBER_UPDATED })).exec;
    assert.equal(okr.isError, false, okr.text);
    assert.deepEqual(h.mutations().map((c) => `${c.method} ${c.path}`), [
      "DELETE /api/v3/attachments/11",
      "DELETE /api/v3/time_entries/70",
      "DELETE /api/v3/versions/4",
      "DELETE /api/v3/memberships/30",
    ]);
  });

  it("a token for one delete cannot delete a different resource", async () => {
    const p = await h.tool(at, "delete_attachment", { attachmentId: 11 });
    const other = await h.tool(at, "delete_attachment", { attachmentId: 12, confirm_token: p.sc.confirm_token });
    assert.match(other.text, /confirm_token is invalid/);
    const again = await h.tool(at, "delete_attachment", { attachmentId: 11, confirm_token: p.sc.confirm_token });
    assert.match(again.text, /confirm_token is invalid/, "a token presented once (even mismatched) is spent");
    assert.deepEqual(h.mutations(), []);
  });
});

describe("write tools disabled (ENABLE_WRITE_TOOLS=false)", () => {
  const h = new Harness();
  before(() => h.start({ ...PROD, ENABLE_WRITE_TOOLS: "false" }));
  after(() => h.stop());

  it("offers only the read scope and rejects write requests", async () => {
    const prm = (await (await h.req("/.well-known/oauth-protected-resource/custom-mcp")).json()) as any;
    assert.deepEqual(prm.scopes_supported, ["openproject:read"]);
    assert.equal(prm.resource, `${PUBLIC}/custom-mcp/`);
    const { json: client } = await h.register();
    const q = new URLSearchParams({
      response_type: "code", client_id: client.client_id, redirect_uri: "http://127.0.0.1:51234/callback",
      code_challenge: "a".repeat(43), code_challenge_method: "S256", scope: WRITE, state: "s",
    });
    const res = await h.req(`/custom-mcp-auth/authorize?${q}`);
    assert.equal(new URL(res.headers.get("location")!).searchParams.get("error"), "invalid_scope");
  });

  it("ignores a forged allow_write on consent and lists only read tools", async () => {
    let html = "";
    const { tokens } = await h.fullLogin({ allowWrite: true, onConsent: (x) => (html = x) });
    assert.doesNotMatch(html, /allow_write/);
    assert.equal(tokens.scope, "openproject:read");
    const names = ((await h.rpc(tokens.access_token, "tools/list")).json!.result.tools as any[]).map((t) => t.name).sort();
    assert.deepEqual(names, READ_TOOLS);
  });

  it("a stored write-scoped token gets no write tools once writes are disabled", async () => {
    const { tokens } = await h.fullLogin();
    // Simulate a token minted while writes were enabled.
    const { hashToken } = await import("../src/crypto.js");
    const row = h.store.getToken(hashToken(tokens.access_token))!;
    h.store.insertToken({ ...row, token_hash: hashToken("opmcp_at_legacywrite"), scope: WRITE });
    const names = ((await h.rpc("opmcp_at_legacywrite", "tools/list")).json!.result.tools as any[]).map((t) => t.name).sort();
    assert.deepEqual(names, READ_TOOLS);
  });
});
